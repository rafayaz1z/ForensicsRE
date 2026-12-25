"""Own service check (va-02, gap G58): connect, listen to the greeting, read name and version from it. Banners only, no attack, no login.

Analogy: ringing a door bell and reading the name sign. Some people take long to come to the door: services known for that get half a minute before
anything is sent (vx-01). Who stays silent is asked once in each of a few languages (PROBES), each on a new connection: one HTTP request for the head of
the first page, a TLS greeting, and the first harmless word of DNS, RPC, SMB, PostgreSQL, Java RMI, AJP and X11. No name, no password, no command.
Only this computer and private addresses are accepted.
UDP (va-08, vx-07): one small question per protocol (here DNS, NTP, SNMP version 3 and mDNS, the others in udpask.py), without names or passwords.
A service can say anything about itself: the version is what it claims, not what was measured.
"""
from __future__ import annotations

import contextlib
import ipaddress
import json
import re
import socket
import ssl
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path

from . import mongoask, moreask, smbask, tcpask, udpask

MAX_PORTS = 1024
MAX_ANSWER = 4096
HTTP = b"HEAD / HTTP/1.0\r\n\r\n"
COMMON = (21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 631, 993, 995, 3306, 5432, 5900, 6379, 8000, 8080, 8443)
# (service, product, pattern for the version in the first answer); the first one that fits wins
SIGNS = [
    ("ssh", "OpenSSH", rb"^SSH-[\d.]+-OpenSSH_(?:for_Windows_)?(\S+)( \S+)?"), ("ssh", "Dropbear sshd", rb"^SSH-[\d.]+-dropbear(?:_(\S+))?"),
    ("ssh", "", rb"^SSH-[\d.]+-(\S+)"),
    ("ftp", "vsftpd", rb"^220 \(vsFTPd (\S+)\)"), ("ftp", "ProFTPD", rb"^220 ProFTPD (\S+)"), ("ftp", "FileZilla ftpd", rb"^220[- ]FileZilla Server (?:version )?(\S+)"),
    ("smtp", "Postfix smtpd", rb"^220[ -]\S+ ESMTP Postfix"), ("smtp", "Exim smtpd", rb"^220[ -]\S+ ESMTP Exim (\S+)"), ("smtp", "", rb"^220[ -][^\r\n]*SMTP"),
    ("ftp", "", rb"^220[ -][^\r\n]*FTP"), ("pop3", "Dovecot pop3d", rb"^\+OK Dovecot"), ("pop3", "", rb"^\+OK"),
    ("imap", "Dovecot imapd", rb"^\* OK [^\r\n]*Dovecot"), ("imap", "", rb"^\* OK"), ("vnc", "VNC", rb"^RFB (\d{3}\.\d{3})"),
    ("mysql", "MariaDB", rb"^.{3}\0\x0a(?:5\.5\.5-)?([\d.]+)-MariaDB"), ("mysql", "MySQL", rb"^.{3}\0\x0a(\d[\w.]*)(-[\w.~+-]+)?[^\0]*\0"), ("mysql", "MySQL", rb"^.{3}\0\xff.{2}[^\0]*(?:MySQL|not allowed to connect)"),
    ("telnet", "Linux telnetd", rb"^\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27"), ("telnet", "", rb"^\xff[\xfb-\xfe]"),
    ("irc", "UnrealIRCd", rb"^:\S+ NOTICE AUTH :\*\*\* Looking up your hostname\.\.\.\r\n"),                  # vx-12: the same greeting texts nmap -sV names
    ("exec", "netkit-rsh rexecd", rb"^\x01Where are you\?\n$"), ("shell", "Netkit rshd", rb"^\x01getnameinfo: Temporary failure in name resolution\n"),
    ("irc", "", rb"^:\S+ NOTICE (?:AUTH|\*) :"), ("exec", "", rb"^\x01Where are you\?"), ("shell", "", rb"^\x01getnameinfo: "),
    ("command prompt", "", rb"^[\w.-]+@[\w.-]+:[^\r\n]{0,200}[#$] ?$"), ("drb", "Ruby DRb", rb"^\0\0\0.\x04\x08.*DRb::DRb(?:ConnError|BadURI)(?:.{0,3000}?/ruby/(\d\.\d)/)?"), ("postgresql", "PostgreSQL", rb"^E.{4}S[A-Z]+\0.*C0A000\0"),
    ("redis", "Redis key-value store", rb"^-(?:ERR|DENIED)[^\r\n]*(?:unknown command|wrong number of arguments|Redis is running)"),
]
SERVERS = [("nginx", r"^nginx(?:/([\d.]+))?"), ("Apache httpd", r"^Apache(?:/([\d.]+)|(?![\w/-]))"), ("lighttpd", r"^lighttpd(?:/([\d.]+))?"), ("CUPS", r"^CUPS/([\d.]+)"),
           ("Microsoft IIS httpd", r"^Microsoft-IIS/([\d.]+)"), ("SimpleHTTPServer", r"^SimpleHTTP/([\d.]+)"), ("Jetty", r"^Jetty\(([\w.]+)\)"),
           ("Apache Tomcat/Coyote JSP engine", r"^Apache-Coyote/([\d.]+)")]
NOTE = {"UnrealIRCd": "named from its greeting text only; other IRC servers can greet the same way, and no version is said"}
SLOW = {21, 23, 25, 110, 143, 512, 513, 514, 587, 2121, 3306}              # they look up the name of the caller first, or print a greeting late
PATIENCE = 30.0
# a service that says "too many connections" to our 8 at a time: asked again alone after these pauses (IRC servers count about a minute)
BUSY = re.compile(r"(?i)^(?:ERROR :|421[ -]|-ERR )[^\r\n]*(?:too many|throttled|too fast)")
BUSY_PAUSES = (5.0, 65.0)
# only a remark for ports nobody answered on: what usually sits there, not what was seen
USUALLY = {513: "login (rlogin)", 514: "shell (rsh)", 3632: "distccd", 873: "rsync", 389: "LDAP", 1433: "Microsoft SQL Server", 1521: "Oracle", 3389: "remote desktop", 5672: "AMQP",
           6379: "Redis", 11211: "memcached", 27017: "MongoDB", 2181: "ZooKeeper"}


def allowed(target: str) -> str:
    """The address as text; ValueError for names and for addresses outside this computer and private networks."""
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        raise ValueError(f"{target!r} is not an IP address; names are not accepted, because they can lead anywhere") from None
    if address.is_unspecified or address.is_multicast or not (address.is_loopback or address.is_private and not address.is_reserved):
        raise ValueError(f"{target} is not this computer or a private address: refused")
    return str(address)


def ports(text: str | None, usual: tuple = COMMON) -> list:
    if not text:
        return list(usual)
    out = set()
    for part in text.split(","):
        found = re.fullmatch(r"\s*(\d{1,5})(?:-(\d{1,5}))?\s*", part, re.ASCII)
        low, high = (int(found[1]), int(found[2] or found[1])) if found else (0, 0)
        if not 1 <= low <= high <= 65535:
            raise ValueError(f"{part!r} is not a port or a range of ports")
        out.update(range(low, high + 1))
    if len(out) > MAX_PORTS:
        raise ValueError(f"at most {MAX_PORTS} ports at a time")
    return sorted(out)


def _listen(link, seconds: float) -> bytes:
    link.settimeout(seconds)
    got, end = b"", time.monotonic() + seconds
    try:
        while len(got) < MAX_ANSWER and time.monotonic() < end:
            more = link.recv(MAX_ANSWER - len(got))
            if not more:
                break
            got += more
            if b"\r\n\r\n" in got or not got.startswith(b"HTTP/") and (b"\n" in got or got[3:5] == b"\0\x0a"):
                break
    except (TimeoutError, OSError):
        pass
    return got


def identify(answer: bytes) -> dict:
    """{"service", "product", "version", "extra"} from the first answer; empty texts when it is not known."""
    none = {"service": "", "product": "", "version": "", "extra": ""}
    if answer.startswith(b"HTTP/"):
        head = answer.split(b"\r\n\r\n")[0].decode("latin-1")
        server = re.search(r"(?im)^server:[ \t]*([^\r\n]{1,200})", head)
        text = server[1].strip() if server else ""
        for product, rule in [*SERVERS, *tcpask.SERVERS]:
            hit = re.search(rule, text)
            if hit:
                return {"service": "http", "product": product, "version": hit[1] or "", "extra": text[hit.end():].strip()}
        return {**none, "service": "http", "extra": text}
    told = tcpask.greeting(answer)                                          # reva-final-11
    if told:
        return told
    for service, product, rule in SIGNS:
        hit = re.search(rule, answer, re.S)
        if hit:
            parts = [g.decode("latin-1").strip() if g else "" for g in hit.groups()]
            return {"service": service, "product": product, "version": parts[0] if parts else "",
                    "extra": parts[1] if len(parts) > 1 else NOTE.get(product, "")}
    return none


def rmi_ack(data: bytes) -> tuple | None:
    """(host, port) of a Java RMI answer: the letter N, then the caller's address and port as the server sees them."""
    if data[:1] != b"N" or len(data) < 3:
        return None
    n, = struct.unpack_from("!H", data, 1)
    if len(data) < 3 + n + 4:
        return None
    return data[3:3 + n].decode("latin-1"), struct.unpack_from("!I", data, 3 + n)[0]


def rmi_product(ack: tuple | None, port: int, caller_port: int | None = None) -> dict:
    """OpenJDK names the caller's own address and port (checked in the lab with rmiregistry); GNU Classpath's grmiregistry names
    "localhost" and its own port (Metasploitable 2; nmap -sV says the same). Anything else stays the general name."""
    out = {"service": "java-rmi", "product": "Java RMI registry or object", "version": "", "extra": ""}
    if ack and ack[0] in ("localhost", "127.0.0.1") and ack[1] == port and caller_port != port:
        return {**out, "product": "GNU Classpath grmiregistry",
                "extra": f"it calls the caller {ack[0]} with its own port {port}; OpenJDK names the caller's real address"}
    if ack:
        out["extra"] = f"it names the caller {ack[0]}, port {ack[1]}"
    return out


def _secure(address: str, port: int, seconds: float) -> tuple:
    """The answer inside TLS, and the TLS version. The certificate is not judged here."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection((address, port), seconds) as plain, context.wrap_socket(plain) as link:
        link.sendall(HTTP)
        return _listen(link, seconds), link.version()


def _rpc(program: int, version: int, procedure: int) -> bytes:
    body = struct.pack("!10I", 0x46524531, 0, 2, program, version, procedure, 0, 0, 0, 0)
    return struct.pack("!I", 0x80000000 | len(body)) + body


RPC = {100000: "rpcbind", 100003: "nfs", 100005: "mountd", 100021: "nlockmgr", 100024: "status", 100011: "rquotad", 100004: "ypserv", 100007: "ypbind", 100227: "nfs_acl", 100229: "nfs_acl"}
SMB = (lambda body: struct.pack("!I", len(body)) + body)(b"\xffSMB\x72" + bytes(4) + b"\x18\x01\x48" + bytes(12) + b"\xff\xff\x52\x46\0\0\0\0"
       + (lambda names: b"\0" + struct.pack("<H", len(names)) + names)(b"\x02NT LM 0.12\0\x02SMB 2.002\0\x02SMB 2.???\0"))


# vx-21: services that tell their name or version only after a question that is not safe; the reason is shown instead
NOT_ASKED = {3632: "distccd tells its version only in answer to a compile job, which would run its compiler; it is not sent (version not shown by the service)"}


def _one_record(data: bytes) -> bytes:
    """An RPC answer over TCP comes in fragments, each behind a 4-byte mark (RFC 5531 section 11: top bit "last", then the length).
    The bodies joined behind one mark; a long port mapper list is often sent in two (vx-21: Metasploitable's was read wrong before).
    A mark of 0 is the stand-in udpask puts before a UDP answer: left as it is."""
    mark = struct.unpack_from("!I", data)[0] if len(data) >= 4 else 0
    if not mark or mark & 0x80000000 and (mark & 0x7FFFFFFF) + 4 >= len(data):
        return data
    body, at = b"", 0
    while at + 4 <= len(data):
        mark = struct.unpack_from("!I", data, at)[0]
        body += data[at + 4:at + 4 + (mark & 0x7FFFFFFF)]
        at += 4 + (mark & 0x7FFFFFFF)
        if mark & 0x80000000:
            break
    return struct.pack("!I", 0x80000000 | len(body)) + body


def _read_rpc(data: bytes, program: int) -> dict:
    data = _one_record(data)
    if data[4:12] != b"FRE1\0\0\0\1" or struct.unpack_from("!II", data, 12) != (0, 0):
        raise ValueError("no RPC answer")
    state, extra, programs, at = struct.unpack_from("!I", data, 24)[0], "", [], 28
    if state not in (0, 2):
        return {"service": "RPC program", "product": "", "version": "", "extra": "which one is not known"}       # it speaks RPC, but is not the program we asked for
    if state == 2:
        extra = "versions {} to {}".format(*struct.unpack_from("!II", data, 28))
    elif state == 0 and program == 100000:
        while at + 20 <= len(data) and struct.unpack_from("!I", data, at)[0] == 1 and len(programs) < 500:
            number, version, kind, port = struct.unpack_from("!4I", data, at + 4)
            programs.append([RPC.get(number, f"RPC program {number}"), version, {6: "tcp", 17: "udp"}.get(kind, str(kind)), port])
            at += 20
        own = sorted({p[1] for p in programs if p[0] == "rpcbind"})                    # vx-21: the port mapper names its own versions too
        extra = "version " + ", ".join(map(str, own)) if own else ""
    return {"service": RPC[program], "product": "", "version": "", "extra": extra, **({"programs": programs} if programs else {})}


def _read_smb(data: bytes) -> dict:
    if data[4:8] == b"\xfeSMB":
        return {"service": "smb", "product": "", "version": "", "extra": f"SMB 2 or later, first offer {struct.unpack_from('<H', data, 72)[0]:#06x}"}
    if data[4:9] == b"\xffSMB\x72":
        return {"service": "smb", "product": "", "version": "", "extra": "SMB 1"}
    raise ValueError("no SMB answer")


def _read_dns_tcp(data: bytes) -> dict:
    return _read_dns(data[2:])


@lru_cache(1)
def _postgres_lines() -> list:
    return json.loads((Path(__file__).resolve().parents[2] / "data" / "postgres_lines.json").read_text(encoding="utf-8"))["rows"]


def _read_postgres(data: bytes) -> dict:
    """The refusal names the line of the source that refuses; each release has it somewhere else (nmap uses the
    same idea). Compilers name the first or the last line of that statement."""
    if data[:1] != b"E" or b"frontend protocol" not in data:
        raise ValueError("no PostgreSQL answer")
    place = re.search(rb"\0F(?:[^\0]*/)?([\w.]+)\0L(\d{1,6})\0", data)
    fits = [(a, b) for a, b, name, first, last in _postgres_lines() if name.encode() == place[1] and int(place[2]) in (first, last)] if place else []
    spans = [a if a == b else f"{a} - {b}" for a, b in fits]
    return {"service": "postgresql", "product": "PostgreSQL DB", "version": spans[0] if len(spans) == 1 else "", "extra": f"one of {', '.join(spans)}" if len(spans) > 1 else ""}


def _read_x11(data: bytes) -> dict:
    if data[:1] not in (b"\0", b"\1", b"\2") or data[2:4] != b"\x0b\0":
        raise ValueError("no X11 answer")
    return {"service": "X11", "product": "", "version": "", "extra": "lets callers in without a key" if data[0] == 1 else "access denied"}


def _starts(service: str, start: bytes, product: str = "", extra: str = ""):
    def read(data: bytes) -> dict:
        if not data.startswith(start):
            raise ValueError("another answer")
        return {"service": service, "product": product, "version": "", "extra": extra}
    return read


# (name, usual ports, what is sent, reader); none of them carries a name, a password or a command
PROBES = [
    ("DNS version question", {53}, lambda: (lambda q: struct.pack("!H", len(q)) + q)(_dns_query("version.bind", 16, 3)), _read_dns_tcp),
    ("question to the port mapper which programs it knows", {111}, lambda: _rpc(100000, 2, 4), lambda d: _read_rpc(d, 100000)),
    ("empty NFS call", {2049}, lambda: _rpc(100003, 0, 0), lambda d: _read_rpc(d, 100003)),
    ("SMB version offer", {139, 445}, lambda: SMB, _read_smb),
    ("PostgreSQL greeting without a name", {5432}, lambda: bytes((0, 0, 0, 8, 0, 4, 0, 0)), _read_postgres),
    ("Java RMI greeting", {1098, 1099}, lambda: b"JRMI\0\x02K", _starts("java-rmi", b"N\0", "Java RMI registry or object")),
    ("AJP ping", {8009}, lambda: bytes.fromhex("123400010a"), _starts("ajp13", b"AB\0\1\x09", "Apache Jserv")),
    ("X11 greeting without a name", {6000, 6001}, lambda: bytes.fromhex("6c000b000000000000000000"), _read_x11),
    ("LDAP question for the server's own entry (no login)", {389, 3268}, lambda: moreask.LDAP_QUESTION, moreask.read_ldap),                       # vx-16
    ("SQL Server PRELOGIN (before any login)", {1433}, moreask.tds_question, moreask.read_tds),
    ("MongoDB greeting (isMaster, no login)", {27017, 27018, 27019}, lambda: mongoask.GREETING, mongoask.read_greeting),        # reva-more-10
    *tcpask.PROBES,
]


def _ask(address: str, port: int, question: bytes, seconds: float) -> bytes:
    """One question on a new connection; the whole answer as far as it comes."""
    got, end = b"", time.monotonic() + seconds
    try:
        with socket.create_connection((address, port), seconds) as link:
            link.sendall(question)
            while len(got) < 65536 and time.monotonic() < end:
                link.settimeout(0.4 if got else max(0.05, end - time.monotonic()))
                more = link.recv(16384)
                if not more:
                    break
                got += more
    except OSError:
        pass
    return got


def look(address: str, port: int, seconds: float = 2.0, patience: float = PATIENCE) -> dict:
    """What one port says: its greeting (slow services get `patience`), then HTTP and TLS, then the other languages, then once more only waiting."""
    began = time.monotonic()
    out = _first(address, port, seconds, patience)
    if out["service"] == "munin" and not out["version"]:                       # its greeting has no version; its own question for it does
        with contextlib.suppress(ValueError):
            out.update(tcpask.munin(_ask(address, port, b"version\nquit\n", seconds)), asked="Munin question for its version")
    if out["state"] != "open" or out["service"] or out["greeting"] and not out["asked"].startswith(("HTTP", "TLS")):
        return out
    for what, usual, question, read in sorted(PROBES, key=lambda p: port not in p[1]):
        answer = _ask(address, port, question(), seconds)
        try:
            out.update(read(answer), asked=what, greeting=answer[:300].decode("latin-1"))
            if out["service"] == "ldap" and port in (636, 3269):
                out["ldap"]["starttls"] = None                                  # LDAP inside TLS: StartTLS is not needed
            if out["service"] == "mongodb":
                with contextlib.suppress(OSError, ValueError, IndexError, struct.error):
                    got = mongoask.version(address, port, seconds)
                    out["version"], out["asked"] = got["version"], what + " and buildInfo for its version (read only)"
                    if not got["version"]:
                        out["extra"] += "; version not shown by the service"
            if out["service"] == "java-rmi":
                out.update(rmi_product(rmi_ack(answer), port))
            if out["service"] == "smb":
                with contextlib.suppress(OSError, ValueError, IndexError, struct.error):
                    out["smb"] = smbask.ask(address, port, seconds)
                    out.update(smbask.named(out["smb"]), asked=what + " and the first half of a sign-in, without a name")
            return out
        except (ValueError, IndexError, struct.error):
            continue
    if port not in SLOW and not out["greeting"]:
        with contextlib.suppress(OSError), socket.create_connection((address, port), seconds) as link:
            answer = _listen(link, max(seconds, patience - (time.monotonic() - began)))
            if answer:
                return {**out, **identify(answer), "asked": "nothing sent", "greeting": answer[:300].decode("latin-1")}
    if port in USUALLY:
        out["extra"] = out["extra"] or f"not recognised; this port is usually {USUALLY[port]}" + (f"; {NOT_ASKED[port]}" if port in NOT_ASKED else "")
    return out


def _first(address: str, port: int, seconds: float, patience: float) -> dict:
    out = {"port": port, "state": "open", "greeting": "", "asked": "nothing sent", "tls": "", "service": "", "product": "", "version": "", "extra": ""}
    try:
        link = socket.create_connection((address, port), seconds)
    except ConnectionRefusedError:
        return {**out, "state": "closed"}
    except TimeoutError:
        return {**out, "state": "no answer"}
    except OSError as exc:
        return {**out, "state": f"not reached ({exc.strerror or type(exc).__name__})"}
    with link:
        answer = _listen(link, max(seconds, patience) if port in SLOW else seconds)
        if not answer:
            out["asked"] = "HTTP HEAD request"
            try:
                link.sendall(HTTP)
                answer = _listen(link, max(seconds, min(12.0, patience)))
            except OSError:
                answer = b""
    if not answer or answer[:2] == b"\x15\x03" or answer.startswith(b"HTTP/") and b" 400 " in answer[:20]:
        try:
            inside, version = _secure(address, port, seconds)
            answer, out["tls"], out["asked"] = inside or answer, version, "TLS greeting, then HTTP HEAD request"
        except (OSError, ValueError):
            pass
    out.update(identify(answer), greeting=answer[:300].decode("latin-1"))
    return out


# ------------------------------------------------------------------------------------------------ UDP (va-08)
UDP_COMMON = udpask.COMMON


def _dns_query(name: str, kind: int, group: int, number: int = 0x4652) -> bytes:
    return struct.pack(">6H", number, 0, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">2H", kind, group)


def _dns_name(data: bytes, at: int) -> tuple:
    parts, after, jumps = [], None, 0
    while data[at]:
        if data[at] >= 0xC0:
            after, at, jumps = after or at + 2, int.from_bytes(data[at:at + 2], "big") & 0x3FFF, jumps + 1
            if jumps > 20:
                raise ValueError("a name points in a circle")
            continue
        parts.append(data[at + 1:at + 1 + data[at]].decode("latin-1"))
        at += 1 + data[at]
    return ".".join(parts), after or at + 1


def _dns(data: bytes) -> tuple:
    """(response code, [(type, text)]) of a DNS answer."""
    number, flags, questions, answers = struct.unpack_from(">4H", data)
    if number not in (0x4652, 0) or not flags & 0x8000 or flags >> 11 & 15 or questions > 1:
        raise ValueError("no DNS answer")
    at, out = 12, []
    for _ in range(questions):
        at = _dns_name(data, at)[1] + 4
    for _ in range(min(answers, 100)):
        at = _dns_name(data, at)[1]
        kind, _group, _ttl, size = struct.unpack_from(">HHIH", data, at)
        at += 10
        out.append((kind, _dns_name(data, at)[0] if kind == 12 else data[at + 1:at + 1 + data[at]].decode("latin-1") if kind == 16 and size else ""))
        at += size
    return flags & 15, out


def _read_dns(data: bytes) -> dict:
    code, rows = _dns(data)
    text = next((t for k, t in rows if k == 16), "")
    for product, rule in (("dnsmasq", r"^dnsmasq-(\S+)"), ("Unbound", r"^unbound (\S+)"), ("PowerDNS", r"^PowerDNS [A-Za-z ]*([\d.]+)"), ("ISC BIND", r"^(9\.\d+\.\S+)")):
        hit = re.search(rule, text)
        if hit:
            return {"service": "domain", "product": product, "version": hit[1], "extra": text[hit.end():].strip()}
    return {"service": "domain", "product": "", "version": "", "extra": text or f"gives no version (answer code {code})"}


def _read_mdns(data: bytes) -> dict:
    _code, rows = _dns(data)
    names = sorted({t for k, t in rows if k == 12 and t})
    if names and not any("._tcp" in n or "._udp" in n for n in names):
        return {"service": "mdns", "product": "DNS-based service discovery", "version": "", "extra": "calls itself " + ", ".join(names)}
    if not names:
        raise ValueError("no list of services")
    return {"service": "mdns", "product": "DNS-based service discovery", "version": "", "extra": "offers " + ", ".join(names)}


def _read_ntp(data: bytes) -> dict:
    if len(data) < 48 or data[0] & 7 != 4 or data[24:32] != NTP[40:48]:
        raise ValueError("no NTP answer")
    return {"service": "ntp", "product": f"NTP v{data[0] >> 3 & 7}", "version": "", "extra": f"stratum {data[1]}" + (" (its clock is not synchronised)" if data[0] >> 6 == 3 else "")}


def _ber(data: bytes, at: int) -> tuple:
    size, at = data[at + 1], at + 2
    if size & 0x80:
        n = size & 0x7F
        size, at = int.from_bytes(data[at:at + n], "big"), at + n
    if at + size > len(data):
        raise ValueError("cut short")
    return data[at:at + size], at + size


def _read_snmp(data: bytes) -> dict:
    body = _ber(data, 0)[0]
    version, at = _ber(body, 0)
    if data[0] != 0x30 or version != b"\3":
        raise ValueError("no SNMP version 3 answer")
    security = _ber(body, _ber(body, at)[1])[0]
    engine = _ber(_ber(security, 0)[0], 0)[0]
    maker = int.from_bytes(engine[:4], "big") & 0x7FFFFFFF
    return {"service": "snmp", "product": "net-snmp" if maker == 8072 else "", "version": "", "extra": f"SNMP version 3, engine id {engine[:40].hex()} (maker number {maker})"}


NTP = b"\xe3" + bytes(39) + b"ForensRE"                                  # client question, version 4; the eight letters come back in the answer
SNMP = bytes.fromhex("303a020103300f02024a69020300ffe30401040201030410300e0400020100020100040004000400301204000400a00c020237f00201000201003000")
UDP = {"DNS version question": (_dns_query("version.bind", 16, 3), _read_dns), "NTP client question": (NTP, _read_ntp),
       "SNMP version 3 question without a name or password": (SNMP, _read_snmp), "question for the services offered (mDNS)": (_dns_query("_services._dns-sd._udp.local", 12, 1, 0), _read_mdns)}
USUAL = {53: 0, 123: 1, 161: 2, 5353: 3}


def _mdns_name(address: str) -> bytes:
    """Who has this address? A responder that offers no service still knows its own name."""
    return _dns_query(ipaddress.ip_address(address.partition("%")[0]).reverse_pointer, 12, 1, 0)


def _from_another_port(address: str, port: int, question: bytes, seconds: float) -> bytes | None:
    """TFTP answers from a new port; only answers of the asked address count."""
    with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM) as link:
        end = time.monotonic() + seconds
        link.sendto(question, (address, port))
        while (left := end - time.monotonic()) > 0:
            link.settimeout(left)
            try:
                answer, who = link.recvfrom(MAX_ANSWER)
            except (TimeoutError, OSError):
                return None
            if who[0] == address:
                return answer
    return None


def look_udp(address: str, port: int, seconds: float = 2.0) -> dict:
    """The question that is usual for the port, twice; other ports get a few kinds one after another. UDP has no greeting: silence can mean open or filtered."""
    out = {"port": port, "protocol": "udp", "state": "no answer", "greeting": "", "asked": "", "tls": "", "service": "", "product": "", "version": "", "extra": ""}
    order = [(what, *UDP[what]) for what in UDP]
    if port in USUAL:
        order.insert(0, order.pop(USUAL[port]))
    if port == 5353:
        order.insert(1, ("question for its own name (mDNS)", _mdns_name(address), _read_mdns))
    if port == 67:                                                       # vx-16: DHCPINFORM, from port 68; takes no address
        return moreask.ask_dhcp(address, seconds)
    if port == 547:                                                      # vx-20: DHCP for IPv6, Information-request from port 546; takes no address
        return moreask.ask_dhcp6(address, seconds)
    if port == 5355:                                                     # vx-16: LLMNR, which name has this address
        order = [("LLMNR question for its own name", moreask.llmnr_question(address), moreask.read_llmnr)] * 2
        got = _ask_order(address, port, out, order, seconds)
        if got["state"] != "open" or not got["service"]:
            tcp = moreask.ask_llmnr_tcp(address, seconds)
            if tcp:
                return {**out, "state": "open", "asked": "LLMNR question for its own name (over TCP, after no answer over UDP)", **tcp}
        return got
    if port in udpask.USUAL:
        what = udpask.USUAL[port]
        question, read = udpask.MORE[what][1:]
        question = question(address) if callable(question) else question
        if port == 69:
            answer = _from_another_port(address, port, question, seconds)
            if answer:
                try:
                    return {**out, "state": "open", "asked": what, "greeting": answer[:300].decode("latin-1"), **read(answer)}
                except (ValueError, IndexError, struct.error):
                    out.update(state="open", asked=what, greeting=answer[:300].decode("latin-1"))
        order = ([] if port == 69 else [(what, question, read)] * 2) + order[:1]                       # asked twice, because a letter can get lost; the last one is another language
    return _ask_order(address, port, out, order, seconds)


def _ask_order(address: str, port: int, out: dict, order: list, seconds: float) -> dict:
    out = dict(out)
    for what, question, read in order:
        with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM) as link:
            link.settimeout(seconds)
            try:
                link.connect((address, port))
                link.send(question)
                answer = link.recv(MAX_ANSWER)
            except (ConnectionRefusedError, ConnectionResetError):
                return {**out, "state": "closed"}
            except TimeoutError:
                continue
            except OSError as exc:
                return {**out, "state": f"not reached ({exc.strerror or type(exc).__name__})"}
        out.update(state="open", asked=what, greeting=answer[:300].decode("latin-1"))
        try:
            return {**out, **read(answer)}
        except (ValueError, IndexError, struct.error):
            continue
    return out


def closed_after_all(address: str, silent: list, pause: float = 1.1, most: int = 40) -> set:
    """Many systems say "closed" only once per second. So the silent ports get one more small letter each, slowly; returns those that are closed."""
    out = set()
    for port in silent[:most]:
        time.sleep(pause)
        with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM) as link:
            link.settimeout(pause / 2)
            with contextlib.suppress(OSError):
                link.connect((address, port))
                try:
                    link.send(b"\r\n")
                    link.recv(MAX_ANSWER)
                except (ConnectionRefusedError, ConnectionResetError):
                    out.add(port)
    return out


def settle(rows: list, address: str) -> list:
    """Asks again about silent UDP ports, when this computer has shown that it says "closed"."""
    udp = [r for r in rows if r["protocol"] == "udp"]
    if any(r["state"] == "closed" for r in udp):
        gone = closed_after_all(address, [r["port"] for r in udp if r["state"] == "no answer"])
        for r in udp:
            if r["port"] in gone and r["state"] == "no answer":
                r["state"] = "closed"
    return rows


def scan_udp(target: str, wanted: list, seconds: float = 2.0) -> list:
    address = allowed(target)
    with ThreadPoolExecutor(8) as pool:
        return settle(list(pool.map(lambda p: look_udp(address, p, seconds), wanted)), address)


def scan(target: str, wanted: list, seconds: float = 2.0) -> list:
    """All wanted ports, 8 at a time, so one slow service does not hold up the others."""
    address = allowed(target)
    with ThreadPoolExecutor(8) as pool:
        rows = list(pool.map(lambda p: look(address, p, seconds), wanted))
    return known_by_mapper(ask_busy_again(rows, lambda row: look(address, row["port"], seconds)))


def busy(row: dict) -> bool:
    return row["state"] == "open" and row.get("protocol") != "udp" and not row["service"] and bool(BUSY.match(row["greeting"]))


def ask_busy_again(rows: list, again) -> list:
    """Services that turned us away because too many connections came at once are asked again, one after another, when all others are done.
    Without this the result depended on which connection was first. again(row) asks one port once more. Who refuses to the end stays open and unnamed, and the row says why."""
    waited = 0.0
    for pause in BUSY_PAUSES:
        if not any(map(busy, rows)):
            return rows
        time.sleep(pause)
        waited += pause
        for i, row in enumerate(rows):
            if busy(row):
                new = again(row)
                if new["state"] == "open" and new["greeting"]:                  # gone or silent now: the first answer stays
                    rows[i] = {**new, "asked": f"{new['asked']}; asked again after {waited:.0f} s, because it first refused (too many connections)"}
    for row in rows:
        if busy(row):
            row["extra"] = "refused: too many connections from this computer; not identified"
    return rows


def known_by_mapper(rows: list) -> list:
    """Ports that stayed unnamed but stand in the list of the port mapper of the same computer get that name; it is what the mapper says."""
    for mapper in [r for r in rows if r.get("programs")]:
        for row in rows:
            if row.get("address") == mapper.get("address") and row["state"] == "open" and row["service"] in ("", "RPC program"):
                hits = [p for p in mapper["programs"] if p[2:] == [row.get("protocol") or "tcp", row["port"]]]
                if hits:
                    row.update(service=hits[0][0], extra="version " + ", ".join(sorted({str(p[1]) for p in hits})), asked=f"named by the port mapper on port {mapper['port']}")
    return rows
