"""Safe questions for four more services (vx-16): LDAP over TCP, Microsoft SQL Server, LLMNR and DHCP. Each one only asks what a server
tells anybody who connects, without a name or a password:
- LDAP: one search for the server's own entry (the "root DSE", RFC 4512 section 5.1), as every LDAP client does first;
- SQL Server: the PRELOGIN message (MS-TDS 2.2.6.5), which the server answers before any login with its version and encryption;
- LLMNR (RFC 4795): "which name belongs to this address?", the question Windows and systemd-resolved answer for their own name;
- DHCP: DHCPINFORM (RFC 2131 section 3.4), the message for a computer that already has an address and only asks for the other settings;
  no address is handed out or taken. It needs port 68, which only an administrator may open on Linux.
- DHCP for IPv6 (vx-20): Information-request (RFC 8415 section 18.2.6) to port 547, from port 546: the same idea, settings only.
Analogy: knocking and reading the name plate, the opening hours and whether the door has a lock; nobody goes in.
"""
from __future__ import annotations

import ipaddress
import os
import socket
import struct
import time

# ------------------------------------------------------------------------------------------------ BER, as small as LDAP needs it


def _tlv(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    n = len(body)
    size = bytes([n]) if n < 0x80 else bytes([0x80 | len(n.to_bytes((n.bit_length() + 7) // 8, "big"))]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + size + body


def _ber(data: bytes, at: int = 0) -> tuple:
    """(tag, body, next position); ValueError when cut short."""
    if at + 2 > len(data):
        raise ValueError("cut short")
    tag, n, at = data[at], data[at + 1], at + 2
    if n & 0x80:
        width = n & 0x7F
        if not 0 < width <= 4 or at + width > len(data):
            raise ValueError("length")
        n, at = int.from_bytes(data[at:at + width], "big"), at + width
    if at + n > len(data):
        raise ValueError("cut short")
    return tag, data[at:at + n], at + n


def _parts(data: bytes) -> list:
    out, at = [], 0
    while at < len(data):
        tag, body, at = _ber(data, at)
        out.append((tag, body))
    return out


def _text(data: bytes, most: int = 200) -> str:
    return "".join(c if c.isprintable() else "?" for c in data[:most].decode("utf-8", "replace"))


ROOT_NAMES = (b"*", b"+")                                           # all attributes and all operational ones (RFC 3673); short, as every question here
LDAP_QUESTION = _tlv(0x30, b"\2\1\1", _tlv(0x63, _tlv(4), b"\x0a\1\0", b"\x0a\1\0", b"\2\1\0", b"\2\1\x0a", b"\1\1\0", _tlv(0x87, b"objectClass"),
                                          _tlv(0x30, *(_tlv(4, n) for n in ROOT_NAMES))))
STARTTLS = "1.3.6.1.4.1.1466.20037"
WEAK_SASL = {"DIGEST-MD5": "RFC 6331 moved DIGEST-MD5 to historic", "CRAM-MD5": "draft-ietf-sasl-crammd5-to-historic: CRAM-MD5 is not to be used any more",
             "NTLM": "Microsoft deprecates NTLM (2024)", "PLAIN": "PLAIN sends the password as it is; safe only inside TLS", "LOGIN": "LOGIN sends the password as it is; safe only inside TLS"}
RESULTS = {0: "success", 1: "operations error", 2: "protocol error", 32: "no such object", 48: "inappropriate authentication", 49: "invalid credentials", 50: "insufficient access rights",
           53: "unwilling to perform"}


def read_ldap(data: bytes) -> dict:
    """The answer to LDAP_QUESTION: entries of message 1, then the result. Row fields plus "ldap" facts."""
    told, result, at = {}, None, 0
    while at < len(data) and result is None:
        tag, body, at = _ber(data, at)
        parts = _parts(body)
        if tag != 0x30 or len(parts) < 2 or parts[0] != (2, b"\1"):
            raise ValueError("not LDAP")
        kind, inner = parts[1]
        if kind == 0x64:                                                 # an entry
            for _, attribute in _parts(_parts(inner)[1][1]):
                name, values = _parts(attribute)[:2]
                told.setdefault(_text(name[1]), []).extend(_text(v) for _, v in _parts(values[1])[:200])
        elif kind == 0x65:                                               # the result
            result = int.from_bytes(_parts(inner)[0][1], "big")
        elif kind != 0x73:                                               # a reference may come in between
            raise ValueError("not LDAP")
    if result is None and not told:
        raise ValueError("not LDAP")
    lower = {k.lower(): v for k, v in told.items()}
    get = lambda name: lower.get(name.lower(), [])                       # noqa: E731
    sasl, extensions, controls = get("supportedSASLMechanisms"), get("supportedExtension"), get("supportedControl")
    vendor = (get("vendorName") or [""])[0]
    product = vendor or ("OpenLDAP (from its own control numbers; it does not tell its name)" if any(c.startswith("1.3.6.1.4.1.4203.") for c in controls + extensions) else
                         "Microsoft Active Directory (from its own control numbers)" if any(c.startswith("1.2.840.113556.1.4.") for c in controls) and get("domainControllerFunctionality") else "")
    facts = {"result": RESULTS.get(result, f"code {result}") if result is not None else "no result came", "naming": get("namingContexts")[:20], "versions": get("supportedLDAPVersion"),
             "sasl": sasl, "weak_sasl": [m for m in sasl if m.upper() in WEAK_SASL], "starttls": STARTTLS in extensions, "extensions": extensions[:50], "controls": controls[:50],
             "vendor": vendor, "vendor_version": (get("vendorVersion") or [""])[0], "dns_name": (get("dnsHostName") or [""])[0], "told": bool(told)}
    extra = "; ".join(x for x in (
        f"naming contexts {', '.join(facts['naming'][:5])}" if facts["naming"] else "", f"LDAP versions {', '.join(facts['versions'])}" if facts["versions"] else "",
        f"SASL {', '.join(sasl[:12])}" if sasl else "", "StartTLS offered" if facts["starttls"] else "StartTLS not offered", f"host name {facts['dns_name']}" if facts["dns_name"] else "",
        "" if told else f"own entry not shown ({facts['result']})") if x)
    return {"service": "ldap", "product": product, "version": facts["vendor_version"], "extra": extra, "ldap": facts}


# ------------------------------------------------------------------------------------------------ SQL Server PRELOGIN (MS-TDS)
def tds_question() -> bytes:
    """PRELOGIN with VERSION, ENCRYPTION (we say 'off': the server then tells what it can), INSTOPT (empty name), THREADID, MARS, then the end mark."""
    options = [(0, bytes(6)), (1, b"\0"), (2, b"\0"), (3, bytes(4)), (4, b"\0")]
    head_size = 5 * len(options) + 1
    table, body, at = b"", b"", head_size
    for kind, value in options:
        table += struct.pack(">BHH", kind, at, len(value))
        body += value
        at += len(value)
    payload = table + b"\xff" + body
    return struct.pack(">BBHHBB", 0x12, 1, 8 + len(payload), 0, 0, 0) + payload


ENCRYPTION = {0: "off (only the login is encrypted)", 1: "on", 2: "not supported (nothing is encrypted, not even the password)", 3: "required"}
YEARS = {8: "2000", 9: "2005", 10: "2008", 11: "2012", 12: "2014", 13: "2016", 14: "2017", 15: "2019", 16: "2022", 17: "2025"}


def read_tds(data: bytes) -> dict:
    """The server's PRELOGIN answer (a packet of type 4): its version and what it says about encryption."""
    if len(data) < 9 or data[0] != 4 or struct.unpack_from(">H", data, 2)[0] > len(data) or struct.unpack_from(">H", data, 2)[0] < 9:
        raise ValueError("not a TDS answer")
    payload, at, got = data[8:struct.unpack_from(">H", data, 2)[0]], 0, {}
    while at < len(payload) and payload[at] != 0xFF:
        if at + 5 > len(payload):
            raise ValueError("TDS options cut short")
        kind, start, size = struct.unpack_from(">BHH", payload, at)
        if start + size > len(payload):
            raise ValueError("TDS option outside the packet")
        got[kind] = payload[start:start + size]
        at += 5
    if 0 not in got or len(got[0]) < 6:
        raise ValueError("no version in the TDS answer")
    major, minor, build = got[0][0], got[0][1], struct.unpack_from(">H", got[0], 2)[0]
    version = f"{major}.{minor:02d}.{build}.{struct.unpack_from('>H', got[0], 4)[0]:02d}" if major else ""        # as nmap reads it
    encryption = ENCRYPTION.get(got.get(1, b"\xff")[:1][0] if got.get(1) else -1, "not told")
    name = f"Microsoft SQL Server {YEARS.get(major, '')}{' R2' if (major, minor) == (10, 50) else ''}".rstrip()
    facts = {"version": version, "major": major, "minor": minor, "build": build, "encryption": encryption.split(" (")[0], "mars": got.get(4, b"")[:1] == b"\1"}
    return {"service": "ms-sql-s", "product": name, "version": version, "extra": f"encryption {encryption}" + ("; MARS on" if facts["mars"] else ""), "mssql": facts}


# ------------------------------------------------------------------------------------------------ LLMNR
def llmnr_question(address: str, number: int = 0x4652) -> bytes:
    """Who has this address? (a PTR question for its reverse name, RFC 4795 section 2.4)."""
    name = ipaddress.ip_address(address.partition("%")[0]).reverse_pointer
    return struct.pack(">6H", number, 0, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".")) + b"\0" + struct.pack(">HH", 12, 1)


def _name(data: bytes, at: int, depth: int = 0) -> tuple:
    labels = []
    while True:
        if at >= len(data) or depth > 20:
            raise ValueError("name cut short")
        n = data[at]
        if n == 0:
            return ".".join(labels), at + 1
        if n & 0xC0 == 0xC0:
            if at + 2 > len(data):
                raise ValueError("name cut short")
            return ".".join(labels + [_name(data, struct.unpack_from(">H", data, at)[0] & 0x3FFF, depth + 1)[0]]).strip("."), at + 2
        labels.append(data[at + 1:at + 1 + n].decode("ascii", "replace"))
        at += 1 + n


def read_llmnr(data: bytes) -> dict:
    if len(data) < 12 or not data[2] & 0x80 or data[:2] != b"FR":
        raise ValueError("not an LLMNR answer to our question")
    count, answers = struct.unpack_from(">H", data, 4)[0], struct.unpack_from(">H", data, 6)[0]
    at, names = 12, []
    for _ in range(count):
        _, at = _name(data, at)
        at += 4
    for _ in range(min(answers, 20)):
        _, at = _name(data, at)
        kind, _, _, size = struct.unpack_from(">HHIH", data, at)
        at += 10
        if kind == 12:
            names.append(_name(data, at)[0])
        at += size
    return {"service": "llmnr", "product": "", "version": "", "extra": f"answers for its own name: {', '.join(names[:5]) or 'no name in the answer'}", "llmnr": {"names": names[:5]}}


def ask_llmnr_tcp(address: str, seconds: float = 2.0, port: int = 5355) -> dict | None:
    """The same question over TCP to port 5355 (RFC 4795 section 2.4): systemd-resolved answers UDP only on the group address, TCP to its own."""
    question = llmnr_question(address)
    try:
        with socket.create_connection((address, port), seconds) as link:
            link.settimeout(seconds)
            link.sendall(struct.pack(">H", len(question)) + question)
            got = b""
            while len(got) < 2 or len(got) < 2 + struct.unpack_from(">H", got)[0]:
                more = link.recv(4096)
                if not more:
                    break
                got += more
    except OSError:
        return None
    try:
        return {**read_llmnr(got[2:]), "greeting": got[2:302].decode("latin-1")}
    except (ValueError, IndexError, struct.error):
        return None


# ------------------------------------------------------------------------------------------------ DHCP
DHCP_NAMES = {1: "subnet mask", 28: "broadcast address", 3: "router", 6: "name servers", 12: "host name", 15: "domain", 42: "time servers", 44: "NetBIOS name servers", 51: "lease time", 54: "server",
              66: "TFTP server", 67: "boot file", 119: "search domains", 121: "routes", 252: "proxy settings (WPAD)"}


def dhcp_question(own: str, number: int) -> bytes:
    """DHCPINFORM from `own` (RFC 2131 section 4.4.3): ciaddr filled in, no address asked for; option 55 lists what we would like to know."""
    head = struct.pack(">BBBBIHH", 1, 1, 6, 0, number, 0, 0) + socket.inet_aton(own) + bytes(12) + b"\x02\x00\x5e\x46\x52\x45" + bytes(10) + bytes(192)
    return head + b"\x63\x82\x53\x63" + bytes((53, 1, 8, 55, 10, 1, 3, 6, 12, 15, 42, 44, 66, 119, 252, 255))


def read_dhcp(data: bytes, number: int | None = None) -> dict:
    if len(data) < 240 or data[0] != 2 or data[236:240] != b"\x63\x82\x53\x63" or number is not None and struct.unpack_from(">I", data, 4)[0] != number:
        raise ValueError("not a DHCP answer to our question")
    at, told = 240, {}
    while at < len(data) and data[at] != 255:
        if data[at] == 0:
            at += 1
            continue
        if at + 2 > len(data) or at + 2 + data[at + 1] > len(data):
            raise ValueError("DHCP options cut short")
        told[data[at]], at = data[at + 2:at + 2 + data[at + 1]], at + 2 + data[at + 1]
    if told.get(53, b"")[:1] not in (b"\5", b"\6"):
        raise ValueError("not a DHCP reply")

    def show(code: int, value: bytes) -> str:
        if code in (1, 3, 6, 28, 42, 44, 54) and value and len(value) % 4 == 0:
            return ", ".join(socket.inet_ntoa(value[i:i + 4]) for i in range(0, len(value), 4))
        if code == 51 and len(value) == 4:
            return f"{struct.unpack('>I', value)[0]} s"
        return _text(value, 120)
    settings = {DHCP_NAMES[c]: show(c, v) for c, v in told.items() if c in DHCP_NAMES}
    kind = "DHCPACK" if told[53][:1] == b"\5" else "DHCPNAK"
    return {"service": "dhcps", "product": "", "version": "", "extra": f"{kind}; " + ("; ".join(f"{k} {v}" for k, v in settings.items()) or "no settings told"), "dhcp": {"reply": kind, **settings}}


def ask_dhcp(address: str, seconds: float = 2.0) -> dict:
    """One DHCPINFORM to the server at `address`, port 67, from port 68. {"state", "asked", ...}; state "not asked" when port 68 cannot be opened."""
    out = {"port": 67, "protocol": "udp", "state": "no answer", "greeting": "", "asked": "DHCPINFORM (asks for settings, takes no address)", "tls": "", "service": "", "product": "", "version": "", "extra": ""}
    if ":" in address:
        return {**out, "state": "not asked", "extra": "DHCP for IPv6 is asked on port 547 (--udp 547), not on 67"}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect((address, 67))
        own = probe.getsockname()[0]
    number = int.from_bytes(os.urandom(4), "big")
    link = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        link.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            link.bind((own, 68))
        except OSError as exc:
            return {**out, "state": "not asked", "extra": f"port 68 could not be opened ({exc.strerror or exc}): on Linux only an administrator may; on Windows the DHCP client may hold it"}
        end = time.monotonic() + seconds
        link.sendto(dhcp_question(own, number), (address, 67))
        while (left := end - time.monotonic()) > 0:
            link.settimeout(left)
            try:
                answer, who = link.recvfrom(4096)
            except (TimeoutError, OSError):
                break
            try:
                return {**out, "state": "open", "greeting": answer[:300].decode("latin-1"), **read_dhcp(answer, number), "dhcp_from": who[0]}
            except (ValueError, IndexError, struct.error):
                continue
    finally:
        link.close()
    return out


# ------------------------------------------------------------------------------------------------ DHCP for IPv6 (vx-20)
DHCP6_KINDS = {7: "Reply"}                                                 # the only answer to an Information-request (RFC 8415 section 18.3.6)
DHCP6_STATUS = {0: "Success", 1: "UnspecFail", 2: "NoAddrsAvail", 3: "NoBinding", 4: "NotOnLink", 5: "UseMulticast", 6: "NoPrefixAvail"}
DUID = b"\x00\x03\x00\x01\x02\x00\x5e\x46\x52\x45"                    # DUID-LL with the made-up hardware address of dhcp_question


def dhcp6_question(number: int) -> bytes:
    """Information-request (RFC 8415 sections 18.2.6, 21.2, 21.7, 21.9): our client id, the options we would like to know (name
    servers 23, search domains 24, SNTP 31, refresh time 32, NTP 56) and the elapsed time 0. No IA_NA or IA_PD: no address is asked for."""
    wanted = struct.pack(">5H", 23, 24, 31, 32, 56)
    return (bytes((11,)) + number.to_bytes(3, "big") + struct.pack(">HH", 1, len(DUID)) + DUID + struct.pack(">HH", 6, len(wanted)) + wanted
            + struct.pack(">HHH", 8, 2, 0))


def _dns_names(value: bytes) -> list:
    """Names written as labels (RFC 1035 section 3.1, without compression), one after another."""
    out, at, labels = [], 0, []
    while at < len(value):
        size = value[at]
        if size == 0:
            out.append(".".join(labels))
            labels, at = [], at + 1
            continue
        if size > 63 or at + 1 + size > len(value):
            raise ValueError("a name in the answer is cut short")
        labels.append(value[at + 1:at + 1 + size].decode("ascii", "replace"))
        at += 1 + size
    if labels:
        out.append(".".join(labels))
    return out


def _addresses6(value: bytes) -> str:
    if len(value) % 16:
        raise ValueError("an address list of a wrong length")
    return ", ".join(str(ipaddress.IPv6Address(value[i:i + 16])) for i in range(0, len(value), 16))


def read_dhcp6(data: bytes, number: int | None = None) -> dict:
    if len(data) < 4 or data[0] not in DHCP6_KINDS or number is not None and int.from_bytes(data[1:4], "big") != number:
        raise ValueError("not a DHCPv6 answer to our question")
    told, at = {}, 4
    while at < len(data):
        if at + 4 > len(data):
            raise ValueError("DHCPv6 options cut short")
        code, size = struct.unpack_from(">HH", data, at)
        if at + 4 + size > len(data):
            raise ValueError("DHCPv6 options cut short")
        told.setdefault(code, data[at + 4:at + 4 + size])
        at += 4 + size
    out = {"reply": DHCP6_KINDS[data[0]]}
    if 2 in told:
        out["server id"] = told[2][:64].hex()
    if 1 in told and told[1] != DUID:
        raise ValueError("the answer is for another client")
    if 13 in told and len(told[13]) >= 2:
        code = struct.unpack_from(">H", told[13])[0]
        out["status"] = f"{code} {_text(told[13][2:], 80) or DHCP6_STATUS.get(code, '')}".strip()
    if 23 in told:
        out["name servers"] = _addresses6(told[23])
    if 24 in told:
        out["search domains"] = ", ".join(_dns_names(told[24]))
    if 31 in told:
        out["time servers (SNTP)"] = _addresses6(told[31])
    if 56 in told:                                                          # RFC 5908: sub-options 1 address, 2 multicast address, 3 name
        names, sub = [], told[56]
        while len(sub) >= 4:
            kind, size = struct.unpack_from(">HH", sub)
            body, sub = sub[4:4 + size], sub[4 + size:]
            names.append(str(ipaddress.IPv6Address(body)) if kind in (1, 2) and len(body) == 16 else ".".join(_dns_names(body)) if kind == 3 else "")
        out["time servers (NTP)"] = ", ".join(n for n in names if n)
    if 32 in told and len(told[32]) == 4:
        out["refresh time"] = f"{struct.unpack('>I', told[32])[0]} s"
    shown = "; ".join(f"{k} {v}" for k, v in out.items() if k not in ("reply", "server id")) or "no settings told"
    return {"service": "dhcpv6-server", "product": "", "version": "", "extra": f"{out['reply']}; {shown}", "dhcp6": out}


GROUP6 = "ff02::1:2"                                                       # All_DHCP_Relay_Agents_and_Servers (RFC 8415 section 7.1)


def relay_hint(row: dict, who: str) -> str | None:
    """reva-more-10: a relay passes the question on to a server elsewhere and gives its answer back from its own address. When the
    server's identifier holds a network card address (DUID-LLT or DUID-LL of Ethernet, RFC 8415 section 11) and the answer came from a
    link-local address made from another card's address (EUI-64, RFC 4291 appendix A), say so. Only a hint, with both causes named: a server
    with two cards makes one identifier and answers from either card (seen in the lab, reva-more-10), and the identifier is kept when a card
    is changed. None when nothing can be said."""
    duid = bytes.fromhex((row.get("dhcp6") or {}).get("server id", ""))
    kind = int.from_bytes(duid[:2], "big") if len(duid) >= 4 else None
    card = duid[8:] if kind == 1 else duid[4:] if kind == 3 else b""
    if duid[2:4] != b"\0\1" or len(card) != 6:
        return None
    try:
        own = ipaddress.IPv6Address(who.split("%")[0]).packed
    except ValueError:
        return None
    if own[:8] != bytes.fromhex("fe80000000000000") or own[11:13] != b"\xff\xfe":
        return None
    answered = bytes((own[8] ^ 2,)) + own[9:11] + own[13:16]
    if answered == card:
        return None
    return (f"the server's identifier holds the network card {card.hex(':')}, but the answer came from the card {answered.hex(':')}: either a relay "
            "passed the question on to a server elsewhere, or the server has more than one card (or a changed card); the answer does not say which")


def _one6(target: tuple, to: tuple, number: int, seconds: float, out: dict) -> dict | None:
    """Send one question to `to`; the first answer from the target's address that reads right, else None; {"state": "not asked"} on errors."""
    link = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        link.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            link.bind(("::", 546, 0, target[3]))
        except OSError as exc:
            return {**out, "state": "not asked", "extra": f"port 546 could not be opened ({exc.strerror or exc}): on Linux only an administrator may; on Windows the DHCP client may hold it"}
        end = time.monotonic() + seconds
        try:
            link.sendto(dhcp6_question(number), to)
        except OSError as exc:
            return {**out, "state": "not asked", "extra": f"the question could not be sent ({exc.strerror or exc})"}
        while (left := end - time.monotonic()) > 0:
            link.settimeout(left)
            try:
                answer, who = link.recvfrom(4096)
            except (TimeoutError, OSError):
                return None
            if ipaddress.IPv6Address(who[0].split("%")[0]) != ipaddress.IPv6Address(target[0].split("%")[0]):
                continue                                                    # another server on the link: not shown
            try:
                got = {**out, "state": "open", "greeting": answer[:300].decode("latin-1"), **read_dhcp6(answer, number), "dhcp_from": who[0]}
            except (ValueError, IndexError, struct.error):
                continue
            hint = relay_hint(got, who[0])
            if hint:
                got["dhcp6"]["relay"], got["extra"] = hint, got["extra"] + f"; {hint}"
            return got
    finally:
        link.close()
    return None


def ask_dhcp6(address: str, seconds: float = 2.0) -> dict:
    """Information-request to the server at `address`, port 547, from port 546. First to the address itself. RFC 8415 lets a server
    ignore that (dnsmasq 2.92 does), so when `address` is a link-local address with its link (fe80::1%eth0) the question is then sent to
    the DHCP group address of that one link, and only the answer from `address` is kept."""
    out = {"port": 547, "protocol": "udp", "state": "no answer", "greeting": "", "asked": "Information-request (asks for settings, takes no address)", "tls": "", "service": "",
           "product": "", "version": "", "extra": ""}
    if ":" not in address:
        return {**out, "state": "not asked", "extra": "DHCP for IPv6 needs an IPv6 address; IPv4 is asked on port 67"}
    try:
        target = socket.getaddrinfo(address, 547, socket.AF_INET6, socket.SOCK_DGRAM)[0][4]
    except OSError as exc:
        return {**out, "state": "not asked", "extra": f"the address could not be used ({exc.strerror or exc})"}
    got = _one6(target, target, int.from_bytes(os.urandom(3), "big"), seconds, out)
    if got:
        return got
    if not ipaddress.IPv6Address(target[0].split("%")[0]).is_link_local or not target[3]:
        return {**out, "extra": "no answer to the question sent to this address: RFC 8415 lets a server answer only on the DHCP group address, so silence does not mean that no "
                                "server runs; asking the server's link-local address with its link (fe80::...%LINK) lets the tool use the group address of that link"}
    got = _one6(target, (GROUP6, 547, 0, target[3]), int.from_bytes(os.urandom(3), "big"), seconds, out)
    asked = f"Information-request (asks for settings, takes no address), to the address and then to the DHCP group address {GROUP6} of link {socket.if_indextoname(target[3])}"
    heard = "every DHCPv6 server on that link heard the group question; only the answer of the target is shown"
    if got:
        return {**got, "asked": asked, "extra": got["extra"] + f" ({heard})"}
    return {**out, "asked": asked, "extra": f"no answer from the target ({heard})"}
