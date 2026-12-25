"""Questions for services on UDP (vx-07, gap G58). One small question per protocol, the kind a normal client sends first; nothing is changed, no name or password is sent.

Analogy: UDP is a letter box without a bell. Nobody says "hello"; only a letter in the right language may get a reply. So for every box we write in the language that is usual there.
Silence means: open, or a firewall, or another language. Every reader raises ValueError when the answer is not its language; it never guesses.
"""
from __future__ import annotations

import re
import struct
from datetime import datetime, timezone

MARK = b"ForensRE"
STAMP = bytes.fromhex("2112a442") + b"ForensicsRE!"                          # STUN: fixed number, then twelve bytes that come back
KRB = "FORENSICSRE.INVALID"


def _tlv(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    size = bytes([len(body)]) if len(body) < 128 else bytes([0x82]) + len(body).to_bytes(2, "big")
    return bytes([tag]) + size + body


def _ber(data: bytes, at: int = 0) -> tuple:
    """(tag, body, place after it)"""
    tag, size, at = data[at], data[at + 1], at + 2
    if size & 0x80:
        n = size & 0x7F
        if not 0 < n < 5:
            raise ValueError("odd length")
        size, at = int.from_bytes(data[at:at + n], "big"), at + n
    if at + size > len(data):
        raise ValueError("cut short")
    return tag, data[at:at + size], at + size


def _parts(data: bytes) -> list:
    out, at = [], 0
    while at < len(data) and len(out) < 2000:
        tag, body, at = _ber(data, at)
        out.append((tag, body))
    return out


def _text(data: bytes, most: int = 120) -> str:
    return re.sub(r"[^\x20-\x7e]+", " ", data.decode("latin-1")).strip()[:most]


def _is(data: bytes, good: bool, what: str) -> None:
    if not good:
        raise ValueError(f"no {what} answer")


def _row(service: str, product: str = "", version: str = "", extra: str = "", **more) -> dict:
    return {"service": service, "product": product, "version": version, "extra": extra, **more}


# ------------------------------------------------------------------------------------------------ small old services
def echo(data):
    _is(data, data == MARK + b"\r\n", "echo")
    return _row("echo", extra="sends everything back")


def daytime(data):
    _is(data, len(data) < 100 and bool(re.search(rb"\d\d:\d\d(?::\d\d)?", data)) and bool(re.search(rb"(?:19|20)\d\d|\d\d-\d\d-\d\d", data)), "daytime")
    return _row("daytime", extra=_text(data))


def quote(data):
    _is(data, 0 < len(data) <= 1500 and all(b in b"\t\r\n" or 32 <= b < 127 for b in data), "quote")
    return _row("qotd", extra=_text(data, 80))


def chargen(data):
    _is(data, len(data) > 20 and any(bytes(range(n, n + 12)) in data for n in range(32, 110)), "character generator")
    return _row("chargen", extra=f"{len(data)} bytes for one small question")


def clock(data):
    _is(data, len(data) == 4, "time")
    seconds = int.from_bytes(data, "big") - 2208988800
    _is(data, 946684800 < seconds, "time")
    return _row("time", extra=datetime.fromtimestamp(seconds, timezone.utc).strftime("says %Y-%m-%d %H:%M:%S UTC"))


# ------------------------------------------------------------------------------------------------ files, names, remote calls
def tftp(data):
    kind = int.from_bytes(data[:2], "big")
    _is(data, len(data) >= 4 and kind in (3, 5), "TFTP")
    if kind == 3:
        return _row("tftp", extra="it sent a file under a name that should not exist")
    return _row("tftp", extra=f"refuses a file that does not exist: {_text(data[4:].split(bytes(1))[0], 60) or 'no text'} (code {int.from_bytes(data[2:4], 'big')})")


NET_TYPES = {(0x00, 0): "computer", (0x00, 1): "workgroup", (0x03, 0): "message name", (0x20, 0): "file server", (0x1B, 0): "domain master", (0x1C, 1): "domain controllers", (0x1D, 0): "list keeper", (0x1E, 1): "elections", (0x01, 1): "master browser"}


def netbios(data):
    _is(data, data[:2] == MARK[:2] and data[2] & 0x80 and data[46:48] == b"\0\x21", "NetBIOS name")
    count, at, names = data[56], 57, []
    for _ in range(count):
        name, kind, flags = data[at:at + 15], data[at + 15], struct.unpack_from(">H", data, at + 16)[0]
        names.append((_text(name), kind, flags >> 15))
        at += 18
    card = data[at:at + 6]
    _is(data, len(card) == 6 and bool(names), "NetBIOS name")
    computer = next((n for n, k, g in names if (k, g) == (0x00, 0)), "")
    group = next((n for n, k, g in names if (k, g) == (0x00, 1)), "")
    kinds = ", ".join(dict.fromkeys(NET_TYPES[(k, g)] for _, k, g in names if (k, g) in NET_TYPES))
    samba = " (all zeros: usual for Samba)" if card == bytes(6) else ""
    return _row("netbios-ns", extra=f"computer {computer or 'not named'}, workgroup {group or 'not named'}; card {card.hex(':')}{samba}; names for: {kinds}", names=[[n, f"{k:#04x}", "group" if g else "single"] for n, k, g in names])


def _rpc_question(program: int, version: int, procedure: int) -> bytes:
    return struct.pack("!10I", 0x46524531, 0, 2, program, version, procedure, 0, 0, 0, 0)


def _rpc(program: int):
    def read(data):
        from .services import _read_rpc
        return _read_rpc(bytes(4) + data, program)
    return read


def xdmcp(data):
    _is(data, len(data) >= 6 and data[:2] == b"\0\1" and struct.unpack_from(">H", data, 2)[0] in (5, 6) and struct.unpack_from(">H", data, 4)[0] == len(data) - 6, "XDMCP")
    at, words = 6, []
    while at + 2 <= len(data):
        size = struct.unpack_from(">H", data, at)[0]
        words.append(_text(data[at + 2:at + 2 + size]))
        at += 2 + size
    willing = data[3] == 5
    return _row("xdmcp", extra=("offers a graphical login over the network without encryption" if willing else "answers, but offers no login to us") + "".join(f"; {w}" for w in words if w))


# ------------------------------------------------------------------------------------------------ directories, keys, management
CLDAP = _tlv(0x30, b"\2\1\1", _tlv(0x63, _tlv(4), b"\x0a\1\0", b"\x0a\1\0", b"\2\1\0", b"\2\1\5", b"\1\1\0", _tlv(0x87, b"objectClass"),
             _tlv(0x30, *(_tlv(4, n) for n in (b"dnsHostName", b"defaultNamingContext", b"vendorName", b"vendorVersion", b"supportedLDAPVersion")))))


def cldap(data):
    tag, body, _ = _ber(data)
    parts = _parts(body)
    _is(data, tag == 0x30 and len(parts) > 1 and parts[0][0] == 2 and parts[1][0] in (0x64, 0x65), "LDAP")
    told = {}
    if parts[1][0] == 0x64:
        for _, entry in _parts(_parts(parts[1][1])[1][1]):
            name, values = _parts(entry)[:2]
            told[_text(name[1])] = ", ".join(_text(v) for _, v in _parts(values[1])[:5])
    return _row("cldap", told.get("vendorName", ""), told.get("vendorVersion", ""), "; ".join(f"{k} {v}" for k, v in told.items() if not k.startswith("vendor")) or "answers without details")


def _ike_question() -> bytes:
    tries = b""
    attributes = lambda cipher, size, digest, group: struct.pack(">12H", 0x8001, cipher, 0x8002, digest, 0x8003, 1, 0x8004, group, 0x800B, 1, 0x800C, 28800) + (struct.pack(">2H", 0x800E, size) if size else b"")  # noqa: E731
    choices = [(7, 256, 4, 14), (7, 128, 4, 14), (7, 256, 2, 14), (7, 128, 2, 2), (5, 0, 2, 2), (5, 0, 1, 2)]
    for number, (cipher, size, digest, group) in enumerate(choices, 1):
        body = bytes([number, 1, 0, 0]) + attributes(cipher, size, digest, group)
        tries += bytes([0 if number == len(choices) else 3, 0]) + struct.pack(">H", len(body) + 4) + body
    proposal = bytes([1, 1, 0, len(choices)]) + tries
    offer = struct.pack(">2I", 1, 1) + b"\0\0" + struct.pack(">H", len(proposal) + 4) + proposal
    whole = b"\0\0" + struct.pack(">H", len(offer) + 4) + offer
    return MARK + bytes(8) + b"\1\x10\2\0" + bytes(4) + struct.pack(">I", 28 + len(whole)) + whole


def ike(data):
    _is(data, len(data) >= 28 and data[:8] == MARK and data[17] >> 4 in (1, 2) and int.from_bytes(data[24:28], "big") <= len(data) + 4, "IKE")
    following, at, makers, notes, chosen = data[16], 28, [], [], False
    known = {"afcad71368a1f1c96b8696fc77570100": "dead peer detection", "09002689dfd6b712": "XAUTH", "4048b7d56ebce88525e7de7f00d6c2d3": "fragments", "882fe56d6fd20dbc2251613b2ebe5beb": "strongSwan", "4a131c81070358455c5728f20e95452f": "NAT traversal"}
    while following and at + 4 <= len(data):
        size = struct.unpack_from(">H", data, at + 2)[0]
        body = data[at + 4:at + size]
        if following == 13:
            makers.append(known.get(body.hex(), body.hex()[:40]))
        elif following == 11 and len(body) >= 8:
            notes.append(struct.unpack_from(">H", body, 6)[0])
        chosen = chosen or following == 1
        following, at = data[at], at + max(size, 4)
    said = "takes one of our offers" if chosen else "takes none of our offers" if 14 in notes else f"answers with note {notes[0]}" if notes else "answers"
    return _row("isakmp", "strongSwan" if "strongSwan" in makers else "", "", f"key exchange for VPN (IKE version {data[17] >> 4}), {said}" + (f"; marks: {', '.join(makers[:6])}" if makers else ""))


def ipmi(data):
    _is(data, len(data) >= 29 and data[:4] == b"\6\0\xff\7" and data[19] == 0x38 and data[20] == 0, "IPMI")
    kinds, support, extra = data[22], data[23], data[24]
    ways = [name for bit, name in ((0, "none"), (1, "MD2"), (2, "MD5"), (4, "password in clear text"), (5, "own way of the maker")) if kinds >> bit & 1]
    loose = [name for bit, name in ((1, "accounts without a name"), (0, "login without a name and a password")) if support >> bit & 1]
    return _row("ipmi", "", "", f"IPMI {'2.0' if extra & 2 else '1.5'}, remote control of the hardware; ways to log in: " + (", ".join(ways) or "only version 2.0") + (f"; allowed: {', '.join(loose)}" if loose else ""), ipmi={"logins": ways, "no_password": "none" in ways or "login without a name and a password" in loose, "nameless": bool(loose)})


def sql(data):
    _is(data, len(data) > 3 and data[0] == 5 and struct.unpack_from("<H", data, 1)[0] <= len(data), "SQL Server browser")
    out, rows = data[3:].decode("latin-1"), []
    for part in out.split(";;"):
        words = part.split(";")
        table = dict(zip(words[::2], words[1::2]))
        if "InstanceName" in table:
            rows.append(table)
    _is(data, bool(rows), "SQL Server browser")
    return _row("ms-sql-m", "Microsoft SQL Server", rows[0].get("Version", ""), "; ".join(_text(f"{r.get('ServerName', '?')}\\{r['InstanceName']} {r.get('Version', '')} tcp {r.get('tcp', 'not named')}".encode("latin-1")) for r in rows[:10]))


def kerberos(data):
    tag, body, _ = _ber(data)
    _is(data, tag in (0x7E, 0x6B), "Kerberos")
    fields = {t: b for t, b in _parts(_ber(body)[1])}
    realm = _text(_ber(fields[0xA9])[1]) if 0xA9 in fields else ""
    when = _text(_ber(fields[0xA4])[1]) if 0xA4 in fields else ""
    return _row("kerberos", extra="; ".join(x for x in (f"realm {realm}" if realm and realm != KRB else "", f"its clock says {when}" if when else "") if x) or "answers")


# ------------------------------------------------------------------------------------------------ devices, telephones, streams
def _head(data: bytes) -> dict:
    out = {}
    for line in data.decode("latin-1").split("\r\n")[1:60]:
        name, sep, value = line.partition(":")
        if not line:
            break
        if sep:
            out.setdefault(name.strip().lower(), _text(value.encode("latin-1"), 200))
    return out


def ssdp(data):
    _is(data, data[:9] == b"HTTP/1.1 " or data[:9] == b"HTTP/1.0 ", "UPnP")
    head = _head(data)
    _is(data, "st" in head or "usn" in head, "UPnP")
    name = head.get("server", "")
    hit = re.search(r"(MiniUPnPd|MiniDLNA|libupnp|Portable SDK for UPnP devices|GUPnP|rygel|Plex[\w ]*)/(\S+)", name, re.I)
    return _row("upnp", hit[1] if hit else "", hit[2] if hit else "", f"{name or 'no name'}; description at {head.get('location', 'not named')}")


def stun(data):
    _is(data, len(data) >= 20 and data[:2] in (b"\1\1", b"\1\x11") and data[4:20] == STAMP, "STUN")
    at, name = 20, ""
    while at + 4 <= len(data):
        kind, size = struct.unpack_from(">2H", data, at)
        if kind == 0x8022:
            name = _text(data[at + 4:at + 4 + size])
        at += 4 + (size + 3 & ~3)
    hit = re.match(r"(\w+)-(\d[\w.]*)", name)
    return _row("stun", hit[1] if hit else "", hit[2] if hit else "", name)


def discovery(data):
    _is(data, b"ProbeMatch" in data and b"Envelope" in data, "WS-Discovery")
    said = lambda name: _text((re.search(rb"<(?:\w+:)?" + name + rb"(?:\s[^>]*)?>\s*([^<]*)", data) or [b"", b""])[1], 200)  # noqa: E731
    return _row("ws-discovery", extra=f"device {said(b'Types') or 'without a kind'}; address {said(b'XAddrs') or 'not named'}")


def _sip_question(address: str) -> bytes:
    host = f"[{address}]" if ":" in address else address
    return (f"OPTIONS sip:{host} SIP/2.0\r\nVia: SIP/2.0/UDP check.invalid;branch=z9hG4bKforensicsre;rport\r\nFrom: <sip:check@check.invalid>;tag=fre1\r\nTo: <sip:{host}>\r\nCall-ID: forensicsre-1\r\n"
            "CSeq: 1 OPTIONS\r\nContact: <sip:check@check.invalid>\r\nAccept: application/sdp\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n").encode("ascii")


def sip(data):
    found = re.match(rb"SIP/2\.0 (\d{3}) ([^\r\n]*)", data)
    _is(data, bool(found), "SIP")
    head = _head(data)
    name = head.get("server") or head.get("user-agent") or ""
    hit = re.match(r"([A-Za-z][\w .-]*?)[ /(-]+v?(\d[\w.~+-]*)", name)
    return _row("sip", hit[1].strip() if hit else name, hit[2] if hit else "", f"answer {found[1].decode()} {_text(found[2])}" + (f"; takes {head['allow']}" if "allow" in head else ""))


def coap(data):
    _is(data, len(data) >= 4 and data[0] >> 6 == 1 and data[2:4] == b"FR" and data[1] >> 5 in (2, 4, 5), "CoAP")
    at, option = 4 + (data[0] & 15), 0
    while at < len(data) and data[at] != 0xFF:
        jump, size = data[at] >> 4, data[at] & 15
        at += 1
        for which in ("jump", "size"):
            value = jump if which == "jump" else size
            if value == 13:
                value, at = data[at] + 13, at + 1
            elif value == 14:
                value, at = int.from_bytes(data[at:at + 2], "big") + 269, at + 2
            jump, size = (value, size) if which == "jump" else (jump, value)
        option, at = option + jump, at + size
    return _row("coap", extra=f"code {data[1] >> 5}.{data[1] & 31:02}; offers {_text(data[at + 1:], 200) or 'nothing'}")


def memcache(data):
    _is(data, data[:2] == b"FR" and data[8:16] == b"VERSION ", "memcached")
    return _row("memcache", "Memcached", _text(data[16:]), "gives its data without a login, also over UDP")


def rip(data):
    _is(data, len(data) >= 24 and data[0] == 2 and data[1] in (1, 2) and not (len(data) - 4) % 20, "RIP")
    routes = [".".join(map(str, data[i + 4:i + 8])) for i in range(4, len(data), 20)]
    return _row("route", extra=f"RIP version {data[1]}, tells {len(routes)} routes: {', '.join(routes[:8])}")


def openvpn(data):
    _is(data, len(data) >= 14 and data[0] >> 3 in (8, 11) and MARK in data[9:], "OpenVPN")
    return _row("openvpn", "OpenVPN", extra="begins a talk with everybody (no tls-auth or tls-crypt key is asked for)")


def natpmp(data):
    _is(data, len(data) in (12, 8) and data[0] == 0 and data[1] == 0x80, "NAT-PMP")
    return _row("nat-pmp", extra=f"a router that opens ports on request; outside address {'.'.join(map(str, data[8:12]))}" if len(data) == 12 else f"answers with code {int.from_bytes(data[2:4], 'big')}")


def quic(data):
    _is(data, len(data) >= 11 and data[0] & 0x80 and data[1:5] == bytes(4), "QUIC")
    at = 6 + data[5]
    at += 1 + data[at]
    names = [{1: "version 1", 0x6B3343CF: "version 2"}.get(v, f"draft {v & 255}" if v >> 8 == 0xFF0000 else "") for v in struct.unpack(f">{(len(data) - at) // 4}I", data[at:at + (len(data) - at) // 4 * 4])]
    return _row("quic", extra="HTTP/3 or another service over QUIC: " + (", ".join(n for n in names if n) or "no known version"))


def l2tp(data):
    """The answer to "may a tunnel begin?" (RFC 2661): SCCRP (2) with the name of the server, or StopCCN (4) with a reason."""
    _is(data, len(data) >= 20 and data[0] & 0xCB == 0xC8 and data[1] & 15 == 2 and int.from_bytes(data[2:4], "big") == len(data), "L2TP")
    parts, at = {}, 12
    while at + 6 <= len(data):
        n = int.from_bytes(data[at:at + 2], "big") & 1023
        if n < 6 or at + n > len(data):
            break
        if data[at + 2:at + 4] == b"\0\0" and not data[at] & 0x40:           # a hidden value is not shown
            parts[int.from_bytes(data[at + 4:at + 6], "big")] = data[at + 6:at + n]
        at += n
    kind = int.from_bytes(parts.get(0, b""), "big")
    if kind not in (2, 4):
        raise ValueError("not an answer to this question")
    host, maker = (parts.get(k, b"").decode("latin-1").strip("\0") for k in (7, 8))
    maker = "xl2tpd" if maker == "xelerance.com" else maker
    return _row("l2tp", maker, extra=("a tunnel (VPN) may begin" if kind == 2 else "the server is there but refuses") + (f"; names itself {host}" if host else "")
                + ("; without IPsec around it an L2TP tunnel is not encrypted" if kind == 2 else ""))


def dht(data):
    """A node of the BitTorrent network answers a ping (BEP 5)."""
    _is(data, data[:1] == b"d" and data[-1:] == b"e" and (b"1:t2:FR" in data or b"1:t2:fr" in data) and (b"1:y1:r" in data or b"1:y1:e" in data), "BitTorrent DHT")
    found = re.search(rb"1:v(\d+):", data)
    raw = data[found.end():found.end() + int(found[1])] if found and int(found[1]) <= 20 else b""
    name = {b"TR": "Transmission", b"LT": "libtorrent", b"UT": "uTorrent", b"lt": "libTorrent (rTorrent)"}.get(raw[:2], "")
    return _row("bittorrent-dht", name, extra="this computer is a node of the BitTorrent network")


# ------------------------------------------------------------------------------------------------ the list
_avp = lambda kind, value: struct.pack(">HHH", 0x8000 | 6 + len(value), 0, kind) + value  # noqa: E731
_L2TP = b"".join((_avp(0, b"\0\1"), _avp(2, b"\1\0"), _avp(3, b"\0\0\0\3"), _avp(7, b"check.invalid"), _avp(9, b"\x46\x52")))
L2TP = struct.pack(">HHHHHH", 0xC802, 12 + len(_L2TP), 0, 0, 0, 0) + _L2TP


def _net_question() -> bytes:
    return MARK[:2] + b"\0\0\0\1" + bytes(6) + b"\x20" + b"CK" + b"A" * 30 + b"\0\0\x21\0\1"


WS = (b'<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
      b'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>'
      b"<a:MessageID>urn:uuid:464f5245-4e53-4943-5352-450000000001</a:MessageID><a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To></s:Header><s:Body><d:Probe/></s:Body></s:Envelope>")
_name = lambda kind, *words: _tlv(0x30, _tlv(0xA0, bytes([2, 1, kind])), _tlv(0xA1, _tlv(0x30, *(_tlv(0x1B, w) for w in words))))  # noqa: E731
KERBEROS = _tlv(0x6A, _tlv(0x30, _tlv(0xA1, b"\2\1\5"), _tlv(0xA2, b"\2\1\x0a"), _tlv(0xA4, _tlv(0x30, _tlv(0xA0, _tlv(3, bytes(5))), _tlv(0xA1, _name(1, b"check")), _tlv(0xA2, _tlv(0x1B, KRB.encode())),
                _tlv(0xA3, _name(2, b"krbtgt", KRB.encode())), _tlv(0xA5, _tlv(0x18, b"20370913024805Z")), _tlv(0xA7, b"\2\4\x46\x52\x45\x31"), _tlv(0xA8, _tlv(0x30, b"\2\1\x12", b"\2\1\x11"))))))

# title: (port, question or function of the address, reader)
MORE = {
    "a short line (echo)": (7, MARK + b"\r\n", echo), "a short line (daytime)": (13, b"\r\n", daytime), "a short line (quote of the day)": (17, b"\r\n", quote), "a short line (character generator)": (19, b"\r\n", chargen),
    "a short line (time)": (37, b"\r\n", clock), "TFTP question for a file that does not exist": (69, b"\0\1forensicsre-does-not-exist\0octet\0", tftp),
    "Kerberos question for a realm that does not exist": (88, KERBEROS, kerberos), "list of the RPC programs": (111, _rpc_question(100000, 2, 4), _rpc(100000)),
    "NetBIOS question for the names": (137, _net_question(), netbios), "question for a graphical login (XDMCP)": (177, b"\0\1\0\2\0\1\0", xdmcp), "LDAP question for the server's own entry": (389, CLDAP, cldap),
    "QUIC greeting in an unknown version": (443, b"\xc0\x1a\x2a\x3a\x4a\x08" + MARK + b"\x08" + MARK + bytes(1178), quic), "IKE offer (VPN)": (500, _ike_question(), ike),
    "RIP question for the routes": (520, b"\1\2\0\0" + bytes(19) + b"\x10", rip), "IPMI question for the ways to log in": (623, bytes.fromhex("0600ff07") + bytes(9) + bytes.fromhex("092018c88100388e04b5"), ipmi),
    "OpenVPN greeting": (1194, b"\x38" + MARK + b"\0" + bytes(4), openvpn), "SQL Server question for the instances": (1434, b"\2", sql),
    "UPnP search": (1900, b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n', ssdp), "NFS question without content": (2049, _rpc_question(100003, 3, 0), _rpc(100003)),
    "L2TP question whether a tunnel may begin": (1701, L2TP, l2tp), "BitTorrent ping (DHT)": (6881, b"d1:ad2:id20:forensicsre-check-00e1:q4:ping1:t2:FR1:y1:qe", dht),
    "STUN question": (3478, b"\0\1\0\0" + STAMP, stun), "WS-Discovery question": (3702, WS, discovery), "SIP question for the abilities (OPTIONS)": (5060, _sip_question, sip),
    "NAT-PMP question for the outside address": (5351, b"\0\0", natpmp), "CoAP question for the resources": (5683, b"\x40\1FR\xbb.well-known\4core", coap),
    "memcached question for the version": (11211, b"FR\0\0\0\1\0\0version\r\n", memcache),
}
USUAL = {row[0]: title for title, row in MORE.items()}
COMMON = tuple(sorted({*USUAL, 53, 123, 161, 5353}))
SILENT = {138: "this service never answers a question", 514: "a log server never answers"}                    # DHCP (67) and LLMNR (5355): moreask.py since vx-16
