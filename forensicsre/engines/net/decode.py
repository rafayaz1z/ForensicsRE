"""One frame to its IP, TCP and UDP facts (branch net-01). Nothing here raises for packet content: what does not fit
is returned as a reason. Checksums are not checked (network cards often fill them in after the recording)."""
from __future__ import annotations

import ipaddress
import struct
from functools import lru_cache

LINKS = {0: "BSD loopback", 1: "Ethernet", 12: "raw IP", 14: "raw IP", 101: "raw IP", 108: "OpenBSD loopback",
         113: "Linux cooked", 228: "raw IPv4", 229: "raw IPv6", 276: "Linux cooked 2"}
OTHER_LINKS = {9: "PPP", 105: "Wi-Fi", 127: "Wi-Fi (radiotap)", 189: "USB (Linux)", 220: "USB (Linux)",
               249: "USB (Windows)", 201: "Bluetooth", 187: "Bluetooth"}
ETHER = {0x0806: "ARP", 0x88CC: "LLDP", 0x8863: "PPPoE", 0x8864: "PPPoE", 0x8847: "MPLS", 0x88E5: "MACsec",
         0x888E: "802.1X"}
PROTO = {1: "ICMP", 2: "IGMP", 4: "IPv4 in IP", 6: "TCP", 17: "UDP", 41: "IPv6 in IP", 47: "GRE", 50: "ESP", 51: "AH",
         58: "ICMPv6", 89: "OSPF", 103: "PIM", 132: "SCTP"}
VLAN = (0x8100, 0x88A8, 0x9100)


class Packet:
    """proto: "TCP", "UDP", another IP protocol name, or None with `other` saying what the frame is."""
    __slots__ = ("other", "bad", "src", "dst", "proto", "sport", "dport", "seq", "flags", "payload", "missing",
                 "fragment", "version")

    def __init__(self):
        self.other = self.bad = self.src = self.dst = self.proto = self.sport = self.dport = self.fragment = None
        self.seq = self.flags = self.missing = self.version = 0
        self.payload = b""


@lru_cache(maxsize=65536)
def address(raw: bytes) -> str:
    return str(ipaddress.ip_address(raw))


def decode(link: int, b: bytes) -> Packet:
    p = Packet()
    try:
        _link(p, link, b)
    except (struct.error, IndexError):
        p.bad = p.bad or "cut off inside a header"
    return p


def _link(p, link, b):
    if link == 1:
        kind, at = struct.unpack_from(">H", b, 12)[0], 14
    elif link in (12, 14, 101, 228, 229):
        return _ip(p, b)
    elif link in (0, 108):
        if len(b) < 4:
            p.bad = "cut off inside a header"
            return None
        return _ip(p, b[4:])
    elif link == 113:
        kind, at = struct.unpack_from(">H", b, 14)[0], 16
    elif link == 276:
        kind, at = struct.unpack_from(">H", b, 0)[0], 20
        if len(b) < 20:
            p.bad = "cut off inside a header"
            return None
    else:
        p.other = f"link type {link}" + (f" ({OTHER_LINKS[link]})" if link in OTHER_LINKS else "") + ", not read"
        return None
    for _ in range(4):
        if kind not in VLAN:
            break
        kind, at = struct.unpack_from(">H", b, at + 2)[0], at + 4
    if kind in (0x0800, 0x86DD):
        return _ip(p, b[at:])
    p.other = ETHER.get(kind) or ("802.3 frame" if kind < 0x600 else f"EtherType 0x{kind:04X}")
    return None


def _ip(p, b):
    if not b:
        p.bad = "cut off inside a header"
        return None
    p.version = b[0] >> 4
    if p.version == 4:
        head = (b[0] & 15) * 4
        total, ident, frag = struct.unpack_from(">HHH", b, 2)
        proto, src, dst = b[9], b[12:16], b[16:20]
        if head < 20 or len(dst) < 4 or len(b) < head:
            p.bad = "IPv4 header is damaged or cut off"
            return None
        if total == 0:
            total = len(b)                               # the network card splits it later (large send)
        if total < head:
            p.bad = "IPv4 length is smaller than its header"
            return None
        p.src, p.dst = address(src), address(dst)
        if frag & 0x3FFF:
            p.fragment = (ident, (frag & 0x1FFF) * 8, bool(frag & 0x2000))
        return _transport(p, proto, b[head:total], max(0, total - len(b)))
    if p.version == 6:
        size, proto = struct.unpack_from(">HB", b, 4)
        if len(b) < 40:
            p.bad = "IPv6 header is cut off"
            return None
        p.src, p.dst = address(b[8:24]), address(b[24:40])
        end = 40 + size if size else len(b)
        at = 40
        for _ in range(16):
            if proto in (0, 43, 60, 135):
                proto, at = b[at], at + (b[at + 1] + 1) * 8
            elif proto == 51:
                proto, at = b[at], at + (b[at + 1] + 2) * 4
            elif proto == 44:
                proto, off, ident = b[at], struct.unpack_from(">H", b, at + 2)[0], struct.unpack_from(">I", b, at + 4)[0]
                at += 8
                if off & 0xFFF9:
                    p.fragment = (ident, off & 0xFFF8, bool(off & 1))
            else:
                break
        if at > end:
            p.bad = "IPv6 extension headers run past the packet"
            return None
        return _transport(p, proto, b[at:end], max(0, end - len(b)))
    p.bad = f"IP version {p.version} does not exist"
    return None


def _transport(p, proto, b, missing):
    p.proto, p.missing = PROTO.get(proto, f"IP protocol {proto}"), missing
    if p.fragment and p.fragment[1]:
        return                                           # a later fragment: no port numbers in it
    if proto == 6:
        if len(b) < 20:
            p.bad = "TCP header is cut off"
            return
        p.sport, p.dport, p.seq = struct.unpack_from(">HHI", b)
        head = (b[12] >> 4) * 4
        p.flags = b[13]
        if head < 20 or head > len(b) + missing:
            p.bad = "TCP header length is impossible"
            return
        p.payload = b[head:]
        if head > len(b):
            p.missing -= head - len(b)
    elif proto == 17:
        if len(b) < 8:
            p.bad = "UDP header is cut off"
            return
        p.sport, p.dport, size = struct.unpack_from(">HHH", b)
        if size and size < 8:
            p.bad = "UDP length is impossible"
            return
        p.payload = b[8:size] if size else b[8:]
