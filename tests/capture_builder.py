"""Build small pcap and pcapng files for tests: frames, TCP conversations, DNS, HTTP and TLS starts."""
from __future__ import annotations

import ipaddress
import struct

T0 = 1_766_397_903                      # 2025-12-22 10:05:03 UTC


def ip(addr):
    return ipaddress.ip_address(addr).packed


def ether(kind, body, vlan=()):
    tags = b"".join(struct.pack(">HH", 0x8100, v) for v in vlan)
    return b"\x02\0\0\0\0\2\x02\0\0\0\0\1" + tags + struct.pack(">H", kind) + body


def packet(src, dst, proto, body, frag=0, ident=1):
    a, b = ip(src), ip(dst)
    if len(a) == 4:
        return struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), ident, frag, 64, proto, 0) + a + b + body
    return struct.pack(">IHBB", 6 << 28, len(body), proto, 64) + a + b + body


def frame(src, dst, proto, body, vlan=(), **kw):
    return ether(0x86DD if ":" in src else 0x0800, packet(src, dst, proto, body, **kw), vlan)


def tcp(sport, dport, seq, data=b"", flags=0x18):
    return struct.pack(">HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, 0, 0x50, flags, 8192, 0, 0) + data


def udp(sport, dport, data):
    return struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data


def talk(src, dst, sport, dport, out=(), back=(), isn=1000):
    """Frames of a TCP conversation: SYN, SYN-ACK, the client's pieces, the server's pieces, FIN."""
    fr = [frame(src, dst, 6, tcp(sport, dport, isn, flags=2)), frame(dst, src, 6, tcp(dport, sport, 5000, flags=0x12))]
    seq = isn + 1
    for d in out:
        fr.append(frame(src, dst, 6, tcp(sport, dport, seq, d)))
        seq += len(d)
    s = 5001
    for d in back:
        fr.append(frame(dst, src, 6, tcp(dport, sport, s, d)))
        s += len(d)
    return fr + [frame(src, dst, 6, tcp(sport, dport, seq, flags=0x11))]


def qname(name):
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"


def dns(name, qtype=1, answer=None, rcode=0, ident=7):
    head = struct.pack(">HHHHHH", ident, (0x8180 | rcode) if answer is not None or rcode else 0x0100, 1,
                       1 if answer else 0, 0, 0)
    q = qname(name) + struct.pack(">HH", qtype, 1)
    return head + q + (b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, 60, len(ip(answer))) + ip(answer) if answer else b"")


def hello(name=None, alpn=(), pad=0):
    ext = b""
    if name is not None:
        n = name.encode()
        ext += struct.pack(">HHHBH", 0, len(n) + 5, len(n) + 3, 0, len(n)) + n
    if alpn:
        a = b"".join(bytes([len(x)]) + x.encode() for x in alpn)
        ext += struct.pack(">HHH", 16, len(a) + 2, len(a)) + a
    if pad:
        ext += struct.pack(">HH", 21, pad) + bytes(pad)
    body = b"\x03\x03" + bytes(32) + b"\0" + b"\0\2\x13\1" + b"\1\0" + struct.pack(">H", len(ext)) + ext
    hs = b"\1" + len(body).to_bytes(3, "big") + body
    return b"\x16\3\1" + struct.pack(">H", len(hs)) + hs


def pcap(frames, order="<", nano=False, link=1, snaplen=262144, step=1000):
    """frames: bytes, or (bytes, original length)."""
    out = struct.pack(order + "IHHiIII", 0xA1B23C4D if nano else 0xA1B2C3D4, 2, 4, 0, 0, snaplen, link)
    for i, f in enumerate(frames):
        f, size = f if isinstance(f, tuple) else (f, len(f))
        cut = f[:snaplen]
        out += struct.pack(order + "IIII", T0 + i * step // 1_000_000, i * step % 1_000_000 * (1000 if nano else 1),
                           len(cut), size) + cut
    return out


def block(kind, body, order="<"):
    body += bytes(-len(body) % 4)
    n = struct.pack(order + "I", len(body) + 12)
    return struct.pack(order + "I", kind) + n + body + n


def option(code, value, order="<"):
    return struct.pack(order + "HH", code, len(value)) + value + bytes(-len(value) % 4)


def section(order="<"):
    return block(0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1), order)


def interface(order="<", link=1, options=b""):
    return block(1, struct.pack(order + "HHI", link, 0, 0) + options, order)


def enhanced(frame_, ticks, order="<", no=0, size=None):
    return block(6, struct.pack(order + "IIIII", no, ticks >> 32, ticks & 0xFFFFFFFF, len(frame_), size or len(frame_))
                 + frame_, order)


def pcapng(frames, order="<", step=1000):
    return section(order) + interface(order) + b"".join(enhanced(f, T0 * 10 ** 6 + i * step, order) for i, f in
                                                        enumerate(frames))
