"""LAB ONLY (G8, re-09): small RAR 4 archives written by hand, byte by byte (files stored, harmless), because RAR 7 no longer
writes this version. unrar and 7z read them as the answer key.   python3 lab/make_rar4.py OUTDIR"""
import struct
import sys
import zlib
from pathlib import Path


def block(kind, flags, body, data=b""):
    head = struct.pack("<BHH", kind, flags, 7 + len(body)) + body
    return struct.pack("<H", zlib.crc32(head) & 0xFFFF) + head + data


def wide(name):
    """Plain name, zero byte, recipe with every character as two bytes."""
    plain, units, out = name.encode("ascii", "replace"), name.encode("utf-16-le"), bytearray([0])
    chars = [units[i:i + 2] for i in range(0, len(units), 2)]
    for i in range(0, len(chars), 4):
        part = chars[i:i + 4]
        out.append(sum(2 << (6 - 2 * k) for k in range(len(part))))
        out += b"".join(part)
    return plain + b"\0" + bytes(out)


def entry(name, data=b"", folder=False, flags=0, packed=None, method=0x30, big=False):
    raw = wide(name) if not name.isascii() else name.encode()
    flags |= 0x8000 | (0xE0 if folder else 0) | (0x200 if not name.isascii() else 0) | (0x100 if big else 0)
    blob = data if packed is None else packed
    body = struct.pack("<IIBIIBBHI", len(blob), len(data), 2, zlib.crc32(data), (2026 - 1980) << 25 | 12 << 21 | 19 << 16 | 5 << 11 | 30 << 5 | 7,
                       20, method, len(raw), 0x10 if folder else 0x20) + (struct.pack("<II", 0, 0) if big else b"") + raw
    return block(0x74, flags, body, blob)


def archive(*entries, flags=0):
    return b"Rar!\x1a\x07\x00" + block(0x73, flags, bytes(6)) + b"".join(entries) + block(0x7B, 0x4000, b"")


SAMPLES = {
    "a-rar4-plain.rar": archive(entry("dir", folder=True), entry("dir\\a.txt", b"hello\n"), entry("b.bin", bytes(range(256)) * 9)),
    "a-rar4-wide.rar": archive(entry("\u0442\u0435\u043a\u0441\u0442 \u4e2d.txt", b"abc"), entry("x\u00e9.txt", b"")),
    "a-rar4-big.rar": archive(entry("sixtyfour.txt", b"64 bit sizes", big=True), entry("last.txt", b"z" * 70000)),
}
if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(exist_ok=True)
    for name, blob in SAMPLES.items():
        (out / name).write_bytes(blob)
