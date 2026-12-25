"""Build small E01 (EWF version 1) files for tests, from the published format description, not from the reader's code.

An E01 set is a list of segment files. Each segment: 13-byte file header, then sections (76-byte descriptor + body).
`damage` hooks let a test break one thing at a time.
"""
from __future__ import annotations

import hashlib
import struct
import zlib

EVF = b"EVF\x09\x0d\x0a\xff\x00"
LVF = b"LVF\x09\x0d\x0a\xff\x00"
CASE = {"c": "CASE-7", "n": "ITEM-3", "a": "small test disk", "e": "Test Examiner", "t": "note one", "av": "20140816",
        "ov": "Linux", "m": "2026 12 22 10 5 3", "u": "2026 12 22 10 5 4", "p": "0"}


def adler(b: bytes) -> bytes:
    return struct.pack("<I", zlib.adler32(b) & 0xFFFFFFFF)


def section(kind: bytes, at: int, body: bytes, last: bool = False) -> bytes:
    size = 76 + len(body)
    d = struct.pack("<16sQQ40x", kind, at if last else at + size, size)
    return d + adler(d) + body


def header_text(values: dict, utf16: bool = False) -> bytes:
    text = "1\nmain\n" + "\t".join(values) + "\n" + "\t".join(values.values()) + "\n\n"
    if utf16:
        return zlib.compress(b"\xff\xfe" + text.encode("utf-16-le"))
    return zlib.compress(text.replace("\n", "\r\n").encode("latin-1"))


def volume(chunks, spc, bps, sectors, media=1, flags=1, guid=b"G" * 16) -> bytes:
    b = struct.pack("<B3xIIIQ", media, chunks, spc, bps, sectors) + bytes(12) + struct.pack("<B3x", flags) + bytes(12)
    b += struct.pack("<B3xI4x", 1, 64) + guid
    b = b.ljust(1052 - 4, b"\x00")
    return b + adler(b)


def table(entries, base) -> bytes:
    h = struct.pack("<I4xQ4x", len(entries), base)
    body = b"".join(struct.pack("<I", e) for e in entries)
    return h + adler(h) + body + adler(body)


def build(data: bytes, *, spc=8, bps=512, per_segment=None, compress="mixed", header=None, header2=None, md5=None,
          sha1=None, hashes=True, errors=(), media=1, kind=EVF, table_size=None, bad_table=False, bad_table2=False,
          guids=None, extra=None, sectors=None) -> list:
    """The segment files (bytes) of one set. compress: "all", "none" or "mixed" (every second chunk).
    per_segment: chunks per segment; table_size: chunks per table."""
    size = spc * bps
    chunks = [data[i:i + size] for i in range(0, len(data), size)]
    sectors = len(data) // bps if sectors is None else sectors
    per_segment = per_segment or max(1, len(chunks))
    groups = [chunks[i:i + per_segment] for i in range(0, len(chunks), per_segment)] or [[]]
    out, no = [], 0
    for s, group in enumerate(groups, 1):
        seg = bytearray(kind + b"\x01" + struct.pack("<HH", s, 0))
        guid = (guids or {}).get(s, b"G" * 16)
        if s == 1:
            if header2 is not None:
                seg += section(b"header2", len(seg), header_text(header2, True))
            seg += section(b"header", len(seg), header_text(header or CASE))
            seg += section(b"volume", len(seg), volume(len(chunks), spc, bps, sectors, media, guid=guid))
        else:
            seg += section(b"data", len(seg), volume(len(chunks), spc, bps, sectors, media, guid=guid))
        step = table_size or max(1, len(group))
        for i in range(0, len(group), step):
            base, body, entries = len(seg), bytearray(), []
            for c in group[i:i + step]:
                packed = compress == "all" or (compress == "mixed" and no % 2 == 0)
                entries.append((76 + len(body)) | (0x80000000 if packed else 0))
                body += zlib.compress(c) if packed else c + adler(c)
                no += 1
            seg += section(b"sectors", len(seg), bytes(body))
            t = table(entries, base)
            broken = bytes([t[0], t[1], t[2], t[3]]) + t[4:24] + bytes([t[24] ^ 0x55]) + t[25:]
            seg += section(b"table", len(seg), broken if bad_table else t)
            seg += section(b"table2", len(seg), broken if bad_table2 else t)
        if s == len(groups):
            if errors:
                h = struct.pack("<I512x", len(errors))
                rows = b"".join(struct.pack("<II", a, n) for a, n in errors)
                seg += section(b"error2", len(seg), h + adler(h) + rows + adler(rows))
            for k, body in (extra or []):
                seg += section(k, len(seg), body)
            if hashes:
                m = md5 or hashlib.md5(data).digest()
                d = m + (sha1 or hashlib.sha1(data).digest()) + bytes(40)
                seg += section(b"digest", len(seg), d + adler(d))
                h = m + bytes(16)
                seg += section(b"hash", len(seg), h + adler(h))
            seg += section(b"done", len(seg), b"", last=True)
        else:
            seg += section(b"next", len(seg), b"", last=True)
        out.append(bytes(seg))
    return out


def write(folder, segments, stem="disk", names=None):
    """Write the set; returns the path of the first segment."""
    first = None
    for n, seg in enumerate(segments, 1):
        p = folder / (names[n - 1] if names else f"{stem}.E{n:02d}")
        p.write_bytes(seg)
        first = first or p
    return first


def find(seg: bytes, kind: bytes) -> int:
    """Offset of the first section descriptor of a kind."""
    at = 13
    while True:
        k, nxt = struct.unpack_from("<16sQ", seg, at)
        if k.rstrip(b"\x00") == kind:
            return at
        if nxt <= at:
            raise KeyError(kind)
        at = nxt


def flip(seg: bytes, at: int) -> bytes:
    return seg[:at] + bytes([seg[at] ^ 0x5A]) + seg[at + 1:]
