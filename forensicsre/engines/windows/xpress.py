"""Own unpacker for LZXPRESS Huffman, the compression of Windows 10 Prefetch files (layout: MS-XCA). Standard library only.

Analogy: frequent words get short nicknames (Huffman codes), and repeated passages become "copy 12 letters from 40 letters
back". Every block starts with the list of nicknames. Damaged data raises NotReadable; nothing is guessed.
"""
from __future__ import annotations

from .regf import NotReadable

BLOCK = 65536


def _table(raw: bytes) -> list:
    """The next 15 bits -> (code length, symbol)."""
    lengths = [n for b in raw for n in (b & 15, b >> 4)]
    table = []
    for length in range(1, 16):
        for symbol, n in enumerate(lengths):
            if n == length:
                table += [(length, symbol)] * (1 << (15 - length))
        if len(table) > 32768:
            break
    if len(table) != 32768:
        raise NotReadable("the compressed data has an impossible code table")
    return table


def decompress(data: bytes, size: int) -> bytes:
    """Exactly `size` bytes, or NotReadable."""
    out, at = bytearray(), 0
    end = len(data) + 4                     # the last bits may be fetched a little behind the data
    while len(out) < size:
        if at + 260 > len(data):
            raise NotReadable("the compressed data ends too early")
        table = _table(data[at:at + 256])
        at += 256
        bits = int.from_bytes(data[at:at + 2], "little") << 16 | int.from_bytes(data[at + 2:at + 4], "little")
        at, extra = at + 4, 16
        stop = min(size, len(out) + BLOCK)
        while len(out) < stop:
            if at > end:
                raise NotReadable("the compressed data ends too early")
            n, symbol = table[bits >> 17]
            bits, extra = bits << n & 0xFFFFFFFF, extra - n
            if extra < 0:
                bits |= int.from_bytes(data[at:at + 2], "little") << -extra
                at, extra = at + 2, extra + 16
            if symbol < 256:
                out.append(symbol)
                continue
            length, n = symbol & 15, symbol >> 4 & 15
            if length == 15:
                length, at = int.from_bytes(data[at:at + 1], "little") + 15, at + 1
                if length == 270:
                    length, at = int.from_bytes(data[at:at + 2], "little"), at + 2
                    if not length:
                        length, at = int.from_bytes(data[at:at + 4], "little"), at + 4
                    if length < 15:
                        raise NotReadable("the compressed data has an impossible length")
            length += 3
            distance = (1 << n) + (bits >> (32 - n) if n else 0)
            bits, extra = bits << n & 0xFFFFFFFF, extra - n
            if extra < 0:
                bits |= int.from_bytes(data[at:at + 2], "little") << -extra
                at, extra = at + 2, extra + 16
            if distance > len(out) or length > size - len(out):
                raise NotReadable("the compressed data points outside the file")
            if distance >= length:
                start = len(out) - distance
                out += out[start:start + length]
            else:
                piece = bytes(out[-distance:])
                out += (piece * (length // distance + 1))[:length]
    return bytes(out)
