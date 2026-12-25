"""Packing methods of ZIP files from about 1989 to 1993: Shrink, Reduce 1 to 4, Implode (re-34, gap G8). Written from PKWARE's public APPNOTE.
Method 10 ("DCL implode", the packing of PKWARE's library for other programs; reva-final-03) follows the public description in zlib's contrib/blast.

Analogy: three old shorthand systems. Shrink gives numbers to words seen before, Reduce guesses the next letter from the last one, Implode copies earlier passages.
"""
from __future__ import annotations


class _Bits:
    """Lowest bit first."""
    def __init__(self, data: bytes):
        self.data, self.at, self.hold, self.n = data, 0, 0, 0

    def get(self, n: int) -> int:
        while self.n < n:
            if self.at >= len(self.data):
                raise ValueError("its packed data are cut short")
            self.hold |= self.data[self.at] << self.n
            self.at += 1
            self.n += 8
        value = self.hold & (1 << n) - 1
        self.hold >>= n
        self.n -= n
        return value


def shrink(data: bytes, size: int) -> bytes:
    bits, out, width = _Bits(data), bytearray(), 9
    texts, before, free = {n: bytes([n]) for n in range(256)}, {}, 257
    last = None
    while len(out) < size:
        code = bits.get(width)
        if code == 256:
            what = bits.get(width)
            if what == 1 and width < 13:
                width += 1
            elif what == 2:
                used = set(before.values())
                before = {n: p for n, p in before.items() if n in used}
                texts = {n: t for n, t in texts.items() if n < 256 or n in before}
                free = 257
            else:
                raise ValueError("its packed data are damaged")
            continue
        if last is None:
            if code > 255:
                raise ValueError("its packed data are damaged")
            out.append(code)
            last, text = code, bytes([code])
            continue
        now = texts.get(code)
        if now is None:
            now = text + text[:1]                                       # a word that is made at this very moment
        while free < 8192 and free in before:
            free += 1
        if free < 8192:
            before[free], texts[free] = last, text + now[:1]
        out += now
        last, text = code, now
    return bytes(out[:size])


def reduce(data: bytes, size: int, factor: int) -> bytes:
    bits, after = _Bits(data), [()] * 256
    for n in range(255, -1, -1):
        after[n] = tuple(bits.get(8) for _ in range(bits.get(6)))
    out, last = bytearray(), 0

    def byte() -> int:
        nonlocal last
        row = after[last]
        if not row or bits.get(1):
            last = bits.get(8)
        else:
            place = bits.get(max(1, (len(row) - 1).bit_length()))
            if place >= len(row):
                raise ValueError("its packed data are damaged")
            last = row[place]
        return last
    mask = (1 << 8 - factor) - 1
    while len(out) < size:
        one = byte()
        if one != 144:
            out.append(one)
            continue
        one = byte()
        if not one:
            out.append(144)
            continue
        count = one & mask
        if count == mask:
            count += byte()
        _copy(out, (one >> 8 - factor << 8) + byte() + 1, count + 3)
    return bytes(out[:size])


def _copy(out: bytearray, far: int, count: int) -> None:
    for _ in range(count):
        out.append(out[-far] if far <= len(out) else 0)                 # before the start there are zeros


def _tree(bits: _Bits, count: int) -> dict:
    lengths = []
    for _ in range(bits.get(8) + 1):
        one = bits.get(8)
        lengths += [(one & 15) + 1] * ((one >> 4) + 1)
    if len(lengths) != count:
        raise ValueError("its packed data are damaged")
    rows, code, last = {}, 0, 0
    for size, symbol in sorted((n, i) for i, n in enumerate(lengths)):
        code <<= size - last
        last = size
        rows[size, code ^ (1 << size) - 1] = symbol                     # the bits are written the other way round
        code += 1
    return rows


def _symbol(bits: _Bits, rows: dict) -> int:
    code = 0
    for size in range(1, 17):
        code = code << 1 | bits.get(1)
        if (size, code) in rows:
            return rows[size, code]
    raise ValueError("its packed data are damaged")


def implode(data: bytes, size: int, flags: int) -> bytes:
    bits, out, near = _Bits(data), bytearray(), 7 if flags & 2 else 6
    letters = _tree(bits, 256) if flags & 4 else None
    lengths, places = _tree(bits, 64), _tree(bits, 64)
    while len(out) < size:
        if bits.get(1):
            out.append(_symbol(bits, letters) if letters else bits.get(8))
            continue
        low = bits.get(near)
        far = (_symbol(bits, places) << near | low) + 1
        count = _symbol(bits, lengths)
        if count == 63:
            count += bits.get(8)
        _copy(out, far, count + (3 if letters else 2))
    return bytes(out[:size])


def _fixed(text: str) -> dict:
    """Code lengths, each with how often it comes (as "length x times"), to the table of _symbol()."""
    lengths = [int(n) for part in text.split() for n, times in [(part + "x1").split("x")[:2]] for _ in range(int(times))]
    rows, code, last = {}, 0, 0
    for size, symbol in sorted((n, i) for i, n in enumerate(lengths)):
        code, last = code << size - last, size
        rows[size, code ^ (1 << size) - 1] = symbol
        code += 1
    return rows


DCL_LETTERS = _fixed("11 12x8 8 7 12x2 7 12x12 13 12x5 4 10 8 12 10 12 10 8 7x2 8 9 7 6 7 8 7 6 7x4 8 7x2 8x2 12 11 7 9 11 12 6 7 6x2 5 7 8x2 6 11 9 6 7 6x2 7 11 6x3 7 9 8 9x2 11 8 11 9 12 8 12 "
                     "5 6x3 5 6x3 5 11 7 5 6 5x2 6 10 5x4 8 7 8x2 10 11x2 12x3 13x48 12x48 13 12 13x3 12 13x3 12 13x4 12 13x3 12x3 13x11")
DCL_LENGTHS, DCL_PLACES = _fixed("2 3x3 4x3 5x4 6x3 7x2"), _fixed("2 4x2 5x4 6x15 7x26 8x16")
DCL_BASE = 3, 2, 4, 5, 6, 7, 8, 9, 10, 12, 16, 24, 40, 72, 136, 264


def dcl(data: bytes, limit: int) -> bytes:
    """The data say themselves where they end; more than `limit` bytes are not made."""
    if len(data) < 2 or data[0] > 1 or not 4 <= data[1] <= 6:
        raise ValueError("its packed data are damaged")
    bits, out, near = _Bits(data[2:]), bytearray(), data[1]
    while len(out) <= limit:
        if not bits.get(1):
            out.append(_symbol(bits, DCL_LETTERS) if data[0] else bits.get(8))
            continue
        n = _symbol(bits, DCL_LENGTHS)
        count = DCL_BASE[n] + bits.get(max(0, n - 7))
        if count == 519:
            break
        low = 2 if count == 2 else near
        far = (_symbol(bits, DCL_PLACES) << low) + bits.get(low) + 1
        if far > len(out):
            raise ValueError("its packed data are damaged")
        _copy(out, far, count)
    return bytes(out[:limit + 1])
