"""LZX, the packing method of many Microsoft cabinets and of compiled help files (re-34, gap G8). Written from Microsoft's public description of the format.

Analogy: a letter that mostly says "copy 12 letters from 300 letters ago"; three short words mean "the same distance as the last times".
"""
from __future__ import annotations

import struct

SLOTS = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}
FRAME = 32768
EXTRA = [0, 0, 0, 0] + [n // 2 - 1 for n in range(4, 36)] + [17] * 16
BASE = [0]
for _n in EXTRA[:-1]:
    BASE.append(BASE[-1] + (1 << _n))


def _table(lengths: list) -> tuple:
    """(bits, list): the next `bits` bits give (symbol, its length)."""
    most = max(lengths, default=0)
    if not most:
        return 0, []
    table, code = [None] * (1 << most), 0
    for size in range(1, most + 1):
        step = 1 << most - size
        for symbol, n in enumerate(lengths):
            if n == size:
                if code + step > len(table):
                    raise ValueError("the packed data are damaged (an impossible code table)")
                table[code:code + step] = [(symbol, size)] * step
                code += step
    return most, table


class _Bits:
    def __init__(self, data: bytes):
        self.words = struct.unpack(f"<{len(data) // 2}H", data[:len(data) // 2 * 2]) + (0, 0, 0)
        self.at, self.hold, self.n = 0, 0, 0

    def fill(self, n: int) -> None:
        while self.n < n:
            if self.at >= len(self.words):
                raise ValueError("the packed data are cut short")
            self.hold = (self.hold & (1 << self.n) - 1) << 16 | self.words[self.at]
            self.at += 1
            self.n += 16

    def get(self, n: int) -> int:
        if not n:
            return 0
        self.fill(n)
        self.n -= n
        return self.hold >> self.n & (1 << n) - 1

    def code(self, table: tuple) -> int:
        bits, rows = table
        if not bits:
            raise ValueError("the packed data are damaged (an empty code table)")
        self.fill(bits)
        row = rows[self.hold >> self.n - bits & (1 << bits) - 1]
        if row is None:
            raise ValueError("the packed data are damaged (an unknown code)")
        self.n -= row[1]
        return row[0]


def _lengths(bits: _Bits, old: list, start: int, stop: int) -> None:
    pre, at = _table([bits.get(4) for _ in range(20)]), start
    while at < stop:
        code = bits.code(pre)
        if code < 17:
            old[at] = (old[at] - code) % 17
            at += 1
            continue
        if code == 19:
            count = bits.get(1) + 4
            value = (old[at] - bits.code(pre)) % 17
        else:
            count, value = (bits.get(4) + 4, 0) if code == 17 else (bits.get(5) + 20, 0)
        if at + count > stop:
            raise ValueError("the packed data are damaged (too many code lengths)")
        old[at:at + count] = [value] * count
        at += count


def _calls(out: bytearray, total: int) -> None:
    """Undo the change of call addresses in programs, frame by frame."""
    for frame in range(0, min(len(out), FRAME * FRAME), FRAME):
        size = min(FRAME, len(out) - frame)
        stop = frame + size - 10
        at = out.find(0xE8, frame, stop) if size > 10 else -1
        while 0 <= at < stop:
            value, = struct.unpack_from("<i", out, at + 1)
            if -at <= value < total:
                struct.pack_into("<i", out, at + 1, value - at if value >= 0 else value + total)
            at = out.find(0xE8, at + 5, stop)


def unpack(data: bytes, window: int, size: int) -> bytes:
    """`size` bytes; window: 15 to 21 (a power of two)."""
    if window not in SLOTS:
        raise ValueError("a window size that LZX does not have")
    bits, slots, out = _Bits(data), SLOTS[window], bytearray()
    main, length, reach = [0] * (256 + 8 * slots), [0] * 249, 1 << window
    total = bits.get(16) << 16 | bits.get(16) if bits.get(1) else 0
    r0 = r1 = r2 = 1
    kind = left = 0
    table = longer = aligned = None
    while len(out) < size:
        stop = min(size, len(out) // FRAME * FRAME + FRAME)
        while len(out) < stop:
            if not left:
                kind, left = bits.get(3), bits.get(24)
                if kind not in (1, 2, 3) or not left:
                    raise ValueError("the packed data are damaged (an unknown kind of block)")
                if kind == 3:
                    if bits.n == 0:
                        bits.get(16)
                    place = 2 * (bits.at - bits.n // 16)
                    if place + 12 > len(data):
                        raise ValueError("the packed data are cut short")
                    r0, r1, r2 = struct.unpack_from("<III", data, place)
                    body = data[place + 12:place + 12 + left]
                    if len(body) != left:
                        raise ValueError("the packed data are cut short")
                    out += body
                    bits.at, bits.n, left = (place + 13 + left) // 2, 0, 0
                    stop = min(size, max(stop, -(-len(out) // FRAME) * FRAME))
                    continue
                if kind == 2:
                    aligned = _table([bits.get(3) for _ in range(8)])
                _lengths(bits, main, 0, 256)
                _lengths(bits, main, 256, len(main))
                _lengths(bits, length, 0, 249)
                table, longer = _table(main), _table(length)
            before = len(out)
            end = min(stop, before + left)
            code, get = bits.code, bits.get
            while len(out) < end:
                symbol = code(table)
                if symbol < 256:
                    out.append(symbol)
                    continue
                count, slot = (symbol & 7) + 2, symbol - 256 >> 3
                if count == 9:
                    count += code(longer)
                if slot == 0:
                    far = r0
                elif slot == 1:
                    far, r1 = r1, r0
                    r0 = far
                elif slot == 2:
                    far, r2 = r2, r0
                    r0 = far
                else:
                    more = EXTRA[slot]
                    far = BASE[slot] - 2 + ((get(more - 3) << 3) + code(aligned) if kind == 2 and more >= 3 else get(more))
                    r0, r1, r2 = far, r0, r1
                have = len(out)
                if far > have or far > reach or far < 1:
                    raise ValueError("the packed data are damaged (a copy from before the start)")
                if far >= count:
                    out += out[have - far:have - far + count]
                else:
                    out += (out[have - far:] * (count // far + 1))[:count]
            left -= len(out) - before
            if left < 0:
                raise ValueError("the packed data are damaged (a block that is too long)")
        if len(out) % FRAME == 0:
            bits.n -= bits.n % 16                                       # every frame starts with a new word
    if total:
        _calls(out, total)
    return bytes(out[:size])
