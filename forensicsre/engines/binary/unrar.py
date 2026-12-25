"""RAR's own packing, unpacking only (re-19, gap G8): the methods of RAR 5 to 7 (archive version 5) and of RAR 3 and 4 (version 29).

Analogy: packed text says "copy 12 letters from 300 letters ago" instead of writing them again, and frequent signs get short codes. On
top of that the writer may have changed machine code or pictures so that they pack better (filters); that change is undone at the end.

Own code. The formats are known from public descriptions and from what archives hold; the licence of unrar forbids only using its source
to build a packer, and no packer is built here. Every file is checked against the checksum in the archive by the caller.
The methods of RAR 1.4 to 2.x and the filters for pictures, sound and Itanium programs are in unrar_old.py.
"""
from __future__ import annotations

import copy
import time
import zlib

from . import unrar_old
from .ppmd import Model, NotRead, RangeRar

ESCAPE_LIMIT = 1 << 13


class _Bits:
    __slots__ = ("data", "pos", "end")

    def __init__(self, data: bytes, start: int = 0):
        self.data, self.pos, self.end = data, start * 8, len(data) * 8

    def peek16(self) -> int:
        at = self.pos >> 3
        return int.from_bytes(self.data[at:at + 3].ljust(3, b"\0"), "big") >> (8 - (self.pos & 7)) & 0xFFFF

    def get(self, n: int) -> int:
        if not n:
            return 0
        pos = self.pos
        self.pos = stop = pos + n
        if stop > self.end + 64:
            raise NotRead("the packed data are cut short")
        last = (stop + 7) >> 3
        return int.from_bytes(self.data[pos >> 3:last].ljust(last - (pos >> 3), b"\0"), "big") >> ((last << 3) - stop) & ((1 << n) - 1)

    def align(self) -> None:
        self.pos = (self.pos + 7) & ~7


def _codes(lengths: list) -> tuple:
    """Table of 2 to the 15 entries would be slow to build for small blocks: (short table of 10 bits, limits, first places, symbols)."""
    counts = [0] * 16
    for n in lengths:
        counts[n] += 1
    counts[0] = 0
    symbols = sorted((i for i, n in enumerate(lengths) if n), key=lambda i: lengths[i])
    limits, places, code, at = [0] * 16, [0] * 16, 0, 0
    for n in range(1, 16):
        places[n] = at - code
        code += counts[n]
        at += counts[n]
        limits[n] = code << (16 - n)
        code <<= 1
    if limits[15] > 65536 or any(limits[n] > 65536 for n in range(1, 16)):
        raise NotRead("the packed data are damaged (code table)")
    short, code = [0] * 1024, 0
    for s in symbols:
        n = lengths[s]
        if n > 10:
            break
        span = 1 << (10 - n)
        short[code:code + span] = [n << 16 | s] * span
        code += span
    return short, limits, places, symbols


def _symbol(bits: _Bits, table: tuple) -> int:
    at = bits.pos >> 3
    v = int.from_bytes(bits.data[at:at + 3].ljust(3, b"\0"), "big") >> (8 - (bits.pos & 7)) & 0xFFFF
    e = table[0][v >> 6]
    if e:
        bits.pos += e >> 16
        return e & 0xFFFF
    limits = table[1]
    for n in range(1, 16):
        if v < limits[n]:
            bits.pos += n
            return table[3][table[2][n] + (v >> (16 - n))]
    raise NotRead("the packed data are damaged")


def _copy(out: bytearray, distance: int, length: int) -> None:
    start = len(out) - distance
    if start < 0 or distance < 1:
        raise NotRead("the packed data are damaged (a copy from before the beginning)")
    if distance >= length:
        out += out[start:start + length]
    else:
        part = bytes(out[start:])
        out += (part * (length // distance + 1))[:length]


def _x86(data: bytearray, start: int, jumps: bool, mask: int = 0xFFFFFFFF) -> None:
    """Packed calls hold the place they go to; a program holds the distance."""
    p, stop = 0, len(data) - 4
    while p < stop:
        b = data[p]
        p += 1
        if b == 0xE8 or jumps and b == 0xE9:
            here, value = (p + start) & mask, int.from_bytes(data[p:p + 4], "little")
            if value & 0x80000000:
                if not (value + here) & 0x80000000:
                    data[p:p + 4] = ((value + 0x1000000) & 0xFFFFFFFF).to_bytes(4, "little")
            elif (value - 0x1000000) & 0x80000000:
                data[p:p + 4] = ((value - here) & 0xFFFFFFFF).to_bytes(4, "little")
            p += 4


def _delta(data: bytes, channels: int) -> bytearray:
    out, at = bytearray(len(data)), 0
    for c in range(channels):
        last = 0
        for i in range(c, len(data), channels):
            last = (last - data[at]) & 255
            out[i] = last
            at += 1
    return out


def _filter5(data: bytes, kind: int, channels: int, start: int) -> bytearray:
    if kind == 0:
        return _delta(data, channels)
    out = bytearray(data)
    if kind in (1, 2):
        _x86(out, start, kind == 2, 0xFFFFFF)
    elif kind == 3:
        for p in range(0, len(out) - 3, 4):
            if out[p + 3] == 0xEB:
                value = (int.from_bytes(out[p:p + 3], "little") - ((start + p) >> 2)) & 0xFFFFFF
                out[p:p + 3] = value.to_bytes(3, "little")
    else:
        raise NotRead("a filter that is not known")
    return out


class Unpacker:
    """One archive; a solid archive keeps the text of the files before, so files must be given in their order."""

    def __init__(self, deadline: float | None = None):
        self.history, self.deadline = bytearray(), deadline
        self.old, self.length = [0, 0, 0, 0], 0
        self.tables, self.lengths, self.model, self.escape, self.filters, self.last = None, None, None, 2, [], 0
        self.fresh, self.text, self.repeat, self.low, self.at, self.raw = False, False, 0, 0, 0, b""
        self.before = None

    def mark(self):
        """A copy of the state, to go back when a password does not fit."""
        return copy.deepcopy(self)

    def _time(self) -> None:
        if self.deadline is not None and time.monotonic() > self.deadline:
            raise NotRead("the time for unpacking was over")

    def _finish(self, out: bytearray, base: int, size: int, filters: list, solid_limit: int) -> bytes:
        if len(out) - base < size:
            raise NotRead("the packed data are cut short")
        made = bytearray(out[base:base + size])
        for start, length, work in filters:
            if start + length > size:
                raise NotRead("a filter that runs past the end of the file")
            part = work(bytes(made[start:start + length]), start)
            made[start:start + length] = part
        self.history = out[-solid_limit:]
        return bytes(made)

    # --- RAR 1.4 to 2.x ---
    def file_old(self, data: bytes, size: int, window: int, solid: bool, version: int) -> bytes:
        kind = unrar_old.Old20 if version >= 20 else unrar_old.Old15
        if not solid or not isinstance(self.before, kind):
            self.__init__(self.deadline)
            self.before = kind()
        out, bits = self.history, _Bits(data)
        base = len(out)
        if size and version >= 20:
            unrar_old.file20(self.before, bits, out, base + size, _copy, self._time, _codes, _symbol,
                             ((LENGTHS, LENGTH_BITS), (DISTANCES, DISTANCE_BITS), (SHORT, SHORT_BITS)))
        elif size:
            unrar_old.file15(self.before, bits, out, base + size, _copy, self._time)
        return self._finish(out, base, size, [], max(window, 1 << 16))

    # --- archive version 5 ---
    def file5(self, data: bytes, size: int, window: int, solid: bool) -> bytes:
        if not solid:
            self.__init__(self.deadline)
        out, filters, bits = self.history, [], _Bits(data)
        base, sizes = len(out), (306, 64, 16, 44)
        block_end = last = 0
        while len(out) - base < size:
            self._time()
            if bits.pos >= block_end:                                          # the next block
                if last:
                    break
                bits.align()
                flags, check = bits.get(8), bits.get(8)
                count = (flags >> 3 & 3) + 1
                if count == 4:
                    raise NotRead("the packed data are damaged (block header)")
                raw = [bits.get(8) for _ in range(count)]
                total = 0x5A ^ flags
                for b in raw:
                    total ^= b
                if total != check:
                    raise NotRead("the packed data are damaged (block header)")
                block_end = bits.pos + (int.from_bytes(bytes(raw), "little") - 1) * 8 + (flags & 7) + 1
                last = flags & 64
                if flags & 128:
                    self.tables = self._tables5(bits, sizes)
                if self.tables is None:
                    raise NotRead("the packed data are damaged (no code table)")
            main, dist, low, again = self.tables
            stop, turn = base + size, 0
            while bits.pos < block_end and len(out) < stop:
                turn += 1
                if not turn & 0xFFFF:
                    self._time()
                s = _symbol(bits, main)
                if s < 256:
                    out.append(s)
                    continue
                if s >= 262:
                    length = self._length5(bits, s - 262)
                    slot = _symbol(bits, dist)
                    if slot < 4:
                        distance = 1 + slot
                    else:
                        n = (slot >> 1) - 1
                        distance = 1 + ((2 | slot & 1) << n)
                        if n >= 4:
                            distance += (bits.get(n - 4) << 4) + _symbol(bits, low)
                        else:
                            distance += bits.get(n)
                    length += (distance > 0x100) + (distance > 0x2000) + (distance > 0x40000)
                    self.old = [distance, *self.old[:3]]
                    self.length = length
                elif s == 256:
                    start, length = self._number5(bits), self._number5(bits)
                    kind = bits.get(3)
                    channels = bits.get(5) + 1 if kind == 0 else 0
                    at = len(out) - base + start
                    filters.append((at, length, lambda part, here, k=kind, c=channels: _filter5(part, k, c, here)))
                    if len(filters) > ESCAPE_LIMIT:
                        raise NotRead("too many filters")
                    continue
                elif s == 257:
                    if not self.length:
                        continue
                    distance, length = self.old[0], self.length
                else:
                    distance = self.old.pop(s - 258)
                    self.old.insert(0, distance)
                    self.length = length = self._length5(bits, _symbol(bits, again))
                _copy(out, distance, length)
        return self._finish(out, base, size, filters, window)

    @staticmethod
    def _number5(bits: _Bits) -> int:
        return int.from_bytes(bytes([bits.get(8) for _ in range(bits.get(2) + 1)]), "little")

    @staticmethod
    def _length5(bits: _Bits, slot: int) -> int:
        if slot < 8:
            return 2 + slot
        n = (slot >> 2) - 1
        return 2 + ((4 | slot & 3) << n) + bits.get(n)

    @staticmethod
    def _small(bits: _Bits) -> tuple:
        sizes = []
        while len(sizes) < 20:
            n = bits.get(4)
            if n == 15:
                zeros = bits.get(4)
                if zeros:
                    sizes += [0] * (zeros + 2)
                    continue
            sizes.append(n)
        return _codes(sizes[:20])

    def _tables5(self, bits: _Bits, sizes: tuple) -> list:
        small, out, want = self._small(bits), [], sum(sizes)
        while len(out) < want:
            n = _symbol(bits, small)
            if n < 16:
                out.append(n)
            elif n < 18:
                if not out:
                    raise NotRead("the packed data are damaged (code table)")
                out += [out[-1]] * (bits.get(3) + 3 if n == 16 else bits.get(7) + 11)
            else:
                out += [0] * (bits.get(3) + 3 if n == 18 else bits.get(7) + 11)
        tables, at = [], 0
        for n in sizes:
            tables.append(_codes(out[at:at + n]))
            at += n
        return tables

    # --- archive version 4, methods of RAR 3 and 4 ---
    def file4(self, data: bytes, size: int, window: int, solid: bool) -> bytes:
        if not solid:
            self.__init__(self.deadline)
        out, filters, bits = self.history, [], _Bits(data)
        base = len(out)
        stop, turn = base + size, 0
        text = self._tables4(bits) if self.tables is None and self.model is None or not solid or self.fresh else self.text
        if text and self.raw is not data:
            self.raw, self.at = data, 0
        while len(out) < stop:
            turn += 1
            if not turn & 0x3FFF:
                self._time()
            if text:
                s = self.model.symbol()
                if s < 0:
                    raise NotRead("the packed data are damaged")
                if s != self.escape:
                    out.append(s)
                    continue
                s = self.model.symbol()
                if s == 0:
                    bits.pos = self.at * 8
                    text = self._tables4(bits)
                elif s in (2, -1):
                    break
                elif s == 3:
                    first = self.model.symbol()
                    n = (first & 7) + 1
                    if n == 7:
                        n = self.model.symbol() + 7
                    elif n == 8:
                        n = self.model.symbol() << 8 | self.model.symbol()
                    self._program(first, bytes([self.model.symbol() & 255 for _ in range(n)]), len(out) - base, filters)
                elif s == 4:
                    distance = self.model.symbol() << 16 | self.model.symbol() << 8 | self.model.symbol()
                    _copy(out, distance + 2, self.model.symbol() + 32)
                elif s == 5:
                    _copy(out, 1, self.model.symbol() + 4)
                else:
                    out.append(self.escape)
                continue
            main, dist, low, again = self.tables
            s = _symbol(bits, main)
            if s < 256:
                out.append(s)
                continue
            if s >= 271:
                length = LENGTHS[s - 271] + 3 + bits.get(LENGTH_BITS[s - 271])
                slot = _symbol(bits, dist)
                distance, n = DISTANCES[slot] + 1, DISTANCE_BITS[slot]
                if n and slot > 9:
                    if n > 4:
                        distance += bits.get(n - 4) << 4
                    if self.repeat:
                        self.repeat -= 1
                        distance += self.low
                    else:
                        x = _symbol(bits, low)
                        if x == 16:
                            self.repeat = 15
                            distance += self.low
                        else:
                            distance += x
                            self.low = x
                elif n:
                    distance += bits.get(n)
                length += (distance >= 0x2000) + (distance >= 0x40000)
                self.old = [distance, *self.old[:3]]
            elif s == 256:
                if bits.get(1):
                    text = self._tables4(bits)
                    continue
                self.fresh = bool(bits.get(1))
                break
            elif s == 257:
                first = bits.get(8)
                n = (first & 7) + 1
                n = bits.get(8) + 7 if n == 7 else bits.get(16) if n == 8 else n
                self._program(first, bytes([bits.get(8) for _ in range(n)]), len(out) - base, filters)
                continue
            elif s == 258:
                if not self.length:
                    continue
                distance, length = self.old[0], self.length
            elif s < 263:
                distance = self.old.pop(s - 259)
                self.old.insert(0, distance)
                x = _symbol(bits, again)
                length = LENGTHS[x] + 2 + bits.get(LENGTH_BITS[x])
            else:
                distance, length = SHORT[s - 263] + 1 + bits.get(SHORT_BITS[s - 263]), 2
                self.old = [distance, *self.old[:3]]
            self.length = length
            _copy(out, distance, length)
        else:
            # the end mark may stand behind the last byte; it says whether the next file of a solid archive brings new tables
            if not text and self.tables:
                try:
                    if _symbol(bits, self.tables[0]) == 256 and not bits.get(1):
                        self.fresh = bool(bits.get(1))
                except NotRead:
                    pass
        self.text = text
        return self._finish(out, base, size, filters, window)

    def _byte(self) -> int:
        self.at += 1
        if self.at > len(self.raw) + 8:
            raise NotRead("the packed data are cut short")
        return self.raw[self.at - 1] if self.at <= len(self.raw) else 0

    def _tables4(self, bits: _Bits) -> bool:
        """New tables; True when the text method (PPMd) follows."""
        bits.align()
        if bits.get(1):
            bits.pos -= 1
            self.raw, self.at = bits.data, bits.pos >> 3
            flags = self._byte()
            memory = self._byte() if flags & 32 else 0
            if flags & 64:
                self.escape = self._byte()
            elif flags & 32:
                self.escape = 2
            reader = RangeRar(self._byte)
            if flags & 32:
                order = (flags & 31) + 1
                order = 16 + (order - 16) * 3 if order > 16 else order
                self.model = Model(order, (memory + 1) << 20, reader)
            elif self.model is None:
                raise NotRead("the packed data are damaged (no text model)")
            else:
                self.model.reader = reader
            return True
        self.low = self.repeat = 0
        keep = bits.get(1)
        lengths = self.lengths if keep and self.lengths else [0] * 404
        small, out = self._small(bits), []
        while len(out) < 404:
            n = _symbol(bits, small)
            if n < 16:
                out.append((n + lengths[len(out)]) & 15)
            elif n < 18:
                if not out:
                    raise NotRead("the packed data are damaged (code table)")
                out += [out[-1]] * (bits.get(3) + 3 if n == 16 else bits.get(7) + 11)
            else:
                out += [0] * (bits.get(3) + 3 if n == 18 else bits.get(7) + 11)
        self.lengths = out = out[:404]
        self.tables = [_codes(out[:299]), _codes(out[299:359]), _codes(out[359:376]), _codes(out[376:])]
        return False

    def _program(self, first: int, code: bytes, at: int, filters: list) -> None:
        """RAR 3 filters are small programs. The usual ones are known by their checksum and done here; a program is never run."""
        bits = _Bits(code + bytes(8))

        def number() -> int:
            kind = bits.get(2)
            if kind == 0:
                return bits.get(4)
            if kind == 1:
                high = bits.get(4)
                return high << 4 | bits.get(4) if high else 0xFFFFFF00 | bits.get(8)
            return bits.get(16) if kind == 2 else bits.get(32)

        if first & 128:
            place = number()
            if not place:
                self.filters = []
            else:
                place -= 1
        else:
            place = self.last
        if place > len(self.filters):
            raise NotRead("the packed data are damaged (filter)")
        self.last, new = place, place == len(self.filters)
        if new:
            self.filters.append([None, 0])
        start = number() + (258 if first & 64 else 0)
        length = number() if first & 32 else self.filters[place][1]
        registers = [0] * 7
        if first & 16:
            mask = bits.get(7)
            for i in range(7):
                if mask >> i & 1:
                    registers[i] = number()
        if new:
            size = number()
            if not 0 < size < 0x10000:
                raise NotRead("the packed data are damaged (filter)")
            program = bytes([bits.get(8) for _ in range(size)])
            self.filters[place][0] = PROGRAMS.get((len(program), zlib.crc32(program)), "a filter that is not known")
        self.filters[place][1] = length
        kind = self.filters[place][0]
        if kind not in PROGRAMS.values():
            raise NotRead(f"{kind}; it is not undone")

        def work(part: bytes, here: int) -> bytes:
            if kind == "delta":
                if not 0 < registers[0] <= 1024:
                    raise NotRead("the packed data are damaged (filter)")
                return _delta(part, registers[0])
            if kind == "the filter for pictures":
                return unrar_old.picture(part, registers[0], registers[1])
            if kind == "the filter for sound":
                return unrar_old.sound(part, registers[0])
            if kind == "the filter for Itanium programs":
                return unrar_old.itanium(part, here)
            data = bytearray(part)
            _x86(data, here, kind != "x86 calls")
            return data
        filters.append((at + start, length, work))


def _steps(pairs: list) -> tuple:
    bases, bits, at = [], [], 0
    for count, n in pairs:
        for _ in range(count):
            bases.append(at)
            bits.append(n)
            at += 1 << n
    return bases, bits


LENGTHS, LENGTH_BITS = _steps([(8, 0), (4, 1), (4, 2), (4, 3), (4, 4), (4, 5)])
DISTANCES, DISTANCE_BITS = _steps([(4, 0), *((2, n) for n in range(1, 16)), (14, 16), (12, 18)])
SHORT, SHORT_BITS = (0, 4, 8, 16, 32, 64, 128, 192), (2, 2, 3, 4, 5, 6, 6, 6)
PROGRAMS = {(53, 0xAD576887): "x86 calls", (57, 0x3CD7E57E): "x86 calls and jumps", (120, 0x3769893F): "the filter for Itanium programs",
            (29, 0x0E06077D): "delta", (149, 0x1C2C5DC8): "the filter for pictures", (216, 0xBC85E701): "the filter for sound"}
