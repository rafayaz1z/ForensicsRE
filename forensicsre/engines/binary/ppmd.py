"""PPMd variant H, unpacking only (re-19, gap G8): the method of 7z archives ("PPMD") and of the text mode of RAR 4.

Analogy: a reader who guesses the next letter from the letters before it. The archive only stores how wrong the guess was, so the reader
must guess exactly like the writer did: the same counts, the same roundings. One small difference and everything after it is nonsense,
which the checksum of the file then shows.

The method is public (Dmitry Shkarin, PPMd var.H, public domain). Own code with Python objects instead of one block of memory. The writer
starts again when its memory is full. One eighth of it holds text, and that limit is followed exactly. The other limit depends on how the
writer cuts up the rest, which is not rebuilt here: this reader stops with a reason when that part gets nearly full (an estimate).
"""
from __future__ import annotations

import time


class NotRead(ValueError):
    """The data are damaged, or a method is not read; the text says why."""


TIME_LIMIT = 40.0           # for one packed block, in seconds
TOP, BOT = 1 << 24, 1 << 15
BIN_ESC = (0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051)
EXP_ESC = (25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2)
NS2BS = [0, 2] + [4] * 9 + [6] * 245
NS2 = [0, 1, 2]
_m = _k = 1
_m = 3
while len(NS2) < 256:
    NS2.append(_m)
    _k -= 1
    if not _k:
        _m += 1
        _k = _m - 2


SIZES = [1, 2, 3, 4, *range(6, 13, 2), *range(15, 25, 3), *range(28, 129, 4)]       # blocks of memory the writer can ask for, in units of 12 bytes
UNITS = [0]
for _n in range(1, 129):
    UNITS.append(next(s for s in SIZES if s >= _n))


class State:
    __slots__ = ("symbol", "freq", "next")

    def __init__(self, symbol: int, freq: int, next_):
        self.symbol, self.freq, self.next = symbol, freq, next_      # next: a Context, a place in the text (number), or None


class Context:
    __slots__ = ("stats", "total", "suffix")

    def __init__(self, stats: list, total: int, suffix):
        self.stats, self.total, self.suffix = stats, total, suffix


class See:
    __slots__ = ("sum", "shift", "count")

    def __init__(self, value: int, shift: int, count: int):
        self.sum, self.shift, self.count = value, shift, count


class Range7z:
    """The number reader of 7z archives."""

    def __init__(self, data: bytes):
        if len(data) < 5 or data[0]:
            raise NotRead("the packed data do not begin as PPMd data do")
        self.data, self.at, self.code, self.range = data, 5, int.from_bytes(data[1:5], "big"), 0xFFFFFFFF

    def threshold(self, total: int) -> int:
        self.range //= total
        return self.code // self.range

    def bit(self, chance: int) -> int:
        bound = (self.range >> 14) * chance
        if self.code < bound:
            self.range, hit = bound, 0
        else:
            self.code, self.range, hit = self.code - bound, self.range - bound, 1
        self.decode_rest()
        return hit

    def decode(self, start: int, size: int) -> None:
        self.code -= start * self.range
        self.range *= size
        self.decode_rest()

    def decode_rest(self) -> None:
        while self.range < TOP:
            self.code = (self.code << 8 | (self.data[self.at] if self.at < len(self.data) else 0)) & 0xFFFFFFFF
            self.at += 1
            self.range = self.range << 8 & 0xFFFFFFFF

    def finish(self) -> None:
        if self.at > len(self.data) + 8:
            raise NotRead("the packed data are cut short")


class RangeRar:
    """The number reader of RAR 4."""

    def __init__(self, byte):
        self.byte, self.low, self.code, self.range = byte, 0, 0, 0xFFFFFFFF
        for _ in range(4):
            self.code = self.code << 8 | byte()

    def threshold(self, total: int) -> int:
        self.range //= total
        return ((self.code - self.low) & 0xFFFFFFFF) // self.range

    def bit(self, chance: int) -> int:
        if self.threshold(1 << 14) < chance:
            self.decode(0, chance)
            return 0
        self.decode(chance, (1 << 14) - chance)
        return 1

    def decode(self, start: int, size: int) -> None:
        low, span = (self.low + start * self.range) & 0xFFFFFFFF, self.range * size & 0xFFFFFFFF
        while True:
            if (low ^ (low + span)) & 0xFFFFFFFF >= TOP:
                if span >= BOT:
                    break
                span = -low & (BOT - 1)
            self.code = (self.code << 8 | self.byte()) & 0xFFFFFFFF
            span, low = span << 8 & 0xFFFFFFFF, low << 8 & 0xFFFFFFFF
        self.low, self.range = low, span


class Model:
    def __init__(self, order: int, memory: int, reader):
        if not 2 <= order <= 64:
            raise NotRead("the order of the PPMd model is not possible")
        self.order, self.reader = order, reader
        area = memory // 8 // 12 * 7
        self.text_end, self.unit_end = memory - area * 12, area * 85 // 100
        self.restart()

    def restart(self) -> None:
        self.fall, self.init_run = self.order, -min(self.order, 12) - 1
        self.run, self.success, self.flag, self.escape = self.init_run, 0, 0, 0
        self.low = self.high = Context([State(i, 1, None) for i in range(256)], 257, None)
        self.found = self.low.stats[0]
        self.bins = [[(1 << 14) - BIN_ESC[k & 7] // (i + 2) for k in range(64)] for i in range(128)]
        self.see = [[See((5 * i + 10) << 3, 3, 4) for _ in range(16)] for i in range(25)]
        self.text = bytearray()
        self.used = 129

    # --- one symbol ---
    def symbol(self) -> int:
        """The next byte, or -1 at the mark for the end."""
        reader, ctx, masked = self.reader, self.low, None
        stats = ctx.stats
        if len(stats) > 1:
            count, total = reader.threshold(ctx.total), 0
            s = stats[0]
            if count < s.freq:
                reader.decode(0, s.freq)
                self.found = s
                self.success = int(2 * s.freq > ctx.total)
                self.run += self.success
                ctx.total += 4
                s.freq += 4
                if s.freq > 124:
                    self._rescale()
                self._next()
                return s.symbol
            self.success = 0
            for i, s in enumerate(stats):
                total += s.freq
                if total > count:
                    reader.decode(total - s.freq, s.freq)
                    self.found = s
                    s.freq += 4
                    ctx.total += 4
                    if s.freq > stats[i - 1].freq:
                        stats[i], stats[i - 1] = stats[i - 1], s
                        if s.freq > 124:
                            self._rescale()
                    self._next()
                    return s.symbol
            if count >= ctx.total:
                raise NotRead("the packed data are damaged")
            self.flag = 8 if self.found.symbol >= 64 else 0
            reader.decode(total, ctx.total - total)
            masked = {s.symbol for s in stats}
        else:
            s = stats[0]
            self.flag = 8 if self.found.symbol >= 64 else 0
            row = self.bins[s.freq - 1]
            k = self.success + NS2BS[len(ctx.suffix.stats) - 1] + self.flag + (16 if s.symbol >= 64 else 0) + (self.run >> 26 & 32)
            chance = row[k]
            if not reader.bit(chance):
                row[k] = chance + 128 - ((chance + 32) >> 7)
                self.found = s
                s.freq += s.freq < 128
                self.success = 1
                self.run += 1
                self._next()
                return s.symbol
            chance -= (chance + 32) >> 7
            row[k] = chance
            self.escape = EXP_ESC[chance >> 10]
            masked = {s.symbol}
            self.success = 0
        while True:
            seen = len(masked)
            while True:
                self.fall += 1
                self.low = ctx = self.low.suffix
                if ctx is None:
                    return -1
                if len(ctx.stats) != seen:
                    break
            rest = [s for s in ctx.stats if s.symbol not in masked]
            n, size = len(ctx.stats), sum(s.freq for s in rest)
            if n != 256:
                if ctx.suffix is None:
                    raise NotRead("a state of the PPMd model that is not rebuilt")
                left = n - seen
                see = self.see[NS2[left - 1]][(left < len(ctx.suffix.stats) - n) + 2 * (ctx.total < 11 * n) + 4 * (seen > left) + self.flag]
                part = see.sum >> see.shift
                see.sum = (see.sum - part) & 0xFFFF
                part = part or 1
            else:
                see, part = None, 1
            count = reader.threshold(size + part)
            if count < size:
                total = 0
                for s in rest:
                    total += s.freq
                    if total > count:
                        break
                reader.decode(total - s.freq, s.freq)
                if see and see.shift < 7:
                    see.count -= 1
                    if not see.count:
                        see.sum = see.sum << 1 & 0xFFFF
                        see.count = 3 << see.shift & 0xFF
                        see.shift += 1
                self.found = s
                ctx.total += 4
                s.freq += 4
                if s.freq > 124:
                    self._rescale()
                self.run = self.init_run
                self._update()
                return s.symbol
            if count >= size + part:
                raise NotRead("the packed data are damaged")
            reader.decode(size, part)
            if see:
                see.sum = (see.sum + size + part) & 0xFFFF
            masked.update(s.symbol for s in rest)

    # --- the model learns ---
    def _next(self) -> None:
        c = self.found.next
        if not self.fall and type(c) is Context:
            self.low = self.high = c
        else:
            self._update()

    def _rescale(self) -> None:
        ctx, s, add = self.low, self.found, int(self.fall != 0)
        stats = ctx.stats
        stats.remove(s)
        stats.insert(0, s)
        escape = ctx.total - s.freq
        s.freq = (s.freq + 4 + add) >> 1
        total = s.freq
        for i in range(1, len(stats)):
            x = stats[i]
            escape -= x.freq
            x.freq = (x.freq + add) >> 1
            total += x.freq
            j = i
            while j and x.freq > stats[j - 1].freq:
                stats[j] = stats[j - 1]
                j -= 1
            stats[j] = x
        if not stats[-1].freq:
            before = len(stats)
            while not stats[-1].freq:
                stats.pop()
            escape += before - len(stats)
            if len(stats) == 1:
                one = stats[0]
                while True:
                    one.freq -= one.freq >> 1
                    escape >>= 1
                    if escape <= 1:
                        break
                self.found = one
                return
        ctx.total = total + escape - (escape >> 1)
        self.found = stats[0]

    def _successors(self, skip: bool, first):
        ctx, branch, states = self.low, self.found.next, []
        symbol = self.found.symbol
        if not skip:
            states.append(self.found)
        while ctx.suffix:
            ctx = ctx.suffix
            if first is not None:
                s, first = first, None
            else:
                s = next((x for x in ctx.stats if x.symbol == symbol), None)
                if s is None:
                    raise NotRead("the packed data are damaged")
            if s.next is not branch and s.next != branch:
                ctx = s.next
                if not states:
                    return ctx
                break
            states.append(s)
        if type(branch) is not int or branch >= len(self.text) or type(ctx) is not Context:
            raise NotRead("the packed data are damaged")
        symbol = self.text[branch]
        if len(ctx.stats) == 1:
            freq = ctx.stats[0].freq
        else:
            s = next((x for x in ctx.stats if x.symbol == symbol), None)
            if s is None:
                raise NotRead("the packed data are damaged")
            cf = s.freq - 1
            rest = ctx.total - len(ctx.stats) - cf
            freq = 1 + (int(5 * cf > rest) if 2 * cf <= rest else (2 * cf + 3 * rest - 1) // (2 * rest) if rest > 0 else 1)
        for s in reversed(states):
            ctx = Context([State(symbol, freq & 0xFF, branch + 1)], 0, ctx)
            s.next = ctx
            self.used += 1
        return ctx

    def _update(self) -> None:
        found, low = self.found, self.low
        symbol, after, s = found.symbol, found.next, None
        if found.freq < 31 and low.suffix:
            c = low.suffix
            if len(c.stats) == 1:
                s = c.stats[0]
                s.freq += s.freq < 32
            else:
                i = next((i for i, x in enumerate(c.stats) if x.symbol == symbol), None)
                if i is None:
                    raise NotRead("the packed data are damaged")
                s = c.stats[i]
                if i and s.freq >= c.stats[i - 1].freq:
                    c.stats[i], c.stats[i - 1] = c.stats[i - 1], s
                if s.freq < 115:
                    s.freq += 2
                    c.total += 2
        if not self.fall:
            self.low = self.high = found.next = self._successors(True, s)
            return
        self.text.append(symbol)
        place = len(self.text)
        if place >= self.text_end:
            self.restart()
            return
        if self.used > self.unit_end:
            raise NotRead("the memory of the PPMd model would be full here; what the writer did then is not rebuilt")
        target = place
        if after is not None:
            if type(after) is int:
                after = self._successors(False, s)
            self.fall -= 1
            if not self.fall:
                target = after
                if self.high is not low:
                    del self.text[-1]
        else:
            found.next = place
            after = low
        n = len(low.stats)
        # a context with one symbol keeps no total of its own; its two bytes hold the symbol and its count
        total = low.total if n > 1 else low.stats[0].symbol | low.stats[0].freq << 8
        rest = total - n - (found.freq - 1)
        c = self.high
        while c is not low:
            k = len(c.stats)
            if k > 1:
                c.total += (2 * k < n) + 2 * ((4 * k <= n) & (c.total <= 8 * k))
                if not k & 1:
                    self.used += UNITS[k // 2 + 1] - UNITS[k // 2]
            else:
                one = c.stats[0]
                one.freq = one.freq << 1 if one.freq < 30 else 120
                c.total = one.freq + self.escape + (n > 3)
                self.used += 1
            cf, sf = 2 * found.freq * (c.total + 6), rest + c.total
            if cf < 6 * sf:
                cf = 1 + (cf > sf) + (cf >= 4 * sf)
                c.total += 3
            else:
                cf = 4 + (cf >= 9 * sf) + (cf >= 12 * sf) + (cf >= 15 * sf)
                c.total += cf
            c.stats.append(State(symbol, cf, target))
            c = c.suffix
        self.low = self.high = after


def unpack_7z(data: bytes, props: bytes, size: int) -> bytes:
    if len(props) != 5:
        raise NotRead("the settings of packing method PPMD are not understood")
    reader = Range7z(data)
    model, out = Model(props[0], int.from_bytes(props[1:], "little"), reader), bytearray()
    step, until = model.symbol, time.monotonic() + TIME_LIMIT
    while len(out) < size:
        value = step()
        if value < 0:
            raise NotRead("the packed data end too early")
        out.append(value)
        if not len(out) & 0xFFF:
            reader.finish()
            if time.monotonic() > until:
                raise NotRead("the time for unpacking was over")
    return bytes(out)
