"""PPMd variant I (revision 1), unpacking only (rx-20, gap G63): the PPMd method inside ZIP files (method 98).

Analogy: the same guessing reader as PPMd variant H (ppmd.py), but a later edition of the rule book. Many small rules changed (how the
chances of a context are set up, how often counts grow, which notes are kept about a context), and one wrong rule turns the rest of the
file into nonsense; the checksum of the ZIP entry then shows it.

The method is public (Dmitry Shkarin, PPMd var.I, public domain). Written in our own Python code from the public-domain description of
Igor Pavlov's implementation. The writer has three ways to go on when its memory is full: start again ("restart"), cut the model down
("cut-off", since rx-27) or keep the model as it is and only go on counting ("freeze", since reva-final-03). The writer's
memory is kept book on exactly as the writer does it (where each block and each context lies, the lists of free blocks, joining free
neighbours, the text room growing back), because both ways depend on it; the contents of the memory are Python objects instead.
"""
from __future__ import annotations

import time

from .ppmd import BIN_ESC, EXP_ESC, NS2BS, NotRead, RangeRar, State

TIME_LIMIT = 60.0
NEW_MIN_CONTEXT = True        # rx-27: after a cut-off the next symbol is read in the root context (MinContext = MaxContext)
MAX_FREQ = 124
NS2I = list(range(5))                                                    # var.I counts contexts in other groups than var.H
_m, _k = 5, 1
while len(NS2I) < 260:
    NS2I.append(_m)
    _k -= 1
    if not _k:
        _m += 1
        _k = _m - 4


I2U, U2I = [], [0]                                                       # blocks of 1, 2, 3, 4, 6, 8 ... 128 units of 12 bytes
for _i in range(38):
    I2U.append((I2U[-1] if I2U else 0) + (4 if _i >= 12 else (_i >> 2) + 1))
for _n in range(1, 129):
    U2I.append(next(i for i, u in enumerate(I2U) if u >= _n))
UNIT, LAST = 12, 37


class Full(Exception):
    """The writer's memory has no room left here."""


class Context:
    __slots__ = ("stats", "total", "suffix", "flags", "place", "at")

    def __init__(self, stats: list, total: int, suffix, flags: int = 0, place: int = 0, at: int = 0):
        self.stats, self.total, self.suffix, self.flags = stats, total, suffix, flags
        self.place = place                                                # where its list of symbols lies (two symbols or more)
        self.at = at                                                      # rx-27: where the context itself lies (one unit)


class Memory:
    """Where the writer keeps contexts and lists of symbols: the same places, the same free lists, the same joining of free blocks."""

    def __init__(self, size: int):
        self.size = size
        self.reset()

    def reset(self) -> None:
        self.free = [[] for _ in range(38)]                               # newest at the end
        self.nodes = {}                                                   # place of a free block: its length (its mark is in memory)
        self.glue = 0
        self.high = self.size
        self.low = self.start = self.size - self.size // 8 // UNIT * 7 * UNIT

    def insert(self, place: int, index: int) -> None:
        self.nodes[place] = I2U[index]
        self.free[index].append(place)

    def remove(self, index: int) -> int:
        place = self.free[index].pop()
        del self.nodes[place]
        return place

    def split(self, place: int, old: int, new: int) -> None:
        nu = I2U[old] - I2U[new]
        place += I2U[new] * UNIT
        i = U2I[nu]
        if I2U[i] != nu:
            i -= 1
            k = I2U[i]
            self.insert(place + k * UNIT, nu - k - 1)
        self.insert(place, i)

    def _glue(self) -> None:
        self.glue = 1 << 13
        nodes = self.nodes
        if self.low != self.high:
            nodes.pop(self.low, None)                                     # a mark that is not free: the end of the used part
        chain = []
        for index in range(38):
            for place in reversed(self.free[index]):
                nu = nodes[place]
                if nu:
                    chain.append(place)
                    while nodes.get(place + nu * UNIT):
                        after = place + nu * UNIT
                        nu += nodes[after]
                        nodes[after] = 0
                    nodes[place] = nu
            self.free[index] = []
        left = {p: n for p, n in nodes.items() if n}
        self.nodes = {}
        for place in chain:
            nu = left.get(place, 0)
            if not nu:
                continue
            while nu > 128:
                self.insert(place, LAST)
                nu -= 128
                place += 128 * UNIT
            i = U2I[nu]
            if I2U[i] != nu:
                i -= 1
                k = I2U[i]
                self.insert(place + k * UNIT, nu - k - 1)
            self.insert(place, i)

    def rare(self, index: int, text: int) -> int:
        if not self.glue:
            self._glue()
            if self.free[index]:
                return self.remove(index)
        i = index
        while True:
            i += 1
            if i == 38:
                size = I2U[index] * UNIT
                self.glue -= 1
                if self.start - text > size:
                    self.start -= size
                    return self.start
                raise Full
            if self.free[i]:
                break
        place = self.remove(i)
        self.split(place, i, index)
        return place

    def units(self, index: int, text: int) -> int:
        if self.free[index]:
            return self.remove(index)
        size = I2U[index] * UNIT
        if size <= self.high - self.low:
            self.low += size
            return self.low - size
        return self.rare(index, text)

    def context(self, text: int) -> int:
        if self.high != self.low:
            self.high -= UNIT
            return self.high
        if self.free[0]:
            return self.remove(0)
        return self.rare(0, text)

    def shrink(self, place: int, old: int, new: int) -> int:
        i0, i1 = U2I[old], U2I[new]
        if i0 == i1:
            return place
        if self.free[i1]:
            moved = self.remove(i1)
            self.insert(place, i0)
            return moved
        self.split(place, i0, i1)
        return place


class See:
    __slots__ = ("sum", "shift", "count")

    def __init__(self, value: int, shift: int, count: int):
        self.sum, self.shift, self.count = value, shift, count


def _find(ctx: Context, symbol: int) -> State:
    for s in ctx.stats:
        if s.symbol == symbol:
            return s
    raise NotRead("the packed data are damaged")


class Model:
    def __init__(self, order: int, memory: int, restore: int, reader):
        if not 2 <= order <= 16:
            raise NotRead("the order of the PPMd model is not possible")
        if restore not in (0, 1, 2):
            raise NotRead("the way the writer starts its model again is not known (only restart, cut-off and freeze exist)")
        self.order, self.restore, self.reader = order, restore, reader    # restore becomes 3 when a "freeze" model is frozen
        self.after = None                                                 # where the reader wanted to go when the memory ran out
        self.memory = Memory(memory)
        self.restart()

    def restart(self) -> None:
        self.fall, self.init_run = self.order, -min(self.order, 12) - 1
        self.run, self.success, self.escape = self.init_run, 0, 0
        mem = self.memory
        mem.reset()
        mem.high -= UNIT
        self.low = self.high = Context([State(i, 1, None) for i in range(256)], 257, None, 0, mem.low, mem.high)
        mem.low += 128 * UNIT
        self.found = self.low.stats[0]
        self.bins, i = [], 0
        for m in range(25):
            while NS2I[i] == m:
                i += 1
            row = [0] * 64
            for k in range(8):
                for r in range(0, 64, 8):
                    row[k + r] = (1 << 14) - BIN_ESC[k] // (i + 1)
            self.bins.append(row)
        self.see, i = [], 0
        for m in range(24):
            while NS2I[i + 3] == m + 3:
                i += 1
            self.see.append([See((2 * i + 5) << 3, 3, 7) for _ in range(32)])
        self.text = bytearray()

    def _full(self) -> None:
        """The writer's memory is full here (RestoreModel). Restart: start again. Cut-off (rx-27): take back the symbol that was just added,
        make the counts smaller, and cut the tree of contexts down until at most three quarters of the memory are used."""
        if not self.restore:
            self.restart()
            return
        mem, c = self.memory, self.high
        self.text = bytearray()
        while c is not self.failed:
            c.stats.pop()
            if len(c.stats) == 1:
                s = c.stats[0]
                c.flags = (c.flags & 0x10) + 0x08 * (s.symbol >= 0x40)
                self._special_free(c.place)
                s.freq = (s.freq + 11) >> 3
                c.total = s.symbol | s.freq << 8
            else:
                self._refresh(c, (len(c.stats) + 2) >> 1, 0)
            c = c.suffix
        while c is not self.low:
            if len(c.stats) == 1:
                c.stats[0].freq -= c.stats[0].freq >> 1
            else:
                c.total += 4
                if c.total > 128 + 4 * (len(c.stats) - 1):
                    self._refresh(c, (len(c.stats) + 1) >> 1, 1)
            c = c.suffix
        if self.restore == 3:
            if type(self.after) is not Context:
                raise NotRead("the packed data are damaged")
            self.low = self.high = self.after
            mem.glue += not len(mem.free[1]) & 1
            return
        if self.restore == 2:
            while self.high.suffix:
                self.high = self.high.suffix
            self._bare(self.high, 0)
            self.restore, mem.glue, self.fall, self.low = 3, 0, self.order, self.high
            return
        if self._used() < mem.size >> 1:
            self.restart()
            return
        while self.high.suffix:
            self.high = self.high.suffix
        while True:
            self._cut(self.high, 0)
            self._expand()
            if self._used() <= 3 * (mem.size >> 2):
                break
        mem.glue = 0
        self.fall = self.order
        if NEW_MIN_CONTEXT:
            self.low = self.high

    def _used(self) -> int:
        mem = self.memory
        return mem.size - (mem.high - mem.low) - mem.start - UNIT * sum(len(f) * I2U[i] for i, f in enumerate(mem.free))

    def _special_free(self, place: int) -> None:
        mem = self.memory
        if place != mem.start:
            mem.insert(place, 0)
        else:
            mem.start += UNIT

    def _above(self, x) -> bool:
        """Is this successor a context in the memory of units (and not a place in the text)?"""
        return type(x) is Context and x.at >= self.memory.start

    def _move_up(self, place: int, nu: int) -> int:
        mem, i = self.memory, U2I[nu]
        if place > mem.start + 16 * 1024 or not mem.free[i] or place > mem.free[i][-1]:
            return place
        moved = mem.remove(i)
        if place != mem.start:
            mem.insert(place, i)
        else:
            mem.start += I2U[i] * UNIT
        return moved

    def _refresh(self, ctx: Context, old: int, scale: int) -> None:
        stats = ctx.stats
        scale |= ctx.total >= 1 << 15                                     # as in revision 2 of the method; only a frozen model gets there
        ctx.place = self.memory.shrink(ctx.place, old, (len(stats) + 1) >> 1)
        flags = (ctx.flags & (0x10 + 0x04 * scale)) + 0x08 * (stats[0].symbol >= 0x40)
        escape = (ctx.total - stats[0].freq) & 0xFFFFFFFF
        stats[0].freq = (stats[0].freq + scale) >> scale
        total = stats[0].freq
        for s in stats[1:]:
            escape = (escape - s.freq) & 0xFFFFFFFF
            s.freq = (s.freq + scale) >> scale
            total += s.freq
            flags |= 0x08 * (s.symbol >= 0x40)
        ctx.total = (total + ((escape + scale) >> scale)) & 0xFFFF
        ctx.flags = flags & 0xFF

    def _cut(self, ctx: Context, order: int):
        """CutOff: drop every successor that points into the text (it was emptied), and contexts that keep nothing."""
        mem = self.memory
        if len(ctx.stats) == 1:
            s = ctx.stats[0]
            if self._above(s.next):
                s.next = self._cut(s.next, order + 1) if order < self.order else None
                if s.next is not None or order <= 9:
                    return ctx
            self._special_free(ctx.at)
            return None
        stats = ctx.stats
        nu = (len(stats) + 1) >> 1
        ctx.place = self._move_up(ctx.place, nu)
        i = len(stats) - 1
        for k in range(len(stats) - 1, -1, -1):
            s = stats[k]
            if not self._above(s.next):
                s.next = None
                stats[k], stats[i] = stats[i], stats[k]
                i -= 1
            elif order < self.order:
                s.next = self._cut(s.next, order + 1)
            else:
                s.next = None
        if i != len(stats) - 1 and order:
            del stats[i + 1:]
            if i < 0:
                mem.insert(ctx.place, U2I[nu])
                self._special_free(ctx.at)
                return None
            if i == 0:
                s = stats[0]
                ctx.flags = (ctx.flags & 0x10) + 0x08 * (s.symbol >= 0x40)
                mem.insert(ctx.place, U2I[nu])
                s.freq = (s.freq + 11) >> 3
                ctx.total = s.symbol | s.freq << 8
            else:
                self._refresh(ctx, nu, int(ctx.total > 16 * i))
        return ctx

    def _bare(self, ctx: Context, order: int):
        """RemoveBinContexts (freeze): no successor may point into the text any more; a context with one symbol that leads nowhere is given up."""
        for s in reversed(ctx.stats):
            s.next = self._bare(s.next, order + 1) if self._above(s.next) and order < self.order else None
        if len(ctx.stats) == 1 and ctx.stats[0].next is None and len(ctx.suffix.stats) == 1:
            self.memory.insert(ctx.at, 0)
            return None
        return ctx

    def _expand(self) -> None:
        """ExpandTextArea: free blocks right at the start of the units become text room again."""
        mem = self.memory
        stop = mem.low if mem.low != mem.high else None
        taken, place = set(), mem.start
        while place in mem.nodes and place != stop:
            taken.add(place)
            place += mem.nodes[place] * UNIT
        mem.start = place
        if taken:
            for i, f in enumerate(mem.free):
                mem.free[i] = [x for x in f if x not in taken]
            for x in taken:
                del mem.nodes[x]

    # --- one symbol ---
    def symbol(self) -> int:
        """The next byte, or -1 at the mark for the end."""
        reader, ctx = self.reader, self.low
        stats = ctx.stats
        if len(stats) > 1:
            count = reader.threshold(ctx.total)
            s = stats[0]
            if count < s.freq:
                reader.decode(0, s.freq)
                self.found = s
                self.success = int(2 * s.freq >= ctx.total)
                self.run += self.success
                ctx.total += 4
                s.freq += 4
                if s.freq > MAX_FREQ:
                    self._rescale()
                self._next()
                return s.symbol
            self.success, high = 0, s.freq
            for i in range(1, len(stats)):
                s = stats[i]
                high += s.freq
                if high > count:
                    reader.decode(high - s.freq, s.freq)
                    self.found = s
                    s.freq += 4
                    ctx.total += 4
                    if s.freq > stats[i - 1].freq:
                        stats[i], stats[i - 1] = stats[i - 1], s
                        if s.freq > MAX_FREQ:
                            self._rescale()
                    self._next()
                    return s.symbol
            if count >= ctx.total:
                raise NotRead("the packed data are damaged")
            reader.decode(high, ctx.total - high)
            masked = {s.symbol for s in stats}
        else:
            s = stats[0]
            row = self.bins[NS2I[s.freq - 1]]
            k = NS2BS[len(ctx.suffix.stats) - 1] + self.success + ctx.flags + (self.run >> 26 & 32)
            chance = row[k]
            if not reader.bit(chance):
                row[k] = chance + 128 - ((chance + 32) >> 7)
                self.found = s
                s.freq += s.freq < 196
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
            seen = len(self.low.stats)
            while True:
                self.fall += 1
                ctx = self.low.suffix
                if ctx is None:
                    return -1
                self.low = ctx
                if len(ctx.stats) != seen:
                    break
            rest = [s for s in ctx.stats if s.symbol not in masked]
            high = sum(s.freq for s in rest)
            n = len(ctx.stats) - 1
            if n != 255:
                see = self.see[NS2I[n + 2] - 3][(ctx.total > 11 * (n + 1)) + 2 * (2 * n < len(ctx.suffix.stats) - 1 + seen - 1) + ctx.flags]
                part = see.sum >> see.shift
                see.sum = (see.sum - part) & 0xFFFF
                part += part == 0
            else:
                see, part = None, 1
            total = high + part
            count = reader.threshold(total)
            if count < high:
                run = 0
                for s in rest:
                    run += s.freq
                    if run > count:
                        break
                reader.decode(run - s.freq, s.freq)
                if see and see.shift < 7:
                    see.count -= 1
                    if not see.count:
                        see.sum = see.sum << 1 & 0xFFFF
                        see.count = 3 << see.shift & 0xFF
                        see.shift += 1
                self.found = s
                ctx.total += 4
                s.freq += 4
                if s.freq > MAX_FREQ:
                    self._rescale()
                self.run = self.init_run
                self._update()
                return s.symbol
            if count >= total:
                raise NotRead("the packed data are damaged")
            reader.decode(high, part)
            if see:
                see.sum = (see.sum + total) & 0xFFFF
            masked.update(s.symbol for s in rest)

    # --- the model learns ---
    def _next(self) -> None:
        c = self.found.next
        if not self.fall and type(c) is Context:
            self.low = self.high = c
        else:
            self._update()

    def _rescale(self) -> None:
        ctx, s = self.low, self.found
        stats = ctx.stats
        stats.remove(s)
        stats.insert(0, s)
        escape = ctx.total - s.freq
        add = int(self.fall != 0 or self.restore == 3)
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
                one.freq = min((2 * one.freq + escape - 1) // escape, MAX_FREQ // 3)
                ctx.flags = (ctx.flags & 0x10) + 8 * (one.symbol >= 0x40)
                self.memory.insert(ctx.place, U2I[(before + 1) >> 1])
                self.found = one
                return
            ctx.place = self.memory.shrink(ctx.place, (before + 1) >> 1, (len(stats) + 1) >> 1)
            ctx.flags = (ctx.flags & ~8) | 8 * any(x.symbol >= 0x40 for x in stats)
        ctx.total = total + escape - (escape >> 1)
        ctx.flags |= 4
        self.found = stats[0]

    def _successors(self, skip: bool, first, ctx: Context):
        branch, symbol, states = self.found.next, self.found.symbol, []
        if not skip:
            states.append(self.found)
        while ctx.suffix:
            ctx = ctx.suffix
            if first is not None:
                s, first = first, None
            elif len(ctx.stats) > 1:
                s = _find(ctx, symbol)
                if s.freq < MAX_FREQ - 9:
                    s.freq += 1
                    ctx.total += 1
            else:
                s = ctx.stats[0]
                s.freq += (len(ctx.suffix.stats) == 1) & (s.freq < 24)
            if s.next is not branch and s.next != branch:
                ctx = s.next
                if type(ctx) is not Context:
                    raise NotRead("the packed data are damaged")
                if not states:
                    return ctx
                break
            states.append(s)
        if type(branch) is not int or branch >= len(self.text):
            raise NotRead("the packed data are damaged")
        up = self.text[branch]
        flags = 0x10 * (symbol >= 0x40) + 8 * (up >= 0x40)
        if len(ctx.stats) == 1:
            freq = ctx.stats[0].freq
        else:
            cf = _find(ctx, up).freq - 1
            s0 = ctx.total - (len(ctx.stats) - 1) - cf
            if 2 * cf <= s0:
                freq = 1 + (5 * cf > s0)
            elif s0 > 0:
                freq = 1 + (cf + 2 * s0 - 3) // s0
            else:
                raise NotRead("the packed data are damaged")
        for s in reversed(states):
            at = self.memory.context(len(self.text))
            ctx = Context([State(up, freq & 0xFF, branch + 1)], 0, ctx, flags, 0, at)
            s.next = ctx
        return ctx

    def _reduce(self, first, ctx: Context):
        """ReduceOrder: the found symbol had no longer context yet."""
        start, place, found, states = ctx, len(self.text), self.found, [self.found]
        found.next = place
        self.fall += 1
        while True:
            if first is not None:
                ctx, s, first = ctx.suffix, first, None
            else:
                if ctx.suffix is None:
                    return self._frozen(states, ctx) if self.restore == 3 else ctx
                ctx = ctx.suffix
                if len(ctx.stats) > 1:
                    s = _find(ctx, found.symbol)
                    if s.freq < MAX_FREQ - 9:
                        s.freq += 2
                        ctx.total += 2
                else:
                    s = ctx.stats[0]
                    s.freq += s.freq < 32
            if s.next is not None:
                break
            states.append(s)
            s.next = place
            self.fall += 1
        if self.restore == 3:
            return self._frozen(states, s.next)
        if type(s.next) is int:
            self.found = s
            try:
                s.next = self._successors(False, None, ctx)
            finally:
                self.found = found
        if self.fall == 1 and start is self.high:
            found.next = s.next
            del self.text[-1]
        if type(s.next) is not Context:
            raise NotRead("the packed data are damaged")
        return s.next

    def _frozen(self, states: list, ctx) -> Context:
        """In a frozen model the symbols without a context are led to the next shorter one that exists."""
        if type(ctx) is not Context:
            raise NotRead("the packed data are damaged")
        for s in states:
            s.next = ctx
        self.text, self.fall = bytearray(1), 1
        return ctx

    def _update(self) -> None:
        self.failed = self.high                                           # rx-27: the context where the memory ran out (RestoreModel's c1)
        try:
            self._learn()
        except Full:
            self._full()

    def _learn(self) -> None:
        found, low = self.found, self.low
        symbol, freq, after, s = found.symbol, found.freq, found.next, None
        self.after = after
        if freq < MAX_FREQ // 4 and low.suffix:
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
                if s.freq < MAX_FREQ - 9:
                    s.freq += 2
                    c.total += 2
        if not self.fall and after is not None:
            try:
                self.low = self.high = found.next = self._successors(True, s, low)
            except Full:
                found.next = None                                         # the writer clears this successor before it restores the model
                raise
            return
        self.text.append(symbol)
        place = len(self.text)
        if place >= self.memory.start:
            raise Full
        if after is None:
            after = self._reduce(s, low)
        elif type(after) is int:
            after = self._successors(False, s, low)
        target = place
        self.fall -= 1
        if not self.fall:
            target = after
            if self.high is not low:
                del self.text[-1]
        elif self.restore == 3:
            target, self.fall, self.text = after, 0, bytearray()
        self.after = after
        n = len(low.stats) - 1
        total = low.total if n else low.stats[0].symbol | low.stats[0].freq << 8
        rest = total - n - freq
        flag = 8 * (symbol >= 0x40)
        c = self.high
        while c is not low:
            self.failed = c
            k = len(c.stats) - 1
            if k:
                if k & 1:
                    nu = (k + 1) >> 1
                    i = U2I[nu]
                    if i != U2I[nu + 1]:
                        moved = self.memory.units(i + 1, len(self.text))
                        self.memory.insert(c.place, i)
                        c.place = moved
                c.total += 3 * k + 1 < n
            else:
                c.place = self.memory.units(0, len(self.text))
                one = c.stats[0]
                one.freq = one.freq << 1 if one.freq < MAX_FREQ // 4 - 1 else MAX_FREQ - 4
                c.total = one.freq + self.escape + (n > 2)
            cf, sf = 2 * freq * (c.total + 6), rest + c.total
            if cf < 6 * sf:
                cf = 1 + (cf > sf) + (cf >= 4 * sf)
                c.total += 4
            else:
                cf = 4 + (cf > 9 * sf) + (cf > 12 * sf) + (cf > 15 * sf)
                c.total += cf
            c.stats.append(State(symbol, cf, target))
            c.flags |= flag
            c = c.suffix
        self.low = self.high = after


def settings(head: bytes) -> tuple:
    """The two bytes in front of PPMd data in a ZIP entry: (order, memory in bytes, way to go on when full)."""
    if len(head) < 2:
        raise NotRead("the packed data are cut short")
    value = int.from_bytes(head[:2], "little")
    return (value & 15) + 1, ((value >> 4 & 0xFF) + 1) << 20, value >> 12


def unpack_zip(raw: bytes, size: int) -> bytes:
    """The content of a ZIP entry packed with method 98 (PPMd var.I rev.1); `size` is its unpacked size."""
    order, memory, restore = settings(raw)
    if order < 2 or restore > 2:
        raise NotRead("the settings of the PPMd data are not possible")
    data, at = raw, [2]

    def byte() -> int:
        i = at[0]
        at[0] = i + 1
        return data[i] if i < len(data) else 0

    reader = RangeRar(byte)
    model, out = Model(order, memory, restore, reader), bytearray()
    step, until = model.symbol, time.monotonic() + TIME_LIMIT
    try:
        while len(out) < size:
            value = step()
            if value < 0:
                raise NotRead("the packed data end too early")
            out.append(value)
            if not len(out) & 0xFFF:
                if at[0] > len(data) + 8:
                    raise NotRead("the packed data are cut short")
                if time.monotonic() > until:
                    raise NotRead("the time for unpacking was over")
    except (IndexError, AttributeError, ZeroDivisionError, TypeError) as exc:
        raise NotRead("the packed data are damaged") from exc
    return bytes(out)
