"""Packing methods of RAR 1.4 to 2.x, unpacking only, and the RAR 3 filters for pictures, sound and Itanium programs (re-26, gap G8).

RAR 1.5 is an "adaptive" method: both sides keep the same lists of signs, and every sign that is used moves a little to the front, where codes
are short. Analogy: a toolbox in which the tool you used last always goes back on top. RAR 2 uses ordinary code tables, and for sound it
guesses the next value from the last ones and stores only the error.

Own code for unpacking only. The number tables below are part of the format, as it is known from public unpackers; no packer is built here.
Every file must fit its checksum, which the caller compares.
"""
from __future__ import annotations

from .ppmd import NotRead

# Codes of RAR 1.5: (length of the shortest code, limits for each length, first value for each length)
L1 = (2, (0x8000, 0xA000, 0xC000, 0xD000, 0xE000, 0xEA00, 0xEE00, 0xF000, 0xF200, 0xF200, 0xFFFF), (0, 0, 0, 2, 3, 5, 7, 11, 16, 20, 24, 32, 32))
L2 = (3, (0xA000, 0xC000, 0xD000, 0xE000, 0xEA00, 0xEE00, 0xF000, 0xF200, 0xF240, 0xFFFF), (0, 0, 0, 0, 5, 7, 9, 13, 18, 22, 26, 34, 36))
H0 = (4, (0x8000, 0xC000, 0xE000, 0xF200, 0xF200, 0xF200, 0xF200, 0xF200, 0xFFFF), (0, 0, 0, 0, 0, 8, 16, 24, 33, 33, 33, 33, 33))
H1 = (5, (0x2000, 0xC000, 0xE000, 0xF000, 0xF200, 0xF200, 0xF7E0, 0xFFFF), (0, 0, 0, 0, 0, 0, 4, 44, 60, 76, 80, 80, 127))
H2 = (5, (0x1000, 0x2400, 0x8000, 0xC000, 0xFA00, 0xFFFF, 0xFFFF, 0xFFFF), (0, 0, 0, 0, 0, 0, 2, 7, 53, 117, 233, 0, 0))
H3 = (6, (0x800, 0x2400, 0xEE00, 0xFE80, 0xFFFF, 0xFFFF, 0xFFFF), (0, 0, 0, 0, 0, 0, 0, 2, 16, 218, 251, 0, 0))
H4 = (8, (0xFF00, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF), (0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0))
SHORT = (((1, 0), (3, 0xA0), (4, 0xD0), (4, 0xE0), (5, 0xF0), (6, 0xF8), (7, 0xFC), (8, 0xFE), (8, 0xFF), (4, 0xC0), (4, 0x80), (5, 0x90), (6, 0x98), (6, 0x9C), (4, 0xB0)),
         ((2, 0), (3, 0x40), (3, 0x60), (3, 0xA0), (4, 0xD0), (4, 0xE0), (5, 0xF0), (6, 0xF8), (6, 0xFC), (4, 0xC0), (4, 0x80), (5, 0x90), (6, 0x98), (6, 0x9C), (4, 0xB0)))


def _code(bits, table: tuple) -> int:
    n, limits, first = table
    value, below = bits.peek16() & 0xFFF0, 0
    for limit in limits:
        if value < limit:
            break
        n, below = n + 1, limit
    if n > 12:
        raise NotRead("the packed data are damaged")
    bits.get(n)
    return (value - below >> 16 - n) + first[n]


class _List:
    """256 signs sorted by use. The low byte of an entry is its class; `room` is the next free place of every class."""

    def __init__(self, signs):
        self.signs, self.room = [s << 8 for s in signs], [0] * 256

    def again(self) -> None:
        for i in range(256):
            self.signs[i] = self.signs[i] & 0xFF00 | 7 - i // 32
        self.room = [(7 - i) * 32 if i < 7 else 0 for i in range(256)]

    def use(self, place: int, top: int) -> int:
        """The sign at this place; it moves to the front of the next better class."""
        while True:
            sign = self.signs[place]
            to = self.room[sign & 255]
            self.room[sign & 255] = to + 1 & 255
            if (sign + 1 & 255 or 256) <= top:
                break
            self.again()
        self.signs[place] = self.signs[to]
        self.signs[to] = sign + 1 & 0xFFFF
        return sign >> 8


class Old15:
    """What RAR 1.5 remembers from file to file in a solid archive."""

    def __init__(self):
        self.bytes, self.far, self.flags = _List(range(256)), _List(range(256)), _List([-i & 255 for i in range(256)])
        self.far.again()
        self.near = list(range(256))
        self.old, self.last = [0, 0, 0, 0], (0, 0)
        self.byte_avg, self.far_avg, self.len1, self.len2, self.len3 = 0x3500, 0, 0, 0, 0
        self.limit, self.long, self.likes_bytes, self.likes_copies, self.in_row = 0x2001, 0, 0x80, 0x80, 0


def file15(me: Old15, bits, out: bytearray, stop: int, copy, tick) -> None:
    flag = [0, 0]                               # the flag byte and how many flags are left in it
    run = repeats = 0                           # run: a long row of single bytes; repeats: the last copy again

    def next_flag() -> int:
        if not flag[1]:
            place = _code(bits, H2)
            if place > 255:
                raise NotRead("the packed data are damaged")
            flag[:] = me.flags.use(place, 255), 8
        flag[0], flag[1] = flag[0] << 1, flag[1] - 1
        return flag[0] >> 8 & 1

    def put(distance: int, length: int, keep: bool = True) -> None:
        if keep:
            me.old = [distance, *me.old[:3]]
        me.last = distance, length
        copy(out, distance, length)

    def one_byte() -> None:
        nonlocal run
        seen, avg = bits.peek16(), me.byte_avg
        place = _code(bits, H4 if avg > 0x75FF else H3 if avg > 0x5DFF else H2 if avg > 0x35FF else H1 if avg > 0x0DFF else H0) & 255
        if run:
            if not place and seen > 0xFFF:
                place = 256
            place -= 1
            if place < 0:
                if bits.get(1):
                    me.in_row = run = 0
                    return
                length = 4 if bits.get(1) else 3
                distance = _code(bits, H2) << 5 | bits.get(5)
                copy(out, distance, length)
                return
        else:
            run = int(me.in_row >= 16 and not flag[1])
            me.in_row += 1
        me.byte_avg += place
        me.byte_avg -= me.byte_avg >> 8
        me.likes_bytes += 16
        if me.likes_bytes > 255:
            me.likes_bytes, me.likes_copies = 0x90, me.likes_copies >> 1
        out.append(me.bytes.use(place, 0xA1))

    def long_copy() -> None:
        me.in_row = 0
        me.likes_copies += 16
        if me.likes_copies > 255:
            me.likes_copies, me.likes_bytes = 0x90, me.likes_bytes >> 1
        before, avg3 = me.len2, me.len3
        if before >= 122:
            length = _code(bits, L2)
        elif before >= 64:
            length = _code(bits, L1)
        else:
            seen = bits.peek16()
            if seen < 0x100:
                length = bits.get(16)
            else:
                length = 16 - seen.bit_length()
                bits.get(length + 1)
        me.len2 += length
        me.len2 -= me.len2 >> 5
        place = _code(bits, H2 if me.far_avg > 0x28FF else H1 if me.far_avg > 0x6FF else H0)
        me.far_avg += place
        me.far_avg -= me.far_avg >> 8
        distance = me.far.use(place & 255, 255) << 7 | bits.get(7)
        if length not in (1, 4):
            if not length and distance <= me.limit:
                me.len3 += 1
                me.len3 -= me.len3 >> 8
            elif me.len3:
                me.len3 -= 1
        length += 3 + (distance >= me.limit) + (8 if distance <= 256 else 0)
        me.limit = 0x7F00 if avg3 > 0xB0 or me.byte_avg >= 0x2A00 and before < 0x40 else 0x2001
        put(distance, length)

    def short_copy() -> None:
        nonlocal repeats
        me.in_row = 0
        if repeats == 2:
            if bits.get(1):
                copy(out, *me.last)
                return
            repeats = 0
        seen, second = bits.peek16() >> 8, me.len1 >= 37
        for length, (n, code) in enumerate(SHORT[second]):
            if length == (3 if second else 1):
                n = me.long + 3
            if not (seen ^ code) >> 8 - n:
                break
        else:
            raise NotRead("the packed data are damaged")
        bits.get(n)
        if length == 9:
            repeats += 1
            copy(out, *me.last)
            return
        repeats = 0
        if length == 14:
            length = _code(bits, L2) + 5
            put(bits.get(15) | 0x8000, length, False)
        elif length > 9:
            distance, which = me.old[length - 10], length
            length = _code(bits, L1) + 2
            if length == 0x101 and which == 10:
                me.long ^= 1
                return
            put(distance, length + (distance > 256) + (distance >= me.limit))
        else:
            me.len1 += length
            me.len1 -= me.len1 >> 4
            place = _code(bits, H2) & 255
            distance = me.near[place]
            if place:
                me.near[place], me.near[place - 1] = me.near[place - 1], distance
            put(distance + 1, length + 2)

    turn = 0
    while len(out) < stop:
        turn += 1
        if not turn & 0x3FFF:
            tick()
        if run:
            one_byte()
        elif next_flag():
            long_copy() if me.likes_copies > me.likes_bytes else one_byte()
        elif next_flag():
            one_byte() if me.likes_copies > me.likes_bytes else long_copy()
        else:
            short_copy()


class _Channel:
    """Guesses the next value of a sound from the last ones and learns every 32 values which weight fits better."""

    def __init__(self, weights: int):
        self.k, self.d, self.dif, self.last, self.delta, self.count = [0] * weights, [0, 0, 0, 0], [0] * (2 * weights + 1), 0, 0, 0

    def next(self, error: int, other: int | None = None) -> int:
        d = self.d
        if other is None:                                           # RAR 3 filter: three steps back
            d[:] = self.delta, self.delta - d[0], d[1], 0
            near, when = d[:3], 0
        else:                                                       # RAR 2: four steps back and the other channel
            d[:] = self.delta, self.delta - d[0], d[1], d[2]
            near, when = [*d, other], 31
        guess = (8 * self.last + sum(a * b for a, b in zip(self.k, near))) >> 3 & 255
        value = guess - error & 255
        e, dif = ((error ^ 128) - 128) * 8, self.dif
        dif[0] += abs(e)
        for i, x in enumerate(near):
            dif[2 * i + 1] += abs(e - x)
            dif[2 * i + 2] += abs(e + x)
        self.delta = ((value - self.last & 255) ^ 128) - 128
        self.last = value
        if self.count & 31 == when:
            best = dif.index(min(dif))
            self.dif = [0] * len(dif)
            if best:
                i, up = (best - 1) // 2, best % 2 == 0
                if up and self.k[i] < 16:
                    self.k[i] += 1
                elif not up and self.k[i] >= -16:
                    self.k[i] -= 1
        self.count += 1
        return value


class Old20:
    def __init__(self):
        self.lengths, self.tables, self.sound, self.at, self.delta = [0] * 1028, None, False, 0, 0
        self.channels, self.count, self.old, self.last = [_Channel(5) for _ in range(4)], 1, [0, 0, 0, 0], (0, 0)


def _tables20(me: Old20, bits, codes, symbol) -> None:
    me.sound = bool(bits.get(1))
    if not bits.get(1):
        me.lengths = [0] * 1028
    if me.sound:
        me.count = bits.get(2) + 1
        if me.at >= me.count:
            me.at = 0
        sizes = [257] * me.count
    else:
        sizes = [298, 48, 28]
    small, out, want = codes([bits.get(4) for _ in range(19)]), [], sum(sizes)
    while len(out) < want:
        n = symbol(bits, small)
        if n < 16:
            out.append(n + me.lengths[len(out)] & 15)
        elif n == 16:
            if not out:
                raise NotRead("the packed data are damaged (code table)")
            out += [out[-1]] * (bits.get(2) + 3)
        else:
            out += [0] * (bits.get(3) + 3 if n == 17 else bits.get(7) + 11)
    me.lengths[:want], me.tables, at = out[:want], [], 0
    for n in sizes:
        me.tables.append(codes(out[at:at + n]))
        at += n


def file20(me: Old20, bits, out: bytearray, stop: int, copy, tick, codes, symbol, steps) -> None:
    (lengths, length_bits), (distances, distance_bits), (short, short_bits) = steps
    if me.tables is None:
        _tables20(me, bits, codes, symbol)
    turn = 0

    def put(distance: int, length: int) -> None:
        me.old, me.last = [distance, *me.old[:3]], (distance, length)
        copy(out, distance, length)

    while len(out) < stop:
        turn += 1
        if not turn & 0x3FFF:
            tick()
        if me.sound:
            s = symbol(bits, me.tables[me.at])
            if s == 256:
                _tables20(me, bits, codes, symbol)
                continue
            channel = me.channels[me.at]
            out.append(channel.next(s, me.delta))
            me.delta = channel.delta
            me.at = (me.at + 1) % me.count
            continue
        main, far, again = me.tables
        s = symbol(bits, main)
        if s < 256:
            out.append(s)
        elif s > 269:
            length = lengths[s - 270] + 3 + bits.get(length_bits[s - 270])
            slot = symbol(bits, far)
            distance = distances[slot] + 1 + bits.get(distance_bits[slot])
            put(distance, length + (distance >= 0x2000) + (distance >= 0x40000))
        elif s == 269:
            _tables20(me, bits, codes, symbol)
        elif s == 256:
            put(*me.last)
        elif s < 261:
            distance, slot = me.old[s - 257], symbol(bits, again)
            length = lengths[slot] + 2 + bits.get(length_bits[slot])
            put(distance, length + (distance > 0x100) + (distance >= 0x2000) + (distance >= 0x40000))
        else:
            put(short[s - 261] + 1 + bits.get(short_bits[s - 261]), 2)
    # behind the last byte new tables for the next file of a solid archive may stand
    if bits.end - bits.pos >= 40:
        try:
            if symbol(bits, me.tables[me.at if me.sound else 0]) == (256 if me.sound else 269):
                _tables20(me, bits, codes, symbol)
        except NotRead:
            pass


def picture(data: bytes, width: int, red: int) -> bytearray:
    """RAR 3: every value was replaced by the error of a guess from the left, upper and upper left point; then green was taken out of red and blue."""
    size, out, at, width = len(data), bytearray(len(data)), 0, width - 3
    if not 0 <= width <= size or red > 2:
        raise NotRead("the packed data are damaged (filter)")
    for c in range(3):
        left = 0
        for i in range(c, size, 3):
            above = i - width
            guess = left
            if above >= 3:
                up, corner = out[above], out[above - 3]
                whole = left + up - corner
                a, b, d = abs(whole - left), abs(whole - up), abs(whole - corner)
                guess = left if a <= b and a <= d else up if b <= d else corner
            out[i] = left = guess - data[at] & 255
            at += 1
    for i in range(red, size - 2, 3):
        green = out[i + 1]
        out[i], out[i + 2] = out[i] + green & 255, out[i + 2] + green & 255
    return out


def sound(data: bytes, channels: int) -> bytearray:
    if not 0 < channels <= 128:
        raise NotRead("the packed data are damaged (filter)")
    out, at = bytearray(len(data)), 0
    for c in range(channels):
        one = _Channel(3)
        for i in range(c, len(data), channels):
            out[i] = one.next(data[at])
            at += 1
    return out


def itanium(data: bytes, start: int) -> bytearray:
    """Jump targets in Itanium code (three commands of 41 bits in 16 bytes) were made absolute."""
    out, start = bytearray(data), start >> 4
    for p in range(0, len(out) - 21, 16):
        slots = {0x10: 4, 0x11: 4, 0x12: 6, 0x13: 6, 0x16: 7, 0x17: 7, 0x18: 4, 0x19: 4, 0x1C: 4, 0x1D: 4}.get(out[p] & 31, 0)
        if slots:
            word = int.from_bytes(out[p:p + 16], "little")
            for i in range(3):
                at = 41 * i + 5
                if slots >> i & 1 and word >> at + 37 & 15 == 5:
                    value = (word >> at + 13) - start - (p >> 4) & 0xFFFFF
                    word = word & ~(0xFFFFF << at + 13) | value << at + 13
            out[p:p + 16] = word.to_bytes(16, "little")
    return out
