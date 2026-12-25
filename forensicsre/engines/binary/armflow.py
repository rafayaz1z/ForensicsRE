"""Where one function of 32-bit ARM code ends and the next begins (gap G23, rx-06).

Analogy: a street without house numbers. From every door we know we walk through the whole house and note its last wall
and its store room (the numbers kept behind the code). What stands right behind the last wall is the next house.

Only the few instructions that matter here are read: jumps, returns, tables of jumps, numbers behind the code.
"""
from __future__ import annotations

import heapq
import struct
import time
from bisect import bisect_left, insort

MAX_STEPS = 200_000                                                       # instructions of one function
CONTINUE, END = None, ()


def _signed(value: int, bits: int) -> int:
    return value - ((value >> bits - 1) << bits)


def _wide(number, double) -> tuple | None:
    """The place of a number behind the code; of one with 8 bytes both halves."""
    return (number, number + 4) if double else (number,)


def thumb_step(code: bytes, at: int, inside: int) -> tuple:
    """(size, where a jump leads or None, goes on?, places of a number or None, rows of a table, call target (twice, + 1 for Thumb) or None); offsets into code."""
    a = code[at] | code[at + 1] << 8
    top = a >> 11
    if top < 29:
        if top == 28:                                                     # b
            return 2, at + 4 + 2 * _signed(a & 0x7FF, 11), inside > 0, None, 0, None
        if a >> 12 == 13 and a >> 8 & 15 < 14:                            # b<cond>
            return 2, at + 4 + 2 * _signed(a & 0xFF, 8), True, None, 0, None
        if a & 0xF500 == 0xB100:                                          # cbz, cbnz
            return 2, at + 4 + 2 * (a >> 3 & 31 | a >> 4 & 32), True, None, 0, None
        if top == 9:                                                      # ldr rX, [pc, #n]
            return 2, None, True, _wide((at + 4 & ~3) + 4 * (a & 255), False), 0, None
        if a >> 8 == 0xBD or a & 0xFF80 == 0x4700 or a & 0xFF87 == 0x4687:  # pop {.., pc}; bx; mov pc, rX
            return 2, None, inside > 0, None, 0, None
        return 2, None, a >> 8 != 0xDE, None, 0, None                     # udf ends
    if at + 4 > len(code):
        return 2, None, False, None, 0, None
    b = code[at + 2] | code[at + 3] << 8
    if top == 30 and b >> 15:
        s, j1, j2 = a >> 10 & 1, b >> 13 & 1, b >> 11 & 1
        if b >> 14 == 3:                                                  # bl, blx
            far = _signed(s << 24 | (1 ^ j1 ^ s) << 23 | (1 ^ j2 ^ s) << 22 | (a & 0x3FF) << 12 | (b & 0x7FF) << 1, 25)
            return 4, None, True, None, 0, 2 * (at + 4 + far) + 1 if b & 0x1000 else 2 * ((at + 4 & ~3) + (far & ~3))
        if b & 0x1000:                                                    # b.w
            far = _signed(s << 24 | (1 ^ j1 ^ s) << 23 | (1 ^ j2 ^ s) << 22 | (a & 0x3FF) << 12 | (b & 0x7FF) << 1, 25)
            return 4, at + 4 + far, inside > 0, None, 0, None
        if a >> 7 & 7 != 7:                                               # b<cond>.w
            return 4, at + 4 + _signed(s << 20 | j2 << 19 | j1 << 18 | (a & 63) << 12 | (b & 0x7FF) << 1, 21), True, None, 0, None
        return 4, None, a & 0xFFF0 != 0xF7F0 or b & 0xF000 != 0xA000, None, 0, None      # udf.w ends
    if a & 0xFFF0 == 0xE8D0 and b & 0xFFE0 == 0xF000:                     # tbb, tbh
        return 4, None, False, None, 2 if b & 16 else 1, None
    if a & 0xFE7F == 0xF81F or a & 0xFF7F == 0xE95F or a & 0xFF3F == 0xED1F:   # ldr, ldrd, vldr from a place near here
        ldr = a & 0xFE7F == 0xF81F
        far = b & 0xFFF if ldr else 4 * (b & 255)
        if ldr and a & 0x70 == 0x50 and b >> 12 == 15:
            return 4, None, False, _wide((at + 4 & ~3) + (far if a & 0x80 else -far), False), 0, None
        return 4, None, True, _wide((at + 4 & ~3) + (far if a & 0x80 else -far), not ldr and (a & 0xFF7F == 0xE95F or b >> 8 & 15 == 11)), 0, None
    if a & 0xFFD0 == 0xE890 and b >> 15 or a & 0xFFF0 == 0xF8D0 and b >> 12 == 15 or a & 0xFFF0 == 0xF850 and b >> 12 == 15:
        return 4, None, inside > 0, None, 0, None                         # ldm {.., pc}; ldr pc
    return 4, None, True, None, 0, None


def arm_step(code: bytes, at: int) -> tuple:
    w = int.from_bytes(code[at:at + 4], "little")
    always, kind = w >> 28 >= 14, w >> 24 & 15
    if kind == 10 and w >> 28 != 15:
        return 4, at + 8 + 4 * _signed(w & 0xFFFFFF, 24), not always, None, 0, None
    if kind == 11 or kind == 10:
        far = at + 8 + 4 * _signed(w & 0xFFFFFF, 24)
        return 4, None, True, None, 0, 2 * (far + 2 * (kind & 1)) + 1 if w >> 28 == 15 else 2 * far
    if w & 0x0FFFFFD0 == 0x012FFF10 and w & 0x20 == 0 or w & 0x0E108000 == 0x08108000:     # bx; ldm {.., pc}
        return 4, None, not always, None, 0, None
    if w & 0x0F7F0000 == 0x051F0000 or w & 0x0F3F0E00 == 0x0D1F0A00:      # ldr / vldr from a place near here
        far = w & 0xFFF if kind == 5 else 4 * (w & 255)
        return 4, None, not always or w & 0x0F00F000 != 0x0500F000, _wide(at + 8 + (far if w >> 23 & 1 else -far), kind == 13 and w >> 8 & 15 == 11), 0, None
    if w & 0x0C10F000 == 0x0410F000 and w & 0x02000010 != 0x02000010:    # ldr pc, [...]
        return 4, None, not always, None, 0 if w & 0x0FF0F070 != 0x0790F000 else 4, None
    if w & 0x0FFFFFF0 == 0x008FF100:                                      # add pc, pc, rX, lsl #2: jumps or short pieces of code follow
        return 4, None, not always, None, 1 if not always else 3, None
    if w & 0x0FF0F010 == 0x0080F000 or w & 0x0FE0F000 == 0x01A0F000 and w & 0x90 != 0x90 and w != 0xE1A0F00E:     # add pc, ...: a table; mov pc
        return 4, None, not always or w & 0x0FF0F010 == 0x0080F000, None, 0, None
    return 4, None, not always or w & 0x0FF000F0 != 0x07F000F0 and w != 0xE1A0F00E, None, 0, None


def walk(code: bytes, start: int, thumb: bool, doors=(), base: int = 0) -> tuple:
    """(first byte behind the function and its numbers, the calls, jumps that leave) of the function at this offset. doors: sorted known starts; base: address of the first byte."""
    i = bisect_left(doors, start + 1)
    limit = min(doors[i] if i < len(doors) else len(code), len(code))
    ways, seen, end, pool, calls, away, steps = [(start, 0)], set(), start, set(), set(), set(), 0
    bound = farthest = 0
    while ways and steps < MAX_STEPS:
        at, inside = ways.pop()
        while start <= at <= limit - 2 and at not in seen and steps < MAX_STEPS:
            steps += 1
            seen.add(at)
            if at in pool and not inside:
                break
            if thumb:
                a = code[at] | code[at + 1] << 8
                if a >> 8 == 0xBF and a & 15:                              # it: the next 1 to 4 depend on a condition
                    inside = 4 - ((a & -a & 15).bit_length() - 1)
                    if a >> 4 & 15 == 14:
                        inside = 0
                    at += 2
                    end = max(end, at)
                    continue
                if a >> 11 == 5:                                          # cmp rX, #n: the number of ways of a table
                    bound = a & 255
                size, to, on, number, rows, call = thumb_step(code, at, inside)
                inside -= inside > 0
            else:
                if at > limit - 4:
                    break
                w = int.from_bytes(code[at:at + 4], "little")
                if w & 0x0FF0F000 == 0x03500000:
                    bound = w & 255
                size, to, on, number, rows, call = arm_step(code, at)
            here = at + size
            end = max(end, here)
            if rows:
                count = bound + 1
                if thumb:
                    table = code[here:here + rows * count]
                    end = max(end, here + (rows * count + 1 & ~1))
                    for n in range(0, len(table) // rows * rows, rows):
                        ways.append((here + 2 * int.from_bytes(table[n:n + rows], "little"), 0))
                elif rows == 3:                                           # pieces of any size, up to where "none of them" leads
                    stop = min((n for n in pool if n > here), default=farthest)   # or up to the numbers behind the code
                    ways += [(place, 0) for place in range(here, min(stop, limit - 3), 4)]
                elif rows == 1:                                           # jumps follow, the first one for "none of them"
                    ways += [(place, 0) for place in range(here, min(here + 4 + 4 * count, limit - 3), 4)]
                else:                                                     # addresses follow the instruction
                    for place in range(here + 4, min(here + 4 + 4 * count, limit - 3), 4):
                        to2 = int.from_bytes(code[place:place + 4], "little") - base
                        if not start <= to2 < limit:
                            break
                        pool.add(place)
                        ways.append((to2, 0))
            if call is not None:
                calls.add(call)
            pool.update(n for n in number or () if 0 <= n <= len(code) - 4)
            if to is not None:
                farthest = max(farthest, to)
                if start <= to < limit:
                    ways.append((to, 0))
                else:
                    away.add(to)
            if not on:
                break
            at = here
    for number in sorted(pool):                                           # the numbers directly behind the code belong to it
        if end <= number + 4 and number <= skip(code, end + (end & 1), limit, False, thumb) + 3 and number + 4 <= limit + 3:
            end = number + 4
    return end, calls, away, steps < MAX_STEPS, bool(pool)


def skip(code: bytes, at: int, stop: int, numbers: bool, thumb: bool) -> int:
    """Over the filling between two functions, and over numbers that no instruction we saw asks for."""
    while at < stop - 1:
        two = code[at:at + 2]
        if thumb and (two == b"\0\0" or two == b"\0\xbf" or two == b"\xc0\x46"):
            at += 2
        elif not at & 3 and (code[at:at + 4] in (b"\0\0\0\0", b"\x00\xf0\x20\xe3", b"\x00\x00\xa0\xe1", b"\xaf\xf3\x00\x80")
                             or numbers and (code[at + 3] == 0 and code[at + 2] < 16 or code[at + 2:at + 4] == b"\xff\xff")):
            at += 4
        else:
            break
    return at


def more(ranges, starts: dict, deadline: float) -> dict:
    """{address: is it Thumb?} of further starts. ranges: [(first address, code)], starts: {address: is it Thumb?}."""
    found = {}
    for base, code in ranges:
        doors = sorted(a - base for a in starts if base <= a < base + len(code))
        mode = {a - base: t for a, t in starts.items() if base <= a < base + len(code)}
        queue, known = list(doors), set(doors)
        heapq.heapify(queue)
        while queue:
            if time.monotonic() > deadline:
                return found
            here = heapq.heappop(queue)
            thumb = mode[here]
            end, calls, _away, whole, numbers = walk(code, here, thumb, doors, base)
            i = bisect_left(doors, here + 1)
            following = doors[i] if i < len(doors) else len(code)
            at = skip(code, end + (end & 1), following, numbers, thumb)
            while whole and at < following - 1 and at not in known:       # a part that only an exception reaches: it jumps back or ends in a jump into this function
                last, calls2, away, whole, more_numbers = walk(code, at, thumb, doors, base)
                if not any(here < to < at for to in away):
                    break
                calls |= calls2
                numbers |= more_numbers
                at = skip(code, last + (last & 1), following, numbers, thumb)
            for call in calls:
                to, kind = call >> 1, bool(call & 1)
                if 0 <= to < len(code) - 1 and to not in known and plausible(code, to, kind):
                    known.add(to)
                    insort(doors, to)
                    mode[to] = kind
                    found[base + to] = kind
                    heapq.heappush(queue, to)
            if not whole or at >= following - 1 or at in known:
                continue
            thumb = reading(code, at, thumb)
            if thumb is None:
                continue
            known.add(at)
            insort(doors, at)
            mode[at] = thumb
            found[base + at] = thumb
            heapq.heappush(queue, at)
    return found


def modes(ranges, starts) -> dict:
    """{start: is it Thumb?}: the reading in which the first instructions exist."""
    out = {}
    for a in starts:
        base, code = next(((b, c) for b, c in ranges if b <= a < b + len(c)), (0, b""))
        piece = code[a - base:a - base + 32]
        if a & 3 or len(piece) < 4:
            out[a] = True
            continue
        mode = reading(code, a - base)
        out[a] = mode if mode is not None else piece[3] >> 4 != 14
    return out


def arm_like(code: bytes, at: int) -> bool:
    """Is this clearly ARM and not Thumb? Most ARM words begin (in their last byte) with E: "always". E0 to E5 are the most common ones; in Thumb code the
    same bytes would be jumps without a condition, which are rare there so close to the start."""
    if at & 3:
        return False
    always = plain = n = 0
    for n in range(min(40, (len(code) - at) // 4)):
        top = code[at + 4 * n + 3]
        always += top >> 4 == 14
        plain += 0xE0 <= top < 0xE6
        if n == 7 and always > 4 and plain and code[at + 3] >> 4 == 14:
            return True
        if code[at + 4 * n:at + 4 * n + 4] == b"\x1e\xff\x2f\xe1":         # bx lr: the end, when all before it are ARM instructions
            from . import arm32
            return code[at + 3] >> 4 == 14 and 3 * always > n and all(x.name != "(bad)" for x in arm32.sweep(code[at:at + 4 * n + 4], 0, False))
    return False


def reading(code: bytes, at: int, before: bool | None = None) -> bool | None:
    """Thumb (True), ARM (False) or neither (None). Each of the two often looks possible when the code is the other one, so clear signs come first.
    before: how the function in front of it is read; compilers seldom change that in the middle."""
    if at & 3:
        return plausible(code, at, True) or None
    arm, thumb = plausible(code, at, False), plausible(code, at, True)
    if arm and thumb:
        return not (arm_like(code, at) or before is False and code[at + 3] >> 4 == 14)
    return thumb if arm or thumb else None


def plausible(code: bytes, at: int, thumb: bool) -> bool:
    """Do the next instructions exist? Numbers and text read as code soon give one that does not."""
    from . import arm32
    for n, one in enumerate(arm32.sweep(code[at:at + 24], 0, thumb)):
        if one.name == "(bad)" or n > 4:
            return n > 4
        if one.name in ("bx", "b", "pop") and n:
            return True
        if one.name == "bx":
            return True
    return False
