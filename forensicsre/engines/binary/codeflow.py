"""The same walk as armflow.py for processors whose code has no Thumb: 64-bit ARM, x86 and x86-64 (gap G23, rx-06).

From every known function we go through all its ways to its last instruction; what stands right behind it is the next function. Where a jump
goes to an address that is only known while the program runs (a switch), the end is not known and nothing is concluded.
"""
from __future__ import annotations

import heapq
import struct
import time
from bisect import bisect_left, insort

from . import disasm

MAX_STEPS = 60_000


def _signed(value: int, bits: int) -> int:
    return value - ((value >> bits - 1) << bits)


def arm64_step(code: bytes, at: int) -> tuple:
    """(size, where a jump leads or None, goes on?, call target or None, is the target of a jump not known?)"""
    w = int.from_bytes(code[at:at + 4], "little")
    top = w >> 24
    if w >> 26 == 5:
        return 4, at + 4 * _signed(w & 0x3FFFFFF, 26), False, None, False
    if w >> 26 == 0x25:
        return 4, None, True, at + 4 * _signed(w & 0x3FFFFFF, 26), False
    if top == 0x54 or top & 0x7E == 0x34:
        return 4, at + 4 * _signed(w >> 5 & 0x7FFFF, 19), True, None, False
    if top & 0x7E == 0x36:
        return 4, at + 4 * _signed(w >> 5 & 0x3FFF, 14), True, None, False
    if w & 0xFE9FFC1F == 0xD61F0000 and w >> 21 & 3 != 1 or w >> 25 == 0x6B and w >> 21 & 3 in (0, 2):     # br, ret, with or without a signature
        return 4, None, False, None, w >> 21 & 3 == 0
    return 4, None, top != 0xD4 or w & 0xE0001F != 0x200000, None, False  # brk ends


def x86_step(code: bytes, at: int, bits: int) -> tuple:
    one = disasm.decode(code[at:at + 16], 0, at, bits)
    name = one.name
    if name == "(bad)":
        return one.size, None, False, None, True
    if name[0] == "j" or name in ("call", "loop", "loope", "loopne", "xbegin"):
        target = one.operands[0] if one.operands else None
        target = target.value if type(target) is disasm.Target else None
        if name == "call":
            return one.size, None, True, target, False
        return one.size, target, name != "jmp", None, target is None
    return one.size, None, not name.startswith(("ret", "iret", "hlt", "ud", "sysret", "sysexit")), None, False


def walk(step, code: bytes, start: int, limit: int) -> tuple:
    """(first byte behind the function, calls, jumps that leave it, is the end known?)"""
    ways, seen, end, calls, away, steps = [start], set(), start, set(), set(), 0
    while ways:
        at = ways.pop()
        while start <= at < limit and at not in seen:
            steps += 1
            if steps > MAX_STEPS:
                return end, calls, away, False
            seen.add(at)
            size, to, on, call, unknown = step(code, at)
            if unknown:
                return end, calls, away, False
            at += size
            end = max(end, at)
            if call is not None:
                calls.add(call)
            if to is not None:
                if start <= to < limit:
                    ways.append(to)
                else:
                    away.add(to)
            if not on:
                break
    return end, calls, away, True


def _skip(code: bytes, at: int, stop: int, arm: bool) -> int:
    while at < stop:
        if arm:
            if code[at:at + 4] not in (b"\x1f\x20\x03\xd5", b"\0\0\0\0"):
                break
            at += 4
        elif code[at] in (0x90, 0xCC, 0x00):
            at += 1
        else:
            n = 0
            while code[at + n:at + n + 1] in (b"\x66", b"\x2e"):
                n += 1
            if code[at + n:at + n + 2] == b"\x0f\x1f" or code[at + n:at + n + 1] == b"\x90":          # the long forms of nop
                at += disasm.decode(code[at:at + 16], 0, 0, 64).size
            elif at & 15 and code[at:at + 2] in (b"\x8d\x76", b"\x8d\xb4", b"\x8d\xb6", b"\x89\xf6"):   # 32 bit: lea esi, [esi+0]
                at += disasm.decode(code[at:at + 16], 0, 0, 32).size
            else:
                break
    return at


def more(ranges, starts, kind: str, deadline: float) -> dict:
    """{address: 0} of further starts. ranges: [(first address, code)]; kind as functions.machine() gives it."""
    arm, bits = kind == "arm64", 64 if kind == "64" else 32
    step = arm64_step if arm else lambda code, at: x86_step(code, at, bits)
    found = {}
    for base, code in ranges:
        doors = sorted({a - base for a in starts if base <= a < base + len(code)})
        queue, known = list(doors), set(doors)
        while queue:
            if time.monotonic() > deadline:
                return found
            here = heapq.heappop(queue)
            i = bisect_left(doors, here + 1)
            following = doors[i] if i < len(doors) else len(code)
            at, calls, _away, whole = walk(step, code, here, following)
            at = _skip(code, at, following, arm)
            while whole and at < following and at not in known:           # a part that jumps back into the function belongs to it
                last, calls2, away, whole = walk(step, code, at, following)
                if not any(here < to < at for to in away):
                    break
                calls |= calls2
                at = _skip(code, last, following, arm)
            new = [to for to in calls if 0 <= to < len(code)]
            if whole and at < following:
                new.append(at)
            for to in new:
                if to not in known:
                    known.add(to)
                    insort(doors, to)
                    found[base + to] = 0
                    heapq.heappush(queue, to)
    return found
