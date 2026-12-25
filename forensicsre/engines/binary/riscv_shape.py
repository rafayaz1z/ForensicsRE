"""The shape of RISC-V code, for recognising C library functions (reva-final-05, gap G23). Not a disassembler: nothing is listed.

Analogy: two copies of one letter, one written with long words and one with the short forms. The linker of RISC-V does that: a call that needs two
instructions in the library becomes one in the finished program, an address that needs two becomes one. So the bytes of a library function are not found
again. Here every instruction becomes one number that does not change by this: distances and addresses are left out, a call is a call in either form.
"""
from __future__ import annotations

import hashlib
import struct

CALL, JUMP = 1, 2
KEY = 6                                                                   # so many numbers are the key of a pattern
_ADDRESSED = {0x03: 0x000FFFFF, 0x07: 0x000FFFFF, 0x13: 0x000FFFFF, 0x1B: 0x000FFFFF, 0x23: 0x01FFF07F, 0x27: 0x01FFF07F}       # loads, addi, stores: what stays without the distance


def shape(code: bytes, wide: bool, limit: int = 1 << 30) -> tuple:
    """(numbers, for each number the place behind its instruction). wide: 64-bit."""
    out, ends, high, at = [], [], set(), 0
    while at + 2 <= len(code) and len(out) < limit:
        half = code[at] | code[at + 1] << 8
        if half & 3 != 3:                                                 # an instruction of 2 bytes
            at += 2
            kind, group = half >> 13, half & 3
            if half in (0x0001, 0):                                       # nothing, or filling
                if not half:
                    break
                continue
            rd = half >> 7 & 31
            if group == 1 and kind == 5:
                out.append(JUMP)
            elif group == 1 and kind == 1 and not wide:
                out.append(CALL)
            elif group == 1 and kind == 3 and rd not in (0, 2):           # the high part of an address
                high.add(rd)
                continue
            elif group == 1 and kind in (6, 7):
                out.append(half & 0xE383)
            else:
                out.append(half)
                high.discard((half >> 2 & 7) + 8 if group == 0 else (half >> 7 & 7) + 8 if group == 1 and kind == 4 else rd)
            ends.append(at)
            continue
        if at + 4 > len(code):
            break
        word = half | code[at + 2] << 16 | code[at + 3] << 24
        at += 4
        op, rd, first = word & 0x7F, word >> 7 & 31, word >> 15 & 31
        if word == 0x13:
            continue
        if op in (0x37, 0x17):                                            # lui, auipc
            high.add(rd)
            continue
        if op == 0x6F and rd in (0, 1):
            out.append(CALL if rd else JUMP)
        elif op == 0x67 and first in high and rd in (0, 1):
            out.append(CALL if rd else JUMP)
            high.discard(first)
        elif op == 0x33 and word >> 20 & 31 == 4 and first in high and not word >> 25 and not word >> 12 & 7:        # + tp: the linker takes it out
            continue
        elif op == 0x63:
            out.append(word & 0x01FFF07F)
        elif op in _ADDRESSED and (first in (3, 4) or first in high) and (op not in (0x13, 0x1B) or not word >> 12 & 7):
            out.append((word & _ADDRESSED[op] & ~(31 << 15)) | 1 << 32)
            if op not in (0x23, 0x27, 0x07):
                high.discard(rd)
        elif op in _ADDRESSED and first == 0 and op != 0x13 and op != 0x1B:
            out.append((word & _ADDRESSED[op]) | 1 << 32)
        else:
            out.append(word if op != 0x6F else word & 0xFFF)
            if op not in (0x23, 0x27, 0x07):
                high.discard(rd)
        ends.append(at)
    return out, ends


def digest(numbers: list) -> str:
    return hashlib.sha256(struct.pack(f"<{len(numbers)}Q", *numbers)).hexdigest()[:16]


def calls(code: bytes, base: int, wide: bool) -> dict:
    """{address: number of calls} of the places that calls lead to: jal, c.jal and auipc with jalr."""
    out, at, before = {}, 0, None
    while at + 2 <= len(code):
        half = code[at] | code[at + 1] << 8
        if half & 3 != 3:
            if half & 0xE003 == 0x2001 and not wide:
                b = half >> 2
                far = (b >> 1 & 7) << 1 | (b >> 9 & 1) << 4 | (b & 1) << 5 | (b >> 5 & 1) << 7 | (b >> 4 & 1) << 6 | (b >> 7 & 3) << 8 | (b >> 6 & 1) << 10 | (b >> 10 & 1) << 11
                target = base + at + far - ((far & 0x800) << 1)
                out[target] = out.get(target, 0) + 1
            at, before = at + 2, None
            continue
        if at + 4 > len(code):
            break
        word = half | code[at + 2] << 16 | code[at + 3] << 24
        if word & 0xFFF == 0xEF:
            far = (word >> 21 & 0x3FF) << 1 | (word >> 20 & 1) << 11 | (word >> 12 & 0xFF) << 12
            target = base + at + far - (word >> 31 << 20)
            out[target] = out.get(target, 0) + 1
        elif word & 0xFFF == 0xE7 and before and word >> 15 & 31 == before[0]:
            target = before[1] + (word >> 20) - ((word >> 31) << 12) & (1 << (64 if wide else 32)) - 1
            out[target] = out.get(target, 0) + 1
        before = (word >> 7 & 31, base + at + (word & 0xFFFFF000) - ((word >> 31) << 32)) if word & 0x7F == 0x17 else None
        at += 4
    return out


def begins(code: bytes, base: int) -> set:
    """Places right behind a return or a jump that open room on the stack: how a function mostly begins."""
    out, at = set(), 0
    after = False
    while at + 2 <= len(code):
        half = code[at] | code[at + 1] << 8
        size = 2 if half & 3 != 3 else 4
        word = half if size == 2 else int.from_bytes(code[at:at + 4], "little")
        if after:
            if half & 0xEF83 == 0x7101 and half & 0x1000 or size == 2 and half & 0xEF83 == 0x1101 and half & 0x1000 or size == 4 and word & 0xFFFFF == 0x10113 and word >> 31:
                out.add(base + at)
            if word not in (0x0001, 0x13):
                after = False
        if half == 0x8082 or word == 0x8067 or size == 2 and half & 0xE003 == 0xA001:
            after = True
        at += size
    return out
