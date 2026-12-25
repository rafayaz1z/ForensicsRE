"""Decoding loops in MIPS, RISC-V and PowerPC programs (reva-more-08, gap G65): the same sign as for x86 and ARM in obfuscation.py.

Analogy: three more alphabets, but only a handful of words are needed from each: "read one byte", "XOR with a number", "write one byte"
and "go back". The words are read straight from their bits (the official instruction tables of each processor); nothing is run.

A loop counts when a byte is loaded into a register, that register is XORed with a key (a number in the instruction, or a register that
was set to a small number a little before), the result is stored as a byte, and a branch after the XOR goes back to the load or before it.
Not looked for here: hashed function names, opaque jumps, flattened flow (those are read for x86 and ARM only); S390 is not read at all.
"""
from __future__ import annotations

import struct

MIPS, PPC, PPC64, RISCV = 8, 20, 21, 243
LOAD_BEFORE, STORE_AFTER, BRANCH_AFTER, REACH, KEY_BEFORE = 8, 12, 24, 48, 24


def kind(parsed: dict) -> str | None:
    """'mips', 'riscv' or 'ppc' for ELF programs of these processors."""
    h = (parsed or {}).get("header") or {}
    if parsed.get("format") != "elf":
        return None
    return {MIPS: "mips", RISCV: "riscv", PPC: "ppc", PPC64: "ppc"}.get(h.get("machine"))


def _sx(v: int, bits: int) -> int:
    return v - (1 << bits) if v >> (bits - 1) & 1 else v


# Each reader gives one tuple per instruction: (place in bytes, what, a, b, c)
#   ("load", dest, -, -)  ("store", source, -, -)  ("xori", dest, source, key)  ("xor", dest, x, y)  ("li", dest, value, -)
#   ("branch", target place or None, -, -)  ("other", ...)

def _mips(code: bytes, address: int, big: bool) -> list:
    n = len(code) // 4
    words = struct.unpack_from(f"{'>' if big else '<'}{n}I", code) if n else ()
    out = []
    for i, w in enumerate(words):
        op, rs, rt, at = w >> 26, w >> 21 & 31, w >> 16 & 31, 4 * i
        imm = w & 0xFFFF
        if op in (0x20, 0x24):                                             # lb, lbu
            out.append((at, "load", rt, 0, 0))
        elif op == 0x28:                                                   # sb
            out.append((at, "store", rt, 0, 0))
        elif op == 0x0E:                                                   # xori
            out.append((at, "xori", rt, rs, imm))
        elif op == 0 and w & 0x3F == 0x26:                                 # xor
            out.append((at, "xor", w >> 11 & 31, rs, rt))
        elif op in (0x09, 0x0D, 0x19) and rs == 0:                         # addiu, ori, daddiu from $zero: li
            out.append((at, "li", rt, imm if op == 0x0D else _sx(imm, 16), 0))
        elif op in (4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) or op == 1 and rt in (0, 1, 2, 3, 0x10, 0x11, 0x12, 0x13):
            out.append((at, "branch", at + 4 + 4 * _sx(imm, 16), 0, 0))
        elif op in (2, 3):                                                 # j, jal: inside the same 256 MiB
            target = ((address + at + 4) & ~0x0FFFFFFF | (w & 0x03FFFFFF) << 2) - address
            out.append((at, "branch" if op == 2 else "other", target, 0, 0))
        else:
            out.append((at, "other", 0, 0, 0))
    return out


def _ppc(code: bytes, big: bool) -> list:
    n = len(code) // 4
    words = struct.unpack_from(f"{'>' if big else '<'}{n}I", code) if n else ()
    out = []
    for i, w in enumerate(words):
        op, d, a, at = w >> 26, w >> 21 & 31, w >> 16 & 31, 4 * i
        xo = w >> 1 & 0x3FF
        if op in (34, 35) or op == 31 and xo in (87, 119):                 # lbz, lbzu, lbzx, lbzux
            out.append((at, "load", d, 0, 0))
        elif op in (38, 39) or op == 31 and xo in (215, 247):              # stb, stbu, stbx, stbux
            out.append((at, "store", d, 0, 0))
        elif op == 26:                                                     # xori ra, rs, ui
            out.append((at, "xori", a, d, w & 0xFFFF))
        elif op == 31 and xo == 316:                                       # xor ra, rs, rb
            out.append((at, "xor", a, d, w >> 11 & 31))
        elif op == 14 and a == 0:                                          # li (addi rt, 0, si)
            out.append((at, "li", d, _sx(w & 0xFFFF, 16), 0))
        elif op == 16 and not w & 2:                                       # bc, relative
            out.append((at, "branch", at + _sx(w & 0xFFFC, 16), 0, 0))
        elif op == 18 and not w & 2:                                       # b, relative
            out.append((at, "branch" if not w & 1 else "other", at + _sx(w & 0x03FFFFFC, 26), 0, 0))
        else:
            out.append((at, "other", 0, 0, 0))
    return out


def _riscv(code: bytes) -> list:
    out, at, end = [], 0, len(code) - 1
    while at < end:
        h = code[at] | code[at + 1] << 8
        if h & 3 != 3:                                                     # a short (compressed) instruction of 2 bytes
            q, f3 = h & 3, h >> 13
            if q == 0 and h >> 10 == 0b100000:                             # c.lbu (Zcb)
                out.append((at, "load", 8 + (h >> 2 & 7), 0, 0))
            elif q == 0 and h >> 10 == 0b100010:                           # c.sb (Zcb)
                out.append((at, "store", 8 + (h >> 2 & 7), 0, 0))
            elif q == 1 and f3 == 2:                                       # c.li
                out.append((at, "li", h >> 7 & 31, _sx((h >> 12 & 1) << 5 | h >> 2 & 31, 6), 0))
            elif q == 1 and f3 == 4 and h >> 10 & 3 == 3 and not h >> 12 & 1 and h >> 5 & 3 == 1:     # c.xor
                rd = 8 + (h >> 7 & 7)
                out.append((at, "xor", rd, rd, 8 + (h >> 2 & 7)))
            elif q == 1 and f3 in (6, 7):                                  # c.beqz, c.bnez
                off = (h >> 12 & 1) << 8 | (h >> 10 & 3) << 3 | (h >> 5 & 3) << 6 | (h >> 3 & 3) << 1 | (h >> 2 & 1) << 5
                out.append((at, "branch", at + _sx(off, 9), 0, 0))
            elif q == 1 and f3 == 5:                                       # c.j
                off = ((h >> 12 & 1) << 11 | (h >> 11 & 1) << 4 | (h >> 9 & 3) << 8 | (h >> 8 & 1) << 10 | (h >> 7 & 1) << 6
                       | (h >> 6 & 1) << 7 | (h >> 3 & 7) << 1 | (h >> 2 & 1) << 5)
                out.append((at, "branch", at + _sx(off, 12), 0, 0))
            else:
                out.append((at, "other", 0, 0, 0))
            at += 2
            continue
        if at + 4 > len(code):
            break
        w = h | code[at + 2] << 16 | code[at + 3] << 24
        op, rd, f3, rs1, rs2 = w & 0x7F, w >> 7 & 31, w >> 12 & 7, w >> 15 & 31, w >> 20 & 31
        if op == 0x03 and f3 in (0, 4):                                    # lb, lbu
            out.append((at, "load", rd, 0, 0))
        elif op == 0x23 and f3 == 0:                                       # sb
            out.append((at, "store", rs2, 0, 0))
        elif op == 0x13 and f3 == 4:                                       # xori
            out.append((at, "xori", rd, rs1, _sx(w >> 20, 12)))
        elif op == 0x33 and f3 == 4 and w >> 25 == 0:                      # xor
            out.append((at, "xor", rd, rs1, rs2))
        elif op == 0x13 and f3 == 0 and rs1 == 0:                          # li (addi rd, zero, imm)
            out.append((at, "li", rd, _sx(w >> 20, 12), 0))
        elif op == 0x63:                                                   # beq, bne, blt ...
            off = (w >> 31) << 12 | (w >> 7 & 1) << 11 | (w >> 25 & 63) << 5 | (w >> 8 & 15) << 1
            out.append((at, "branch", at + _sx(off, 13), 0, 0))
        elif op == 0x6F and rd == 0:                                       # j (jal zero)
            off = (w >> 31) << 20 | (w >> 12 & 255) << 12 | (w >> 20 & 1) << 11 | (w >> 21 & 1023) << 1
            out.append((at, "branch", at + _sx(off, 21), 0, 0))
        else:
            out.append((at, "other", 0, 0, 0))
        at += 4
    return out


def _byte_key(v: int) -> bool:
    return 0 < v & 0xFFFFFFFF < 256 or -128 <= v < 0 and v != -1


def loops(lines: list) -> list:
    """Places (in bytes) of the XOR in decoding loops."""
    out = []
    for j, (at, what, dest, x, y) in enumerate(lines):
        if what == "xori":
            if not _byte_key(y):
                continue
            sources = (x,)
        elif what == "xor" and x != y:
            keyed = [r for r in (x, y) if any(l[1] == "li" and l[2] == r and _byte_key(l[3]) for l in lines[max(0, j - KEY_BEFORE):j])]
            if not keyed:
                continue
            sources = tuple(r for r in (x, y) if r not in keyed) or (x, y)
        else:
            continue
        load = next((i for i in range(j - 1, max(-1, j - LOAD_BEFORE - 1), -1) if lines[i][1] == "load" and lines[i][2] in sources), None)
        if load is None or not any(lines[i][1] == "store" and lines[i][2] == dest for i in range(j + 1, min(len(lines), j + STORE_AFTER + 1))):
            continue
        if any(lines[i][1] == "branch" and lines[j][0] - REACH * 4 <= lines[i][2] <= lines[load][0]
               for i in range(j + 1, min(len(lines), j + BRANCH_AFTER + 1))):
            out.append(at)
    return out


def scan(parsed: dict, parts: list) -> list:
    """parts: [(offset in the file, address, bytes)]. Places in the file of decoding loops."""
    way, h = kind(parsed), parsed.get("header") or {}
    big = h.get("endian") == "big"
    out = []
    for offset, address, code in parts:
        lines = _mips(code, address, big) if way == "mips" else _ppc(code, big) if way == "ppc" else _riscv(code)
        out += [offset + at for at in loops(lines)]
    return out
