"""Own disassembler for 32-bit ARM: the ARM and the Thumb instruction sets (rx-05, gap G68). Nothing is run.

Analogy: one language with two spellings. ARM words are always four bytes long; Thumb is shorthand with two or four bytes. A program can switch
between them at every jump (an odd address means Thumb), so each function has to be read in its own spelling. A word that is not known is
shown as a number (".inst"), never guessed. The spelling follows GNU objdump, the answer key in the lab; the size marks .n and .w are left out.
Left out: the rare vector forms listed in neon.py, the M-profile extensions (MVE), Jazelle, ThumbEE and the old co-processors (FPA, iWMMXt).
"""
from __future__ import annotations

import struct

from .arm64 import Number, One, Place, Shown, Unknown, s
from .disasm import Target

REG = [f"r{i}" for i in range(10)] + ["sl", "fp", "ip", "sp", "lr", "pc"]
COND = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "", "nv"]
DATA = "and eor sub rsb add adc sbc rsc tst teq cmp cmn orr mov bic mvn".split()
SHIFT = ("lsl", "lsr", "asr", "ror")
BARRIER = {15: "sy", 14: "st", 13: "ld", 11: "ish", 10: "ishst", 9: "ishld", 7: "un", 6: "unst", 5: "nshld", 3: "osh", 2: "oshst", 1: "oshld"}
M = 0xFFFFFFFF


class Regs(tuple):
    """A list of registers: {r4, r5, lr}."""

    def __str__(self):
        return "{" + ", ".join(self) + "}"


def dec(value: int) -> Number:
    return Number(value, True)


def regs(mask: int) -> Regs:
    return Regs(REG[i] for i in range(16) if mask >> i & 1)


def shifted(kind: int, amount: int) -> list:
    """The shift of the last operand, as text."""
    if not amount:
        return [] if not kind else [Shown("rrx")] if kind == 3 else [Shown(f"{SHIFT[kind]} #32")]
    return [Shown(f"{SHIFT[kind]} #{amount}")]


def decode(data, at: int, address: int, thumb: bool = False, ways: tuple = ()) -> One:
    """The instruction at data[at:]. ways: the conditions an IT instruction before it left over (Thumb)."""
    if at + 2 + 2 * (not thumb) > len(data):
        return One(address, max(len(data) - at, 1), "(bad)", (Shown("end"),))
    size = 4
    try:
        if not thumb:
            w, = struct.unpack_from("<I", data, at)
            name, ops = _arm(w, address)
        else:
            w, = struct.unpack_from("<H", data, at)
            size = 2
            if w >> 11 > 28:
                if at + 4 > len(data):
                    raise Unknown
                size, w = 4, w << 16 | struct.unpack_from("<H", data, at + 2)[0]
            name, ops = (_short if size == 2 else _long)(w, address, ways[0] if ways else "")
        return One(address, size, name, tuple(ops))
    except (Unknown, IndexError, KeyError):
        return One(address, size, "(bad)", (Shown(f"{w:#0{2 + 2 * size}x}"),))


def following(one, ways: tuple) -> tuple:
    """The conditions left over after this instruction (Thumb: "it", "itte" ... rule the next one to four)."""
    if one.name.startswith("it") and one.name.strip("ite") == "":
        first = str(one.operands[0])
        other = COND[COND.index(first) ^ 1] if first != "al" else "al"
        return tuple("" if c == "al" else c for c in [first] + [first if x == "t" else other for x in one.name[2:]])
    return ways[1:]


def sweep(data, address: int = 0, thumb: bool = False):
    at, ways = 0, ()
    while at < len(data):
        one = decode(data, at, address + at, thumb, ways)
        ways = following(one, ways) if thumb else ()
        yield one
        at += one.size


# ------------------------------------------------------------------------------------------------ 4 bytes, ARM
def _arm(w: int, pc: int) -> tuple:
    cond, kind = w >> 28, w >> 25 & 7
    if cond == 15:
        return _always(w, pc)
    c = COND[cond]
    if kind in (0, 1):
        return _numbers(w, pc, c)
    if kind == 3 and w >> 4 & 1:
        return _media(w, c)
    if kind in (2, 3):
        return _load(w, pc, c)
    if kind == 4:
        return _block(w, c)
    if kind == 5:
        return ("bl" if w >> 24 & 1 else "b") + c, [Target(pc + 8 + 4 * s(w & 0xFFFFFF, 24) & M)]
    if kind == 7 and w >> 24 & 1:
        return "svc" + c, [Number(w & 0xFFFFFF)]
    return _helper(w, pc, c)


def _numbers(w: int, pc: int, c: str) -> tuple:
    what, flags, rn, rd, rm = w >> 21 & 15, w >> 20 & 1, REG[w >> 16 & 15], REG[w >> 12 & 15], REG[w & 15]
    plain = w >> 25 & 1
    if not plain and w >> 4 & 1 and w >> 7 & 1:
        return _small(w, c)
    if 8 <= what < 12 and not flags:
        return _system(w, pc, c)
    tail = "s" if flags and not 8 <= what < 12 else ""
    if plain:
        imm, rot = w & 255, (w >> 8 & 15) * 2
        value = (imm >> rot | imm << 32 - rot) & M
        if rot and value < 256 or rot and _turn(value) != rot:
            last = [dec(imm), dec_plain(rot)]
        else:
            last = [dec(s(value, 32))]
    elif w >> 4 & 1:
        if w >> 7 & 1:
            raise Unknown
        last = [rm, Shown(f"{SHIFT[w >> 5 & 3]} {REG[w >> 8 & 15]}")]
    else:
        last = [rm, *shifted(w >> 5 & 3, w >> 7 & 31)]
    name = DATA[what]
    if what == 13:
        if w >> 16 & 15:
            raise Unknown
        if len(last) == 2 and not plain:                                  # a move with a shift is shown as the shift
            word, _, by = last[1].partition(" ")
            return word + tail + c, [rd, rm] + ([] if not by else [dec(int(by[1:])) if by[0] == "#" else by])
        if not plain and tail and False:
            raise Unknown
        return name + tail + c, [rd, *last]
    if what == 15:
        if w >> 16 & 15:
            raise Unknown
        return name + tail + c, [rd, *last]
    if 8 <= what < 12:
        if w >> 12 & 15:
            if w >> 12 & 15 == 15:
                return name + "p" + c, [rn, *last]
            raise Unknown
        return name + c, [rn, *last]
    return name + tail + c, [rd, rn, *last]


def _turn(value: int) -> int:
    """The smallest rotation that makes this number from 8 bits."""
    for rot in range(0, 32, 2):
        if (value << rot | value >> 32 - rot) & M < 256:
            return rot
    return -1


def _small(w: int, c: str) -> tuple:
    """Multiplications, single loads that only one core may do, and loads of 1, 2 and 8 bytes."""
    rn, rd, rs, rm, what, kind = w >> 16 & 15, w >> 12 & 15, w >> 8 & 15, w & 15, w >> 20 & 31, w >> 5 & 3
    if w >> 25 & 1:
        raise Unknown
    if not kind:
        tail = "s" if what & 1 else ""
        if w >> 24 & 1 == 0:
            if what < 2:
                if rd:
                    raise Unknown
                return "mul" + tail + c, [REG[rn], REG[rm], REG[rs]]
            if what < 4:
                return "mla" + tail + c, [REG[rn], REG[rm], REG[rs], REG[rd]]
            if what == 4:
                return "umaal" + c, [REG[rd], REG[rn], REG[rm], REG[rs]]
            if what == 6:
                return "mls" + c, [REG[rn], REG[rm], REG[rs], REG[rd]]
            if what < 8:
                raise Unknown
            return ("umull", "umlal", "smull", "smlal")[what - 8 >> 1] + tail + c, [REG[rd], REG[rn], REG[rm], REG[rs]]
        at = Place(REG[rn])
        if what & 8 == 0:
            if rs or what & 3:
                raise Unknown
            return "swp" + ("b" if what & 4 else "") + c, [REG[rd], REG[rm], at]
        size, load = ("", "d", "b", "h")[what >> 1 & 3], what & 1
        order = {15: "ex", 14: "aex" if load else "lex", 12: "a" if load else "l"}[rs]
        if load:
            if rm != 15:
                raise Unknown
            return "ld" + (order if order != "ex" else "rex" if True else "") .replace("aex", "aex") .replace("rex", "rex") + size + c, [REG[rd]] + ([REG[rd + 1]] if size == "d" and order != "a" else []) + [at]
        if order == "l":
            if rd != 15 or size == "d":
                raise Unknown
            return "stl" + size + c, [REG[rm], at]
        return "st" + ("rex" if order == "ex" else "lex") + size + c, [REG[rd], REG[rm]] + ([REG[rm + 1]] if size == "d" else []) + [at]
    pre, up, imm, back, load = w >> 24 & 1, w >> 23 & 1, w >> 22 & 1, w >> 21 & 1, w >> 20 & 1
    name = ({1: "ldrh", 2: "ldrsb", 3: "ldrsh"} if load else {1: "strh", 2: "ldrd", 3: "strd"})[kind]
    two = name[3:] == "d"
    if two and rd & 1:
        raise Unknown
    size = {"h": 2, "d": 8, "b": 1}[name[-1]]
    tail = "t" if not pre and back else ""
    if tail and two:
        raise Unknown
    place = _place(rn, pre, back, up, (rs << 4 | rm) if imm else None, None if imm else REG[rm], size=size)
    if not imm and rs:
        raise Unknown
    return name + tail + c, [REG[rd]] + ([REG[rd + 1]] if two else []) + [place]


def _place(rn: int, pre: int, back: int, up: int, disp, index, shift: str = "", size: int = 4) -> Place:
    """A memory operand of 32-bit ARM with the text objdump shows."""
    base, mode = REG[rn], "post" if not pre else "pre" if back else ""
    if index:
        inner = ("" if up else "-") + index + (f", {shift}" if shift else "")
    else:
        inner = "" if not disp and up and (pre and not back or False) else f"#{'' if up else '-'}{disp}"
    shown = f"[{base}], {inner}" if mode == "post" else f"[{base}{', ' if inner else ''}{inner}]{'!' if mode else ''}"
    out = Place(base, (disp or 0) * (1 if up else -1), mode, index, shift if up else "-" + shift, None, size, shown)
    return out


def _load(w: int, pc: int, c: str) -> tuple:
    pre, up, byte, back, load, rn, rd = w >> 24 & 1, w >> 23 & 1, w >> 22 & 1, w >> 21 & 1, w >> 20 & 1, w >> 16 & 15, w >> 12 & 15
    name = ("ldr" if load else "str") + ("b" if byte else "") + ("t" if back and not pre else "") + c
    if w >> 25 & 1:
        kind, amount = w >> 5 & 3, w >> 7 & 31
        place = _place(rn, pre, back, up, None, REG[w & 15], "".join(shifted(kind, amount)), 1 if byte else 4)
    else:
        imm = w & 0xFFF
        if rn == 13 and not byte and imm == 4 and (load and not pre and up and not back or not load and pre and back and not up):
            return ("pop" if load else "push") + c, [Regs((REG[rd],))]
        place = _place(rn, pre, back, up, imm, None, size=1 if byte else 4)
    return name, [REG[rd], place]


def _block(w: int, c: str) -> tuple:
    pre, up, user, back, load, rn, mask = w >> 24 & 1, w >> 23 & 1, w >> 22 & 1, w >> 21 & 1, w >> 20 & 1, w >> 16 & 15, w & 0xFFFF
    if not mask:
        raise Unknown
    if rn == 13 and back and not user and (load and up and not pre or not load and pre and not up):
        if bin(mask).count("1") > 1:
            return ("pop" if load else "push") + c, [regs(mask)]
    way = ("da", "ia", "db", "ib")[pre << 1 | up]
    what = regs(mask)
    return ("ldm" if load else "stm") + way + c, [Shown(REG[rn] + ("!" if back else "")), Shown(f"{what}^") if user else what]


def _system(w: int, pc: int, c: str) -> tuple:
    """Small words between the calculations: movw, movt, bx, blx, clz, status registers, hints."""
    what, kind, rd, rm, rn, rs = w >> 21 & 3, w >> 4 & 15, w >> 12 & 15, w & 15, w >> 16 & 15, w >> 8 & 15
    if w >> 25 & 1:
        imm = rn << 12 | w & 0xFFF
        if what in (0, 2):
            return ("movt" if what else "movw") + c, [REG[rd], dec(imm)]
        if rd != 15:
            raise Unknown
        if what == 1 and not rn:
            n = w & 255
            names = {0: "nop", 1: "yield", 2: "wfe", 3: "wfi", 4: "sev", 5: "sevl", 16: "esb", 18: "tsb", 20: "csdb"}
            if rs or n not in names:
                if n >> 4 == 15 and not rs:
                    return "dbg" + c, [dec(n & 15)]
                raise Unknown
            return names[n] + c, [Shown("csync")] if n == 18 else []
        imm, rot = w & 255, rs * 2
        return "msr" + c, [Shown(_status(what >> 1, rn)), dec(s((imm >> rot | imm << 32 - rot) & M, 32))]
    if kind & 9 == 8:                                                     # 16-bit multiplications
        x, y = "tb"[not kind & 2], "tb"[not kind & 4]
        if what == 0:
            return f"smla{x}{y}{c}", [REG[rn], REG[rm], REG[rs], REG[rd]]
        if what == 1:
            if kind & 2:
                if rd:
                    raise Unknown
                return f"smulw{y}{c}", [REG[rn], REG[rm], REG[rs]]
            return f"smlaw{y}{c}", [REG[rn], REG[rm], REG[rs], REG[rd]]
        if what == 2:
            return f"smlal{x}{y}{c}", [REG[rd], REG[rn], REG[rm], REG[rs]]
        if rd:
            raise Unknown
        return f"smul{x}{y}{c}", [REG[rn], REG[rm], REG[rs]]
    if kind == 0:
        if what & 1:
            if rd != 15 or rs:
                raise Unknown
            return "msr" + c, [Shown(_status(what >> 1, rn)), REG[rm]]
        if rn != 15 or rs or rm:
            raise Unknown
        return "mrs" + c, [REG[rd], Shown("SPSR" if what else "CPSR")]
    if kind == 1:
        if what == 1 and w >> 8 & 0xFFF == 0xFFF:
            return "bx" + c, [REG[rm]]
        if what == 3 and rn == 15 and rs == 15:
            return "clz" + c, [REG[rd], REG[rm]]
        raise Unknown
    if kind == 2 and what == 1 and w >> 8 & 0xFFF == 0xFFF:
        return "bxj" + c, [REG[rm]]
    if kind == 3 and what == 1 and w >> 8 & 0xFFF == 0xFFF:
        return "blx" + c, [REG[rm]]
    if kind == 4:
        if rs & 13:
            raise Unknown
        return f"crc32{'c' if rs & 2 else ''}{'bhw'[what]}" + c, [REG[rd], REG[rn], REG[rm]]
    if kind == 5:
        if rs:
            raise Unknown
        return ("qadd", "qsub", "qdadd", "qdsub")[what] + c, [REG[rd], REG[rm], REG[rn]]
    if kind == 7:
        imm = (w >> 8 & 0xFFF) << 4 | rm
        if what == 1:
            return "bkpt", [Number(imm)]
        if what == 2:
            return "hvc", [dec(imm)]
        if what == 3 and not w >> 8 & 0xFFF:
            return "smc" + c, [dec(rm)]
    raise Unknown


def _status(spsr: int, mask: int) -> str:
    return ("SPSR" if spsr else "CPSR") + "_" + "".join(x for x, bit in (("f", 8), ("s", 4), ("x", 2), ("c", 1)) if mask & bit)


PARALLEL = {1: "s", 2: "q", 3: "sh", 5: "u", 6: "uq", 7: "uh"}
PAIRS = {0: "add16", 1: "asx", 2: "sax", 3: "sub16", 4: "add8", 7: "sub8"}


def _media(w: int, c: str) -> tuple:
    what, kind, rn, rd, rs, rm = w >> 20 & 31, w >> 5 & 7, w >> 16 & 15, w >> 12 & 15, w >> 8 & 15, w & 15
    d, n, m = REG[rd], REG[rn], REG[rm]
    if what < 8:
        if rs != 15:
            raise Unknown
        return PARALLEL[what] + PAIRS[kind] + c, [d, n, m]
    if what < 16:
        low, amount = what & 7, w >> 7 & 31
        if low == 0 and not kind & 1:
            if kind & 2:
                return "pkhtb" + c, [d, n, m, Shown(f"asr #{amount or 32}")]
            return "pkhbt" + c, [d, n, m] + ([Shown(f"lsl #{amount}")] if amount else [])
        if low == 0 and kind == 5:
            if rs != 15:
                raise Unknown
            return "sel" + c, [d, n, m]
        if low & 2 and not kind & 1:
            top = w >> 16 & 31
            how = [Shown(f"asr #{amount or 32}")] if kind & 2 else [Shown(f"lsl #{amount}")] if amount else []
            return ("usat", "ssat")[not low & 4] + c, [d, dec(top + (not low & 4)), m, *how]
        if low & 3 == 2 and kind == 1:
            if rs != 15:
                raise Unknown
            return ("usat16", "ssat16")[not low & 4] + c, [d, dec(rn + (not low & 4)), m]
        if kind == 3:
            word = {0: "xtab16", 2: "xtab", 3: "xtah"}[low & 3]
            turn = [Shown(f"ror #{(rs >> 2) * 8}")] if rs >> 2 else []
            if rs & 3:
                raise Unknown
            word = ("u" if low & 4 else "s") + word
            return (word.replace("xta", "xt") + c, [d, m, *turn]) if rn == 15 else (word + c, [d, n, m, *turn])
        names = {(3, 1): "rev", (3, 5): "rev16", (7, 1): "rbit", (7, 5): "revsh"}
        if rn != 15 or rs != 15:
            raise Unknown
        return names[low, kind] + c, [d, m]
    if what < 24:
        low = what & 7
        if low in (0, 4, 5):
            x = "x" if kind & 1 else ""
            if low == 5:
                if kind & 6 not in (0, 6):
                    raise Unknown
                r = "r" if kind & 1 else ""
                if kind & 6:
                    return "smmls" + r + c, [n, m, REG[rs], d]
                return ("smmul" + r + c, [n, m, REG[rs]]) if rd == 15 else ("smmla" + r + c, [n, m, REG[rs], d])
            if kind > 3:
                raise Unknown
            word = "smlsd" if kind & 2 else "smlad"
            if low == 4:
                return word[:4] + "l" + word[4:] + x + c, [d, n, m, REG[rs]]
            return (word.replace("la", "ua").replace("ls", "us") + x + c, [n, m, REG[rs]]) if rd == 15 else (word + x + c, [n, m, REG[rs], d])
        if low in (1, 3) and not kind:
            if rd != 15:
                raise Unknown
            return ("sdiv", "udiv")[low >> 1] + c, [n, m, REG[rs]]
        raise Unknown
    if what == 24 and not kind:
        return ("usad8" + c, [n, m, REG[rs]]) if rd == 15 else ("usada8" + c, [n, m, REG[rs], d])
    if kind & 3 == 2 and what >> 1 in (13, 15):
        return ("sbfx", "ubfx")[what >> 2 & 1] + c, [d, m, dec(w >> 7 & 31), dec((w >> 16 & 31) + 1)]
    if what >> 1 == 14 and not kind & 3:
        low, high = w >> 7 & 31, w >> 16 & 31
        if high < low:
            raise Unknown
        return ("bfc" + c, [d, dec(low), dec(high - low + 1)]) if rm == 15 else ("bfi" + c, [d, m, dec(low), dec(high - low + 1)])
    if what == 31 and kind == 7:
        return "udf" + c, [Number((w >> 8 & 0xFFF) << 4 | rm)]
    raise Unknown


def _always(w: int, pc: int) -> tuple:
    """Words whose condition field says "never": vectors, barriers, hints for the cache, switches to Thumb."""
    kind = w >> 25 & 7
    if kind == 5:
        return "blx", [Target(pc + 8 + (4 * s(w & 0xFFFFFF, 24) | w >> 23 & 2) & M)]
    if kind == 1 or w >> 24 & 15 == 4 and not w >> 20 & 1 or kind == 7 and not w >> 24 & 1 or kind == 6:
        from . import neon
        return neon.vector(w, pc)
    if w >> 20 == 0xF57:
        if w >> 8 & 0xFFF != 0xFF0:
            raise Unknown
        what, how = w >> 4 & 15, w & 15
        if what == 1 and how == 15:
            return "clrex", []
        if what == 7 and not how:
            return "sb", []
        name = {4: "dsb", 5: "dmb", 6: "isb"}[what]
        if name != "isb" and how in (0, 4):
            return {0: "ssbb", 4: "pssbb"}[how], []
        return name, [Shown("sy") if name == "isb" and how == 15 else Shown(BARRIER[how]) if name != "isb" and how in BARRIER else Number(how)]
    if w >> 26 & 3 == 1 and w >> 20 & 7 in (1, 5) and w >> 12 & 15 == 15:     # pld, pli
        name = "pli" if not w >> 24 & 1 else "pld" if w >> 22 & 1 else "pldw"
        if name == "pli" and not w >> 22 & 1:
            raise Unknown
        up, rn = w >> 23 & 1, w >> 16 & 15
        if w >> 25 & 1:
            if w >> 4 & 1:
                raise Unknown
            return name, [_place(rn, 1, 0, up, None, REG[w & 15], "".join(shifted(w >> 5 & 3, w >> 7 & 31)))]
        return name, [_place(rn, 1, 0, up, w & 0xFFF, None)]
    if w >> 20 == 0xF10:
        if w >> 16 & 15 == 1 and not w >> 8 & 0xFF and not w >> 4 & 15 & 13 or w & 0xFFFFFDFF == 0xF1010000:
            return "setend", [Shown("be" if w >> 9 & 1 else "le")]
        what = w >> 18 & 3
        if not w >> 16 & 1 and not w >> 9 & 127 and not w >> 5 & 1 and what in (2, 3):
            flags = "".join(x for x, b in (("a", 8), ("i", 7), ("f", 6)) if w >> b & 1)
            return "cpsi" + "ed"[what & 1], [Shown(flags or "none")] + ([dec(w & 31)] if w >> 17 & 1 else [])
        if w & 0xFFFFFFE0 == 0xF1020000:
            return "cps", [dec(w & 31)]
    if w >> 25 & 7 == 4:
        way = ("da", "ia", "db", "ib")[w >> 23 & 3]
        bang = "!" if w >> 21 & 1 else ""
        if w >> 20 & 5 == 4 and w & 0xFFFE0 == 0xD0500:
            return "srs" + way, [Shown("sp" + bang), dec(w & 31)]
        if w >> 20 & 5 == 1 and w & 0xFFFF == 0x0A00:
            return "rfe" + way, [Shown(REG[w >> 16 & 15] + bang)]
    raise Unknown


def _helper(w: int, pc: int, c: str) -> tuple:
    """Floating point (VFP) and the co-processor words."""
    which = w >> 8 & 15
    if which in (10, 11):
        from . import neon
        return neon.float_(w, pc, c)
    if which == 9:                                                        # half-size numbers; other words stay words of a helper
        from . import neon_half
        try:
            return neon_half.alone(w, pc, c)
        except (Unknown, KeyError, IndexError):
            pass
    rn, rd, rm, kind = w >> 16 & 15, w >> 12 & 15, w & 15, w >> 24 & 15
    two = "2" if w >> 28 == 15 else ""
    if kind == 14:
        a, b = w >> 21 & 7, w >> 5 & 7
        if w >> 4 & 1:
            if w >> 20 & 1 and rd == 15:
                d = "APSR_nzcv"
            else:
                d = REG[rd]
            return ("mrc" if w >> 20 & 1 else "mcr") + two + c, [Shown(str(which)), dec_plain(a), Shown(d), Shown(f"cr{rn}"), Shown(f"cr{rm}"), Shown(f"{{{b}}}")]
        return "cdp" + two + c, [Shown(str(which)), dec_plain(w >> 20 & 15), Shown(f"cr{rd}"), Shown(f"cr{rn}"), Shown(f"cr{rm}"), Shown(f"{{{b}}}")]
    if kind == 12 and w >> 21 & 7 == 2:
        return ("mrrc" if w >> 20 & 1 else "mcrr") + two + c, [Shown(str(which)), dec_plain(w >> 4 & 15), REG[rd], REG[rn], Shown(f"cr{rm}")]
    if w >> 25 & 7 == 6:
        pre, up, long, back, load, disp = w >> 24 & 1, w >> 23 & 1, w >> 22 & 1, w >> 21 & 1, w >> 20 & 1, (w & 255) * 4
        name = ("ldc" if load else "stc") + two + ("l" if long else "") + c
        if not pre and not back:
            if not up:
                raise Unknown
            return name, [Shown(str(which)), Shown(f"cr{rd}"), Shown(f"[{REG[rn]}], {{{w & 255}}}")]
        return name, [Shown(str(which)), Shown(f"cr{rd}"), _place(rn, pre, back, up, disp, None)]
    raise Unknown


def dec_plain(n: int) -> Shown:
    return Shown(str(n))


# ------------------------------------------------------------------------------------------------ 2 bytes, Thumb
def _short(w: int, pc: int, it: str) -> tuple:
    """it: the condition from an IT instruction before; inside such a block the flags are not set."""
    top, rd, rn, rm = w >> 12, REG[w & 7], REG[w >> 3 & 7], REG[w >> 6 & 7]
    flag, inside = ("", it) if it or it is None else ("s", "")
    if top < 2:
        what, imm = w >> 11 & 3, w >> 6 & 31
        if what == 3:
            name = ("sub" if w >> 9 & 1 else "add") + flag + inside
            if w >> 10 & 1:
                if not w >> 6 & 7 and not w >> 9 & 1 and False:
                    return "mov", [rd, rn]
                return name, [rd, rn, dec(w >> 6 & 7)]
            return name, [rd, rn, rm]
        if not what and not imm:
            return "mov" + flag + inside, [rd, rn]
        return SHIFT[what] + flag + inside, [rd, rn, dec(imm or 32)]
    if top < 4:
        what, r, imm = w >> 11 & 3, REG[w >> 8 & 7], dec(w & 255)
        if what == 1:
            return "cmp" + inside, [r, imm]
        return ("mov", "", "add", "sub")[what] + flag + inside, [r, imm]
    if top == 4:
        if w >> 11 & 1:
            return "ldr" + inside, [REG[w >> 8 & 7], Place("pc", (w & 255) * 4, size=4, shown=f"[pc, #{(w & 255) * 4}]")]
        if w >> 10 & 1:
            what, d, m = w >> 8 & 3, REG[w >> 4 & 8 | w & 7], REG[w >> 3 & 15]
            if what == 3:
                if w & 7:
                    raise Unknown
                return ("blx" if w >> 7 & 1 else "bx") + inside, [m]
            return ("add", "cmp", "mov")[what] + inside, [d, m]
        name = "and eor lsl lsr asr adc sbc ror tst rsb cmp cmn orr mul bic mvn".split()[w >> 6 & 15]
        if name in ("tst", "cmp", "cmn"):
            return name + inside, [rd, rn]
        if name == "rsb":
            return "neg" + flag + inside, [rd, rn]
        if name == "mul":
            return "mul" + flag + inside, [rd, rn, rd] if not flag else [rd, rn]
        return name + flag + inside, [rd, rn]
    if top == 5:
        name, size = (("str", 4), ("strh", 2), ("strb", 1), ("ldrsb", 1), ("ldr", 4), ("ldrh", 2), ("ldrb", 1), ("ldrsh", 2))[w >> 9 & 7]
        return name + inside, [rd, _place(REG.index(rn), 1, 0, 1, None, rm, size=size)]
    if top in (6, 7, 8):
        load, size = w >> 11 & 1, {6: 4, 7: 1, 8: 2}[top]
        return ("ldr" if load else "str") + {4: "", 1: "b", 2: "h"}[size] + inside, [rd, _place(w >> 3 & 7, 1, 0, 1, (w >> 6 & 31) * size, None, size=size)]
    if top == 9:
        return ("ldr" if w >> 11 & 1 else "str") + inside, [REG[w >> 8 & 7], _place(13, 1, 0, 1, (w & 255) * 4, None)]
    if top == 10:
        d, imm = REG[w >> 8 & 7], (w & 255) * 4
        return "add" + inside, [d, "sp" if w >> 11 & 1 else "pc", dec(imm)]
    if top == 11:
        return _rest(w, pc, inside)
    if top == 12:
        mask, rn = w & 255, w >> 8 & 7
        if not mask:
            raise Unknown
        load = w >> 11 & 1
        return ("ldmia" if load else "stmia") + inside, [Shown(REG[rn] + ("" if load and mask >> rn & 1 else "!")), regs(mask)]
    if top == 13:
        cond = w >> 8 & 15
        if cond == 14:
            return "udf" + inside, [Number(w & 255)]
        if cond == 15:
            return "svc" + inside, [dec(w & 255)]
        return "b" + COND[cond], [Target(pc + 4 + 2 * s(w & 255, 8) & M)]
    if top == 14 and not w >> 11 & 1:
        return "b" + inside, [Target(pc + 4 + 2 * s(w & 0x7FF, 11) & M)]
    raise Unknown


def _rest(w: int, pc: int, inside: str) -> tuple:
    what, rd, rm = w >> 8 & 15, REG[w & 7], REG[w >> 3 & 7]
    if what == 0:
        return ("sub" if w >> 7 & 1 else "add") + inside, ["sp", dec((w & 127) * 4)]
    if what & 5 == 1:
        return "cbnz" if w >> 11 & 1 else "cbz", [rd, Target(pc + 4 + (w >> 3 & 64 | w >> 2 & 62) & M)]
    if what == 2:
        return ("sxth", "sxtb", "uxth", "uxtb")[w >> 6 & 3] + inside, [rd, rm]
    if what in (4, 5):
        mask = w & 255 | (0x4000 if what & 1 else 0)
        if not mask:
            raise Unknown
        return "push" + inside, [regs(mask)]
    if what in (12, 13):
        mask = w & 255 | (0x8000 if what & 1 else 0)
        if not mask:
            raise Unknown
        return "pop" + inside, [regs(mask)]
    if what == 10:
        if w >> 6 & 3 == 2:
            return "hlt", [Number(w & 63)]
        return ("rev", "rev16", "", "revsh")[w >> 6 & 3] + inside, [rd, rm]
    if what == 14:
        return "bkpt", [Number(w & 255)]
    if what == 15:
        mask, cond = w & 15, w >> 4 & 15
        if not mask:
            names = {0: "nop", 1: "yield", 2: "wfe", 3: "wfi", 4: "sev", 5: "sevl"}
            return (names[cond] + inside, []) if cond in names else ("hint" + inside, [dec(cond)])
        if cond == 15 or cond == 14 and bin(mask).count("1") > 1:
            raise Unknown
        low = (mask & -mask).bit_length() - 1
        ways = "".join("t" if mask >> i & 1 == cond & 1 else "e" for i in range(3, low, -1))
        return "it" + ways, [Shown(COND[cond] or "al")]
    if what == 6:
        if w & 0xF7 == 0x50 or w & 0xF7 == 0x50 | 0:
            return "setend", [Shown("be" if w >> 3 & 1 else "le")]
        if w >> 5 & 7 == 3 and not w >> 3 & 1 and w & 7:
            return ("cpsid" if w >> 4 & 1 else "cpsie"), [Shown("".join(x for x, b in (("a", 4), ("i", 2), ("f", 1)) if w & b))]
    raise Unknown


# ------------------------------------------------------------------------------------------------ 4 bytes, Thumb
def _long(w: int, pc: int, it: str) -> tuple:
    c, kind = it or "", w >> 27 & 3
    if kind == 1:
        if w >> 26 & 1:
            return _thumb_helper(w, pc, c)
        if w >> 25 & 1:
            return _registers(w, c)
        if w >> 22 & 1:
            return _pairs(w, pc, c)
        return _thumb_block(w, c)
    if kind == 2:
        if w >> 15 & 1:
            return _thumb_branch(w, pc, c)
        return (_plain if w >> 25 & 1 else _rotated)(w, pc, c)
    if w >> 26 & 1:
        return _thumb_helper(w, pc, c)
    if not w >> 25 & 1:
        if w >> 24 & 1 and not w >> 20 & 1:                               # vld1 and others
            from . import neon
            return neon.vector(0xF4000000 | w & 0xFFFFFF, pc)
        return _thumb_load(w, pc, c)
    return _thumb_media(w, c) if not w >> 24 & 1 else _thumb_multiply(w, c)


def _thumb_helper(w: int, pc: int, c: str) -> tuple:
    if w >> 24 & 15 == 15 or w >> 24 == 0xEF:
        from . import neon
        return neon.vector(0xF2000000 | (w >> 28 & 1) << 24 | w & 0xFFFFFF, pc)
    if w >> 28 == 15:
        if w >> 8 & 14 == 10 or w >> 8 & 15 in (8, 12, 13, 9):
            from . import neon
            return neon.vector(w, pc)
        return _helper(w, pc, c)
    return _helper(w, pc, c)


def _thumb_block(w: int, c: str) -> tuple:
    way, back, load, rn, mask = w >> 23 & 3, w >> 21 & 1, w >> 20 & 1, w >> 16 & 15, w & 0xFFFF
    if way in (0, 3):
        name = "db" if not way else "ia"
        if load:
            if mask != 0xC000:
                raise Unknown
            return "rfe" + name + c, [Shown(REG[rn] + ("!" if back else ""))]
        if rn != 13 or mask & 0xFFE0 != 0xC000:
            raise Unknown
        return "srs" + name + c, [Shown("sp" + ("!" if back else "")), dec(mask & 31)]
    if not mask:
        raise Unknown
    if rn == 13 and back and (way == 1) == bool(load):
        return ("pop" if load else "push") + c, [regs(mask)]
    return ("ldm" if load else "stm") + ("ia" if way == 1 else "db") + c, [Shown(REG[rn] + ("!" if back else "")), regs(mask)]


def _pairs(w: int, pc: int, c: str) -> tuple:
    """ldrd, strd, the loads only one core may do, and the jump tables tbb and tbh."""
    pre, up, back, load, rn, rt, rt2, imm = w >> 24 & 1, w >> 23 & 1, w >> 21 & 1, w >> 20 & 1, w >> 16 & 15, w >> 12 & 15, w >> 8 & 15, w & 255
    if pre or back:
        return ("ldrd" if load else "strd") + c, [REG[rt], REG[rt2], _place(rn, pre, back, up, imm * 4, None, size=8)]
    if not up:
        disp = imm * 4
        at = _place(rn, 1, 0, 1, disp, None)
        if load:
            if rt2 != 15:
                raise Unknown
            return "ldrex" + c, [REG[rt], at]
        if rt == 15 and rt2 == 15:                                        # tt
            return "tt" + ("a" if w >> 7 & 1 else "") + ("t" if w >> 6 & 1 else "") + c, [REG[rt2], REG[rn]]
        return "strex" + c, [REG[rt2], REG[rt], at]
    what, rd = w >> 4 & 15, w & 15
    at = Place(REG[rn], size={0: 1, 1: 2}.get(what & 3, 4))
    if load and what < 2:
        if rt != 15 or rt2:
            raise Unknown
        shown = f"[{REG[rn]}, {REG[rd]}{', lsl #1' if what else ''}]"
        return ("tbh" if what else "tbb") + c, [Place(REG[rn], 0, "", REG[rd], "", None, 2 if what else 1, shown)]
    size = ("b", "h", "", "d")[what & 3]
    if what in (4, 5, 7):
        if load:
            if rd != 15 or size != "d" and rt2 != 15:
                raise Unknown
            return "ldrex" + size + c, [REG[rt]] + ([REG[rt2]] if size == "d" else []) + [at]
        if size != "d" and rt2 != 15:
            raise Unknown
        return "strex" + size + c, [REG[rd], REG[rt]] + ([REG[rt2]] if size == "d" else []) + [at]
    if what in (8, 9, 10):
        if rt2 != 15 or rd != 15:
            raise Unknown
        return ("lda" if load else "stl") + size + c, [REG[rt], at]
    if what > 11:
        if load:
            if rd != 15 or size != "d" and rt2 != 15:
                raise Unknown
            return "ldaex" + size + c, [REG[rt]] + ([REG[rt2]] if size == "d" else []) + [at]
        if size != "d" and rt2 != 15:
            raise Unknown
        return "stlex" + size + c, [REG[rd], REG[rt]] + ([REG[rt2]] if size == "d" else []) + [at]
    raise Unknown


THUMB_DATA = {0: "and", 1: "bic", 2: "orr", 3: "orn", 4: "eor", 8: "add", 10: "adc", 11: "sbc", 13: "sub", 14: "rsb"}


def _calculated(what: int, flags: int, rn: int, rd: int, last: list, c: str, shift: bool = False) -> tuple:
    tail, d, n = "s" if flags else "", REG[rd], REG[rn]
    if rd == 15 and flags and what in (0, 4, 8, 13):
        return {0: "tst", 4: "teq", 8: "cmn", 13: "cmp"}[what] + c, [n, *last]
    if rn == 15 and what in (2, 3):
        if what == 2 and shift and len(last) == 2:
            word, _, by = last[1].partition(" ")
            return word + tail + c, [d, last[0]] + ([dec(int(by[1:]))] if by else [])
        return ("mov" if what == 2 else "mvn") + tail + c, [d, *last]
    return THUMB_DATA[what] + tail + c, [d, n, *last]


def _registers(w: int, c: str) -> tuple:
    what, flags, rn, rd, rm = w >> 21 & 15, w >> 20 & 1, w >> 16 & 15, w >> 8 & 15, w & 15
    kind, amount = w >> 4 & 3, (w >> 12 & 7) << 2 | w >> 6 & 3
    if w >> 15 & 1:
        raise Unknown
    if what == 6:
        if flags or kind & 1:
            raise Unknown
        return ("pkhtb" if kind else "pkhbt") + c, [REG[rd], REG[rn], REG[rm], *([Shown(f"asr #{amount or 32}")] if kind else [Shown(f"lsl #{amount}")] if amount else [])]
    return _calculated(what, flags, rn, rd, [REG[rm], *shifted(kind, amount)], c, True)


def _spread(imm: int) -> int:
    """The number an immediate of 12 bits stands for (Thumb)."""
    low = imm & 255
    if not imm >> 10:
        return {0: low, 1: low << 16 | low, 2: low << 24 | low << 8, 3: low * 0x01010101}[imm >> 8 & 3]
    rot = imm >> 7
    low = imm & 127 | 128
    return (low >> rot | low << 32 - rot) & M


def _rotated(w: int, pc: int, c: str) -> tuple:
    imm = (w >> 26 & 1) << 11 | (w >> 12 & 7) << 8 | w & 255
    return _calculated(w >> 21 & 15, w >> 20 & 1, w >> 16 & 15, w >> 8 & 15, [dec(s(_spread(imm), 32))], c)


def _plain(w: int, pc: int, c: str) -> tuple:
    what, rn, rd, imm = w >> 20 & 31, w >> 16 & 15, w >> 8 & 15, (w >> 26 & 1) << 11 | (w >> 12 & 7) << 8 | w & 255
    if what in (0, 10):
        return ("subw" if what else "addw") + c, [REG[rd], REG[rn], dec(imm)]
    if what in (4, 12):
        return ("movt" if what == 12 else "movw") + c, [REG[rd], dec(rn << 12 | imm)]
    low, width = (w >> 12 & 7) << 2 | w >> 6 & 3, w & 31
    if w >> 26 & 1 or w >> 5 & 1:
        raise Unknown
    if what in (16, 18, 24, 26):
        if what in (18, 26) and not low:
            return ("usat16" if what & 8 else "ssat16") + c, [REG[rd], dec(width + (what == 18)), REG[rn]]
        how = [Shown(f"asr #{low or 32}")] if what & 2 else [Shown(f"lsl #{low}")] if low else []
        return ("usat" if what & 8 else "ssat") + c, [REG[rd], dec(width + (what < 20)), REG[rn], *how]
    if what in (20, 28):
        return ("ubfx" if what == 28 else "sbfx") + c, [REG[rd], REG[rn], dec(low), dec(width + 1)]
    if what == 22:
        if width < low:
            raise Unknown
        return ("bfc" + c, [REG[rd], dec(low), dec(width - low + 1)]) if rn == 15 else ("bfi" + c, [REG[rd], REG[rn], dec(low), dec(width - low + 1)])
    raise Unknown


def _thumb_branch(w: int, pc: int, c: str) -> tuple:
    sign, j1, j2 = w >> 26 & 1, w >> 13 & 1, w >> 11 & 1
    if w >> 12 & 5 == 0:
        cond = w >> 22 & 15
        if cond < 14:
            return "b" + COND[cond], [Target(pc + 4 + s(sign << 20 | j2 << 19 | j1 << 18 | (w >> 16 & 63) << 12 | (w & 0x7FF) << 1, 21) & M)]
        return _thumb_system(w, c)
    disp = s(sign << 24 | (j1 ^ sign ^ 1) << 23 | (j2 ^ sign ^ 1) << 22 | (w >> 16 & 0x3FF) << 12 | (w & 0x7FF) << 1, 25)
    if w >> 12 & 5 == 1:
        return "b" + c, [Target(pc + 4 + disp & M)]
    if w >> 12 & 5 == 5:
        return "bl" + c, [Target(pc + 4 + disp & M)]
    if w & 1:
        raise Unknown
    return "blx" + c, [Target((pc + 4 & ~3) + disp & M)]


def _thumb_system(w: int, c: str) -> tuple:
    what, rn, rd, low = w >> 20 & 127, w >> 16 & 15, w >> 8 & 15, w & 255
    if what in (0x38, 0x39):
        if w >> 12 & 15 != 8 or low:
            raise Unknown
        return "msr" + c, [Shown(_status(what & 1, rd)), REG[rn]]
    if what == 0x3A:
        if rn != 15 or w >> 12 & 15 != 8 or rd:
            raise Unknown
        names = {0: "nop", 1: "yield", 2: "wfe", 3: "wfi", 4: "sev", 5: "sevl", 16: "esb", 18: "tsb", 20: "csdb"}
        if low >> 4 == 15:
            return "dbg" + c, [dec(low & 15)]
        return names[low] + c, [Shown("csync")] if low == 18 else []
    if what == 0x3B:
        if rn != 15 or w >> 8 & 0xFF != 0x8F:
            raise Unknown
        kind, how = low >> 4, low & 15
        if kind == 2 and how == 15:
            return "clrex" + c, []
        if kind == 7 and not how:
            return "sb", []
        name = {4: "dsb", 5: "dmb", 6: "isb"}[kind]
        if name == "dsb" and how in (0, 4):
            return {0: "ssbb", 4: "pssbb"}[how] + c, []
        return name + c, [Shown("sy") if name == "isb" and how == 15 else Shown(BARRIER[how]) if name != "isb" and how in BARRIER else Number(how)]
    if what == 0x3C and w & 0xFFFF == 0x8F00:
        return "bxj" + c, [REG[rn]]
    if what == 0x3D and rn == 14 and w >> 8 & 0xFF == 0x8F:
        return "subs" + c, ["pc", "lr", Number(low)]
    if what in (0x3E, 0x3F):
        if rn != 15 or w >> 12 & 15 != 8 or low:
            raise Unknown
        return "mrs" + c, [REG[rd], Shown("SPSR" if what & 1 else "CPSR")]
    if what == 0x7F and w >> 12 & 15 == 10:
        return "udf" + c, [Number(rn << 12 | w & 0xFFF)]
    if what == 0x7F and w >> 12 & 15 == 8 and not w & 0xFFF:
        return "smc" + c, [dec(rn)]
    raise Unknown


def _thumb_load(w: int, pc: int, c: str) -> tuple:
    sign, size, load, rn, rt = w >> 24 & 1, w >> 21 & 3, w >> 20 & 1, w >> 16 & 15, w >> 12 & 15
    if size == 3 or sign and (size == 2 or not load):
        raise Unknown
    name, step = ("ldr" if load else "str") + ("s" if sign else "") + ("b", "h", "")[size], 1 << size
    up, imm, hint = w >> 23 & 1, w & 0xFFF, load and rt == 15 and size < 2
    back = pre = None
    if rn == 15:
        if not load:
            raise Unknown
        place = Place("pc", imm if up else -imm, size=step, shown=f"[pc, #{'' if up else '-'}{imm}]")
    elif up:
        place = _place(rn, 1, 0, 1, imm, None, size=step)
    elif w >> 11 & 1:
        pre, up, back, imm = w >> 10 & 1, w >> 9 & 1, w >> 8 & 1, w & 255
        if not pre and not back:
            raise Unknown
        if pre and up and not back:
            name, place = name + "t", _place(rn, 1, 0, 1, imm, None, size=step)
            hint = False
        else:
            if rn == 13 and size == 2 and imm == 4 and back and (load and not pre and up or not load and pre and not up):
                return ("pop" if load else "push") + c, [Regs((REG[rt],))]
            place = _place(rn, pre, back, up, imm, None, size=step)
            hint = hint and pre and not back
    else:
        if w >> 6 & 31:
            raise Unknown
        amount = w >> 4 & 3
        place = _place(rn, 1, 0, 1, None, REG[w & 15], f"lsl #{amount}" if amount else "", step)
    if hint:
        return ("pli" if sign else "pldw" if size else "pld") + c if not (sign and size) else (_ for _ in ()).throw(Unknown()), [place]
    return name + c, [REG[rt], place]


def _thumb_media(w: int, c: str) -> tuple:
    what, rn, rd, kind, rm = w >> 20 & 15, w >> 16 & 15, w >> 8 & 15, w >> 4 & 15, w & 15
    if w >> 12 & 15 != 15:
        raise Unknown
    d, n, m = REG[rd], REG[rn], REG[rm]
    if not what & 8 and not kind:
        return SHIFT[what >> 1] + ("s" if what & 1 else "") + c, [d, n, m]
    if not what & 8 and kind & 8:
        if kind & 4 or what > 5:
            raise Unknown
        word = ("sxtah", "uxtah", "sxtab16", "uxtab16", "sxtab", "uxtab")[what]
        turn = [Shown(f"ror #{(kind & 3) * 8}")] if kind & 3 else []
        return (word.replace("xta", "xt") + c, [d, m, *turn]) if rn == 15 else (word + c, [d, n, m, *turn])
    if what & 8 and not kind & 8:
        word = {0: "add8", 1: "add16", 2: "asx", 4: "sub8", 5: "sub16", 6: "sax"}[what & 7]
        return {0: "s", 1: "q", 2: "sh", 4: "u", 5: "uq", 6: "uh"}[kind] + word + c, [d, n, m]
    if what & 12 == 8 and kind & 12 == 8:
        names = {(0, 0): "qadd", (0, 1): "qdadd", (0, 2): "qsub", (0, 3): "qdsub", (1, 0): "rev", (1, 1): "rev16", (1, 2): "rbit", (1, 3): "revsh", (2, 0): "sel", (3, 0): "clz"}
        name = names[what & 3, kind & 3]
        if not what & 3:
            return name + c, [d, m, n]
        if name == "sel":
            return name + c, [d, n, m]
        if rn != rm:
            raise Unknown
        return name + c, [d, m]
    if what in (12, 13) and kind & 12 == 8 and kind & 3 < 3:
        return f"crc32{'c' if what & 1 else ''}{'bhw'[kind & 3]}" + c, [d, n, m]
    raise Unknown


def _thumb_multiply(w: int, c: str) -> tuple:
    what, rn, ra, rd, kind, rm = w >> 20 & 7, w >> 16 & 15, w >> 12 & 15, w >> 8 & 15, w >> 4 & 15, w & 15
    d, n, m, a = REG[rd], REG[rn], REG[rm], REG[ra]
    if not w >> 23 & 1:
        if kind >> 2:
            raise Unknown
        x, y, last = "bt"[kind >> 1], "bt"[kind & 1], [] if ra == 15 else [a]
        cross = "x" if kind & 1 else ""
        if what == 0:
            if kind == 0:
                return ("mul" if ra == 15 else "mla") + c, [d, n, m, *last]
            if kind == 1:
                return "mls" + c, [d, n, m, a]
            raise Unknown
        if what == 1:
            return ("smul" if ra == 15 else "smla") + x + y + c, [d, n, m, *last]
        if kind > 1:
            raise Unknown
        if what in (2, 4):
            return (("smuad", "smlad"), ("smusd", "smlsd"))[what >> 2][ra != 15] + cross + c, [d, n, m, *last]
        if what == 3:
            return ("smulw" if ra == 15 else "smlaw") + y + c, [d, n, m, *last]
        if what == 5:
            return ("smmul" if ra == 15 else "smmla") + ("r" if kind else "") + c, [d, n, m, *last]
        if what == 6:
            return "smmls" + ("r" if kind else "") + c, [d, n, m, a]
        if kind:
            raise Unknown
        return ("usad8" if ra == 15 else "usada8") + c, [d, n, m, *last]
    if what in (1, 3):
        if kind != 15 or ra != 15:
            raise Unknown
        return ("sdiv", "udiv")[what >> 1] + c, [d, n, m]
    names = {(0, 0): "smull", (2, 0): "umull", (4, 0): "smlal", (6, 0): "umlal", (6, 6): "umaal", (4, 8): "smlalbb", (4, 9): "smlalbt", (4, 10): "smlaltb", (4, 11): "smlaltt", (4, 12): "smlald",
             (4, 13): "smlaldx", (5, 12): "smlsld", (5, 13): "smlsldx"}
    return names[what, kind] + c, [a, d, n, m]
