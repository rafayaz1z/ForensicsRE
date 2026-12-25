"""Own disassembler for 64-bit ARM (AArch64), written from the public architecture manual (rx-05, gap G68). Nothing is run.

Analogy: a phrase book. Every word of this language is exactly four bytes long, so reading never gets out of step; a word that is not in the
book is shown as a number (".inst"), never guessed. The spelling follows GNU objdump, which is the answer key in the lab.
SVE: read in part by sve.py (rx-17). Half-size, complex and matrix words, SM3 and SM4: neon_last.py. Everything else GNU objdump 2.46 knows (SME, SVE2, bfloat16, memory tags ...) comes from a table: arm64_words.py. Left out: words that are newer than that table.
"""
from __future__ import annotations

import struct

from .disasm import Imm, Instruction, Target

COND = "eq ne cs cc mi pl vs vc hi ls ge lt gt le al nv".split()
SHIFT = "lsl lsr asr ror".split()
EXTEND = "uxtb uxth uxtw uxtx sxtb sxth sxtw sxtx".split()
W = (1 << 64) - 1


class Unknown(ValueError):
    pass


class Place:
    """A memory operand. mode: "" (offset), "pre" (changed before), "post" (changed after)."""
    __slots__ = ("base", "index", "how", "amount", "disp", "mode", "size", "shown")

    def __init__(self, base, disp=0, mode="", index=None, how="", amount=None, size=0, shown=""):
        self.base, self.disp, self.mode, self.index, self.how, self.amount, self.size, self.shown = base, disp, mode, index, how, amount, size, shown

    def __str__(self):
        if self.shown:
            return self.shown
        if self.mode == "post":
            return f"[{self.base}], {self.index or '#' + str(self.disp)}"
        inside = self.base
        if self.index:
            inside += f", {self.index}" + (f", {self.how}" if self.how else "") + (f" #{self.amount}" if self.amount is not None else "")
        elif self.disp or self.mode:
            inside += f", #{self.disp}"
        return f"[{inside}]" + ("!" if self.mode == "pre" else "")


class Shown(str):
    """Text of an operand that only the listing needs (shifts, conditions, vector registers)."""


class Number(Imm):
    """An immediate, spelled with a # in front."""
    __slots__ = ("plain",)

    def __init__(self, value, plain=False):
        super().__init__(value)
        self.plain = plain

    def __str__(self):
        return f"#{self.value}" if self.plain else f"#{self.value:#x}" if self.value >= 0 else f"#-{-self.value:#x}"


def r(n: int, wide: int, sp: bool = False) -> str:
    if n == 31:
        return ("sp" if wide else "wsp") if sp else ("xzr" if wide else "wzr")
    return f"{'x' if wide else 'w'}{n}"


def s(value: int, bits: int) -> int:
    return value - (1 << bits) if value >> bits - 1 & 1 else value


def mask_of(n: int, immr: int, imms: int, wide: int) -> int:
    """The bit pattern of a logical immediate."""
    length = (n << 6 | ~imms & 0x3F).bit_length() - 1
    if length < 1 or n and not wide:
        raise Unknown
    size = 1 << length
    rot, ones = immr & size - 1, imms & size - 1
    if ones == size - 1:
        raise Unknown
    piece = (1 << ones + 1) - 1
    piece = (piece >> rot | piece << size - rot) & (1 << size) - 1
    out = 0
    for i in range(0, 64 if wide else 32, size):
        out |= piece << i
    return out


def float8(v: int) -> float:
    exp = (v >> 4 & 7) ^ 4
    return (-1 if v & 0x80 else 1) * (1 + (v & 15) / 16) * 2.0 ** (exp - 3 if not v & 0x40 or True else 0)


def _float_text(v: int) -> str:
    sign, e, m = v >> 7, v >> 4 & 7, v & 15
    value = (1 + m / 16) * 2.0 ** ((e ^ 4) - 3)
    return f"#{'-' if sign else ''}{value:.18e}"


SYSREG = {(3, 3, 13, 0, 2): "tpidr_el0", (3, 3, 4, 4, 0): "fpcr", (3, 3, 4, 4, 1): "fpsr", (3, 3, 0, 0, 1): "ctr_el0", (3, 3, 0, 0, 7): "dczid_el0", (3, 3, 4, 2, 0): "nzcv",
          (3, 3, 14, 0, 2): "cntvct_el0", (3, 3, 14, 0, 0): "cntfrq_el0", (3, 0, 0, 0, 0): "midr_el1", (3, 3, 4, 2, 1): "daif", (3, 3, 14, 0, 1): "cntpct_el0", (3, 3, 13, 0, 3): "tpidrro_el0",
          (3, 0, 0, 4, 0): "id_aa64pfr0_el1", (3, 0, 0, 4, 1): "id_aa64pfr1_el1", (3, 0, 0, 6, 0): "id_aa64isar0_el1", (3, 0, 0, 6, 1): "id_aa64isar1_el1", (3, 0, 0, 7, 0): "id_aa64mmfr0_el1",
          (3, 0, 0, 7, 1): "id_aa64mmfr1_el1", (3, 0, 0, 5, 0): "id_aa64dfr0_el1", (3, 3, 4, 2, 7): "tco", (3, 3, 4, 2, 6): "ssbs", (3, 3, 4, 2, 5): "dit", (3, 3, 2, 4, 0): "rndr",
          (3, 3, 2, 4, 1): "rndrrs", (3, 0, 0, 4, 4): "id_aa64zfr0_el1", (3, 0, 4, 2, 2): "currentel", (3, 0, 0, 0, 5): "mpidr_el1", (3, 3, 2, 5, 1): "gcspr_el0", (3, 3, 14, 0, 6): "cntvctss_el0", (3, 3, 10, 2, 4): "por_el0",
          (3, 0, 0, 6, 2): "id_aa64isar2_el1", (3, 0, 0, 7, 2): "id_aa64mmfr2_el1", (3, 3, 13, 0, 5): "tpidr2_el0", (3, 3, 4, 2, 2): "svcr", (3, 0, 1, 0, 0): "sctlr_el1", (3, 0, 0, 0, 6): "revidr_el1"}
HINT = {0: "nop", 1: "yield", 2: "wfe", 3: "wfi", 4: "sev", 5: "sevl", 6: "dgh", 7: "xpaclri", 8: "pacia1716", 10: "pacib1716", 12: "autia1716", 14: "autib1716", 16: "esb", 17: "psb csync", 18: "tsb csync", 20: "csdb",
        24: "paciaz", 25: "paciasp", 26: "pacibz", 27: "pacibsp", 28: "autiaz", 29: "autiasp", 30: "autibz", 31: "autibsp", 32: "bti", 34: "bti c", 36: "bti j", 38: "bti jc", 40: "chkfeat x16"}
BARRIER = {1: "oshld", 2: "oshst", 3: "osh", 5: "nshld", 6: "nshst", 7: "nsh", 9: "ishld", 10: "ishst", 11: "ish", 13: "ld", 14: "st", 15: "sy"}


def decode(data, at: int, address: int) -> Instruction:
    """The instruction at data[at:]; a word that is not known becomes ".inst"."""
    if at + 4 > len(data):
        return Instruction(address, len(data) - at, "(bad)")
    w, = struct.unpack_from("<I", data, at)
    try:
        name, ops = _read(w, address)
        return One(address, 4, name, tuple(ops))
    except (Unknown, IndexError, KeyError):
        return One(address, 4, "(bad)", (Shown(f"{w:#010x}"),))


class One(Instruction):
    __slots__ = ()

    @property
    def text(self) -> str:
        if self.name == "(bad)":
            return f".inst {', '.join(map(str, self.operands))} ; undefined"
        return f"{self.name}{' ' if self.operands else ''}{', '.join(map(str, self.operands))}"


def sweep(data, address: int = 0):
    for at in range(0, len(data) - 3, 4):
        yield decode(data, at, address + at)


def _read(w: int, pc: int) -> tuple:
    try:
        return _own(w, pc)
    except (Unknown, IndexError, KeyError):
        from . import arm64_words                                         # reva-more-04: everything the readers here do not know
        return arm64_words.read(w, pc)


def _own(w: int, pc: int) -> tuple:
    top = w >> 25 & 15
    if w < 0x10000:
        return "udf", [Number(w, True)]
    if top in (8, 9):
        return _immediate(w, pc)
    if top in (10, 11):
        return _branch(w, pc)
    if top & 5 == 4:
        return _memory(w, pc)
    if top & 7 == 5:
        return _register(w)
    if top & 7 == 7:
        return _simd(w)
    if top == 2:                                                          # rx-17: SVE
        from . import sve
        return sve.read(w, pc)
    raise Unknown


def _immediate(w: int, pc: int) -> tuple:
    wide, rd, rn, kind = w >> 31, w & 31, w >> 5 & 31, w >> 23 & 7
    if kind < 2:                                                          # adr, adrp
        value = s((w >> 5 & 0x7FFFF) << 2 | w >> 29 & 3, 21)
        return ("adrp", [r(rd, 1), Target((pc & ~0xFFF) + (value << 12) & W)]) if wide else ("adr", [r(rd, 1), Target(pc + value & W)])
    if kind == 2:                                                         # add, sub
        if w >> 22 & 3 > 1:
            raise Unknown
        imm, high, sub, flags = w >> 10 & 0xFFF, w >> 22 & 1, w >> 30 & 1, w >> 29 & 1
        tail = [Number(imm)] + ([Shown("lsl #12")] if high else [])
        if flags and rd == 31:
            return "cmp" if sub else "cmn", [r(rn, wide, True), *tail]
        if not sub and not flags and not imm and not high and 31 in (rd, rn):
            return "mov", [r(rd, wide, True), r(rn, wide, True)]
        return ("sub" if sub else "add") + ("s" if flags else ""), [r(rd, wide, not flags), r(rn, wide, True), *tail]
    if kind == 3:
        if not wide or w >> 22 & 1 or w >> 29 & 1 or w >> 14 & 3:
            raise Unknown
        return "subg" if w >> 30 & 1 else "addg", [r(rd, 1, True), r(rn, 1, True), Number((w >> 16 & 63) * 16), Number(w >> 10 & 15)]
    if kind == 4:                                                         # and, orr, eor, ands
        value, what = mask_of(w >> 22 & 1, w >> 16 & 63, w >> 10 & 63, wide), w >> 29 & 3
        if what == 3 and rd == 31:
            return "tst", [r(rn, wide), Number(value)]
        if what == 1 and rn == 31 and not _movable(value, wide):
            return "mov", [r(rd, wide, True), Number(value)]
        return ("and", "orr", "eor", "ands")[what], [r(rd, wide, what != 3), r(rn, wide), Number(value)]
    if kind == 5:                                                         # movn, movz, movk
        what, half, imm = w >> 29 & 3, w >> 21 & 3, w >> 5 & 0xFFFF
        if what == 1 or not wide and half > 1:
            raise Unknown
        if what == 3:
            return "movk", [r(rd, wide), Number(imm)] + ([Shown(f"lsl #{16 * half}")] if half else [])
        if not imm and half or what == 0 and not wide and imm == 0xFFFF:
            return ("movn", "", "movz")[what], [r(rd, wide), Number(imm)] + ([Shown(f"lsl #{16 * half}")] if half else [])
        value = imm << 16 * half
        if what == 0:
            value = ~value & (W if wide else 0xFFFFFFFF)
        return "mov", [r(rd, wide), Number(value)]
    if kind == 6:
        return _bitfield(w, wide, rd, rn)
    if w >> 29 & 3 or w >> 21 & 1 or (w >> 22 & 1) != wide:
        raise Unknown
    rm, lsb = w >> 16 & 31, w >> 10 & 63
    if not wide and lsb > 31:
        raise Unknown
    if rn == rm:
        return "ror", [r(rd, wide), r(rn, wide), Number(lsb, True)]
    return "extr", [r(rd, wide), r(rn, wide), r(rm, wide), Number(lsb, True)]


def _movable(value: int, wide: int) -> bool:
    """Can movz or movn make this number? Then the assembler would not have used orr."""
    full = W if wide else 0xFFFFFFFF
    return any(not v & ~(0xFFFF << k) for v in (value, ~value & full) for k in range(0, 64 if wide else 32, 16))


def _bitfield(w: int, wide: int, rd: int, rn: int) -> tuple:
    what, n, rot, end = w >> 29 & 3, w >> 22 & 1, w >> 16 & 63, w >> 10 & 63
    if what == 3 or n != wide or not wide and (rot > 31 or end > 31):
        raise Unknown
    d, a, last = r(rd, wide), r(rn, wide), 63 if wide else 31
    if what == 1:
        if end < rot:
            if rn == 31:
                return "bfc", [d, Number(-rot & last, True), Number(end + 1, True)]
            return "bfi", [d, a, Number(-rot & last, True), Number(end + 1, True)]
        return "bfxil", [d, a, Number(rot, True), Number(end - rot + 1, True)]
    sign = "s" if what == 0 else "u"
    if end == last and (what == 0 or rot or True) and not (what == 2 and end + 1 == rot):
        return "asr" if what == 0 else "lsr", [d, a, Number(rot, True)]
    if what == 2 and end + 1 == rot:
        return "lsl", [d, a, Number(last - end, True)]
    if not rot and end in (7, 15) and (what == 0 or not wide):
        return sign + ("xtb" if end == 7 else "xth"), [d, r(rn, 0)]
    if not rot and end == 31 and what == 0:
        return "sxtw", [d, r(rn, 0)]
    if end < rot:
        return sign + "bfiz", [d, a, Number(-rot & last, True), Number(end + 1, True)]
    return sign + "bfx", [d, a, Number(rot, True), Number(end - rot + 1, True)]


def _branch(w: int, pc: int) -> tuple:
    kind = w >> 29
    if kind in (0, 4):
        return "bl" if kind else "b", [Target(pc + 4 * s(w & 0x3FFFFFF, 26) & W)]
    if kind in (1, 5):
        wide, rt = w >> 31, w & 31
        if w >> 25 & 1:
            bit = wide << 5 | w >> 19 & 31
            return "tbnz" if w >> 24 & 1 else "tbz", [r(rt, wide), Number(bit, True), Target(pc + 4 * s(w >> 5 & 0x3FFF, 14) & W)]
        return "cbnz" if w >> 24 & 1 else "cbz", [r(rt, wide), Target(pc + 4 * s(w >> 5 & 0x7FFFF, 19) & W)]
    if kind == 2:
        if w >> 24 & 3 or w >> 4 & 1 and False:
            raise Unknown
        return ("bc." if w >> 4 & 1 else "b.") + COND[w & 15], [Target(pc + 4 * s(w >> 5 & 0x7FFFF, 19) & W)]
    if kind != 6:
        raise Unknown
    if w >> 24 == 0xD4:
        imm, what = w >> 5 & 0xFFFF, (w >> 21 & 7, w >> 2 & 7, w & 3)
        names = {(0, 0, 1): "svc", (0, 0, 2): "hvc", (0, 0, 3): "smc", (1, 0, 0): "brk", (2, 0, 0): "hlt"}
        return names[what], [Number(imm)]
    if w >> 25 == 0x6B:                                                   # br, blr, ret
        what, rn = w >> 21 & 15, w >> 5 & 31
        low = w >> 10 & 63
        if w >> 16 & 31 != 31:
            raise Unknown
        if low == 0 and not w & 31:
            if what == 2:
                return "ret", [] if rn == 30 else [r(rn, 1)]
            if what == 4 and rn == 31:
                return "eret", []
            return {0: "br", 1: "blr"}[what], [r(rn, 1)]
        if low in (2, 3):
            key = "ab"[low - 2]
            if what == 2 and rn == 31 and w & 31 == 31:
                return f"reta{key}", []
            if what in (0, 1) and w & 31 == 31:
                return f"{('br', 'blr')[what]}a{key}z", [r(rn, 1)]
            if what in (8, 9):
                return f"{('br', 'blr')[what - 8]}a{key}", [r(rn, 1), r(w & 31, 1, True)]
        raise Unknown
    if w >> 22 == 0x354:
        read, op0, op1, crn, crm, op2, rt = w >> 21 & 1, w >> 19 & 3, w >> 16 & 7, w >> 12 & 15, w >> 8 & 15, w >> 5 & 7, w & 31
        if op0 == 0 and not read:
            if op1 == 3 and crn == 2 and rt == 31:
                n = crm << 3 | op2
                if n in HINT:
                    name, _, tail = HINT[n].partition(" ")
                    return name, [Shown(tail)] if tail else []
                return "hint", [Number(n)]
            if op1 == 3 and crn == 3 and rt == 31:
                if op2 == 2:
                    return "clrex", [] if crm == 15 else [Number(crm)]
                if op2 == 4 and crm in (0, 4):
                    return "ssbb" if crm == 0 else "pssbb", []
                if op2 == 7:
                    return "sb", []
                name = {4: "dsb", 5: "dmb", 6: "isb"}[op2]
                if name == "isb":
                    return name, [] if crm == 15 else [Number(crm)]
                return name, [Shown(BARRIER[crm]) if crm in BARRIER else Number(crm)]
            raise Unknown
        if op0 == 1 and not read:
            names = {(3, 7, 4, 1): ("dc", "zva"), (3, 7, 10, 1): ("dc", "cvac"), (3, 7, 11, 1): ("dc", "cvau"), (3, 7, 14, 1): ("dc", "civac"), (3, 7, 5, 1): ("ic", "ivau"),
                     (0, 7, 6, 1): ("dc", "ivac"), (3, 7, 12, 1): ("dc", "cvap")}
            if (op1, crn, crm, op2) in names:
                name, what = names[op1, crn, crm, op2]
                return name, [Shown(what), r(rt, 1)]
            raise Unknown
        if op0 >= 2:
            reg = SYSREG.get((op0, op1, crn, crm, op2), f"s{op0}_{op1}_c{crn}_c{crm}_{op2}")
            return ("mrs", [r(rt, 1), Shown(reg)]) if read else ("msr", [Shown(reg), r(rt, 1)])
    raise Unknown


LOADS = {(0, 0): ("strb", 0, 1), (0, 1): ("ldrb", 0, 1), (0, 2): ("ldrsb", 1, 1), (0, 3): ("ldrsb", 0, 1), (1, 0): ("strh", 0, 2), (1, 1): ("ldrh", 0, 2), (1, 2): ("ldrsh", 1, 2), (1, 3): ("ldrsh", 0, 2),
         (2, 0): ("str", 0, 4), (2, 1): ("ldr", 0, 4), (2, 2): ("ldrsw", 1, 4), (3, 0): ("str", 1, 8), (3, 1): ("ldr", 1, 8)}
ATOMIC = "add clr eor set smax smin umax umin".split()


def _memory(w: int, pc: int) -> tuple:
    size, vector, rt, rn = w >> 30, w >> 26 & 1, w & 31, w >> 5 & 31
    group = w >> 28 & 3
    base = r(rn, 1, True)
    if group == 0 and vector:
        return _many(w, rn, base)
    if group == 0:
        return _alone(w, size, rt, rn, base)
    if group == 1:
        if w >> 24 & 1:
            return _rcpc(w, size, rt, rn, base)
        target = Target(pc + 4 * s(w >> 5 & 0x7FFFF, 19) & W)              # ldr from a place near the code
        if vector:
            return "ldr", [f"{'sdq'[size]}{rt}", target]
        if size == 3:
            return "prfm", [Shown(_hint(rt)), target]
        return ("ldrsw", [r(rt, 1), target]) if size == 2 else ("ldr", [r(rt, size), target])
    if group == 2:                                                        # two registers at once
        mode, load, imm, rt2 = w >> 23 & 3, w >> 22 & 1, s(w >> 15 & 127, 7), w >> 10 & 31
        name = ("stnp", "ldnp") if mode == 0 else ("stp", "ldp")
        if vector:
            if size == 3:
                raise Unknown
            a, b, step = f"{'sdq'[size]}{rt}", f"{'sdq'[size]}{rt2}", 4 << size
        elif size == 1:
            if not load or not mode:
                raise Unknown
            a, b, step, name = r(rt, 1), r(rt2, 1), 4, ("", "ldpsw")
        elif size == 3:
            raise Unknown
        else:
            a, b, step = r(rt, size >> 1), r(rt2, size >> 1), 8 if size else 4
        return name[load], [a, b, Place(base, imm * step, ("", "post", "", "pre")[mode], size=step)]
    opc = w >> 22 & 3
    if vector:
        scale = size | (opc >> 1) << 2
        if scale > 4:
            raise Unknown
        name, reg, step = ("str", "ldr")[opc & 1], f"{'bhsdq'[scale]}{rt}", 1 << scale
    elif w >> 24 & 1 == 0 and w >> 21 & 1 and w >> 10 & 3 == 0:
        return _atomic(w, size, rt, rn, base)
    elif size == 3 and opc == 2:
        name, reg, step = "prfm", Shown(_hint(rt)), 8
    else:
        name, wide, step = LOADS[size, opc]
        reg = r(rt, wide)
    if w >> 24 & 1:
        return name, [reg, Place(base, (w >> 10 & 0xFFF) * step, size=step)]
    if w >> 21 & 1:
        kind = w >> 10 & 3
        if kind == 2:
            how, scaled = w >> 13 & 7, w >> 12 & 1
            if not how & 2:
                raise Unknown
            index = r(w >> 16 & 31, how & 1)
            if name == "prfm" and rt >> 3 == 3:                            # a whole range is announced
                hint = (w >> 15 & 1) << 5 | (w >> 13 & 1) << 4 | scaled << 3 | rt & 7
                return "rprfm", [Shown({0: "pldkeep", 1: "pstkeep", 4: "pldstrm", 5: "pststrm"}.get(hint, f"#{hint}")), r(w >> 16 & 31, 1), Place(base, size=8)]
            amount = step.bit_length() - 1 if scaled else None
            return name, [reg, Place(base, index=index, how="lsl" if how == 3 and scaled else "" if how == 3 else EXTEND[how], amount=amount, size=step)]
        if kind & 1 and size == 3 and not vector:
            imm = s((w >> 22 & 1) << 9 | w >> 12 & 0x1FF, 10) * 8
            return "ldraa" if not w >> 23 & 1 else "ldrab", [reg if False else r(rt, 1), Place(base, imm, "pre" if kind == 3 else "", size=8)]
        raise Unknown
    imm, mode = s(w >> 12 & 0x1FF, 9), w >> 10 & 3
    if mode == 0:
        name = "prfum" if name == "prfm" else name.replace("ldr", "ldur").replace("str", "stur")
    elif mode == 2:
        if vector or name == "prfm":
            raise Unknown
        name = name.replace("ldr", "ldtr").replace("str", "sttr")
    elif name == "prfm":
        raise Unknown
    return name, [reg, Place(base, imm, ("", "post", "", "pre")[mode], size=step)]


def _hint(n: int) -> str:
    kind, level, policy = n >> 3, n >> 1 & 3, n & 1
    return f"{('pld', 'pli', 'pst')[kind]}{('l1', 'l2', 'l3', 'slc')[level]}{('keep', 'strm')[policy]}" if kind < 3 else "ir" if n == 24 else f"#{n:#04x}"


def _tagged(w, rt, rn, base):
    """Memory with coloured tags (MTE)."""
    what, mode, imm = w >> 22 & 3, w >> 10 & 3, s(w >> 12 & 0x1FF, 9) * 16
    if not mode:
        if what == 1:
            return "ldg", [r(rt, 1), Place(base, imm, size=16)]
        if imm:
            raise Unknown
        return ("stzgm", "", "stgm", "ldgm")[what], [r(rt, 1), Place(base, size=16)]
    return ("stg", "stzg", "st2g", "stz2g")[what], [r(rt, 1, True), Place(base, imm, ("", "post", "", "pre")[mode], size=16)]


def _rcpc(w, size, rt, rn, base):
    if size == 3 and w >> 21 & 1 and not w >> 26 & 1:
        return _tagged(w, rt, rn, base)
    if w >> 21 & 1 or w >> 10 & 3 or w >> 26 & 1:
        raise Unknown
    opc = w >> 22 & 3
    name, wide, step = LOADS[size, opc]
    name = name.replace("ldr", "ldapur").replace("str", "stlur")
    return name, [r(rt, wide), Place(base, s(w >> 12 & 0x1FF, 9), size=step)]


def _atomic(w, size, rt, rn, base):
    order, what, rs, wide = w >> 22 & 3, w >> 12 & 15, w >> 16 & 31, size == 3
    tail = ("", "l", "a", "al")[order] + ("b", "h", "", "")[size]
    place = Place(base, size=1 << size)
    if what == 8:
        return "swp" + tail, [r(rs, wide), r(rt, wide), place]
    if what == 12 and order == 2 and rs == 31:
        return "ldapr" + ("b", "h", "", "")[size], [r(rt, wide), place]
    if what > 7:
        raise Unknown
    if rt == 31 and order < 2:
        return "st" + ATOMIC[what] + tail, [r(rs, wide), place]
    return "ld" + ATOMIC[what] + tail, [r(rs, wide), r(rt, wide), place]


def _alone(w, size, rt, rn, base):
    """Loads and stores that only one processor core may do at a time."""
    load, pair, rs, first, rt2 = w >> 22 & 1, w >> 21 & 1, w >> 16 & 31, w >> 15 & 1, w >> 10 & 31
    wide, tail, place = size == 3, ("b", "h", "", "")[size], Place(base, size=1 << size)
    if w >> 24 & 1 or w >> 23 & 1 and rt2 != 31:
        raise Unknown
    if not w >> 23 & 1:
        if pair:
            if size < 2:                                                  # casp
                if rt2 != 31 or rs & 1 or rt & 1:
                    raise Unknown
                tail = ("", "a")[load] + ("", "l")[first]
                return "casp" + tail, [r(rs, size), r(rs + 1, size), r(rt, size), r(rt + 1, size), place]
            if load:
                return "ldaxp" if first else "ldxp", [r(rt, wide), r(rt2, wide), place]
            return "stlxp" if first else "stxp", [r(rs, 0), r(rt, wide), r(rt2, wide), place]
        if load:
            return ("ldaxr" if first else "ldxr") + tail, [r(rt, wide), place]
        return ("stlxr" if first else "stxr") + tail, [r(rs, 0), r(rt, wide), place]
    if pair:
        return "cas" + ("", "a")[load] + ("", "l")[first] + tail, [r(rs, wide), r(rt, wide), place]
    if load:
        return ("ldar" if first else "ldlar") + tail, [r(rt, wide), place]
    return ("stlr" if first else "stllr") + tail, [r(rt, wide), place]


KINDS = ("8b", "16b", "4h", "8h", "2s", "4s", "1d", "2d")


def _many(w, rn, base):
    """ld1 to ld4 and st1 to st4: whole vectors, or one element of each."""
    q, post, load, rm, rt = w >> 30 & 1, w >> 23 & 1, w >> 22 & 1, w >> 16 & 31, w & 31
    if w >> 31 or not post and rm:
        raise Unknown
    if not w >> 24 & 1:
        what, size = w >> 12 & 15, w >> 10 & 3
        if w >> 21 & 1:
            raise Unknown
        n, each = {0: (4, 4), 2: (4, 1), 4: (3, 3), 6: (3, 1), 7: (1, 1), 8: (2, 2), 10: (2, 1)}[what]
        kind, total = KINDS[size << 1 | q], n * (16 if q else 8)
        if kind == "1d" and each > 1:
            raise Unknown
        regs, name = _list([f"v{(rt + i) % 32}.{kind}" for i in range(n)]), f"{'ld' if load else 'st'}{each}"
    else:
        what, flag, size, two = w >> 13 & 7, w >> 12 & 1, w >> 10 & 3, w >> 21 & 1
        n = ((what & 1) << 1 | two) + 1
        name = f"{'ld' if load else 'st'}{n}"
        if what >> 1 == 3:
            if not load or flag:
                raise Unknown
            kind, total, name = KINDS[size << 1 | q], n << size, name + "r"
            regs = _list([f"v{(rt + i) % 32}.{kind}" for i in range(n)])
        else:
            scale = what >> 1
            spot = q << 3 | flag << 2 | size
            if scale == 2 and size == 1:
                scale, spot = 3, q
                if flag:
                    raise Unknown
            elif scale:
                if size & (1 << scale) - 1:
                    raise Unknown
                spot >>= scale
            regs, total = _list([f"v{(rt + i) % 32}.{'bhsd'[scale]}" for i in range(n)]) + f"[{spot}]", n << scale
    if post:
        return name, [Shown(regs), Place(base, total, "post", index=None if rm == 31 else r(rm, 1), size=total)]
    return name, [Shown(regs), Place(base, size=total)]


def _list(regs: list) -> str:
    return "{" + (f"{regs[0]}-{regs[-1]}" if len(regs) > 1 else regs[0]) + "}"


def _register(w: int) -> tuple:
    wide, rd, rn, rm = w >> 31, w & 31, w >> 5 & 31, w >> 16 & 31
    d, a, b = r(rd, wide), r(rn, wide), r(rm, wide)
    if not w >> 28 & 1:
        amount, how = w >> 10 & 63, w >> 22 & 3
        if not w >> 24 & 1:                                               # logical
            if not wide and amount > 31:
                raise Unknown
            what, neg = w >> 29 & 3, w >> 21 & 1
            tail = [Shown(f"{SHIFT[how]} #{amount}")] if amount or how else []
            if what == 1 and rn == 31:
                if neg:
                    return "mvn", [d, b, *tail]
                if not tail:
                    return "mov", [d, b]
            if what == 3 and rd == 31 and not neg:
                return "tst", [a, b, *tail]
            return (("and", "orr", "eor", "ands"), ("bic", "orn", "eon", "bics"))[neg][what], [d, a, b, *tail]
        sub, flags = w >> 30 & 1, w >> 29 & 1
        name = ("sub" if sub else "add") + ("s" if flags else "")
        if w >> 21 & 1:                                                   # with a smaller register made longer
            if how or amount & 7 > 4:
                raise Unknown
            kind, amount = w >> 13 & 7, amount & 7
            b = r(rm, wide and kind & 3 == 3)
            word = EXTEND[kind]
            if kind == (3 if wide else 2) and (rn == 31 or rd == 31 and not flags):
                word = "lsl" if amount else ""
            tail = [Shown(word + (f" #{amount}" if amount else ""))] if word else []
            if flags and rd == 31:
                return "cmp" if sub else "cmn", [r(rn, wide, True), b, *tail]
            return name, [r(rd, wide, not flags), r(rn, wide, True), b, *tail]
        if how == 3 or not wide and amount > 31:
            raise Unknown
        tail = [Shown(f"{SHIFT[how]} #{amount}")] if amount or how else []
        if flags and rd == 31:
            return "cmp" if sub else "cmn", [a, b, *tail]
        if sub and rn == 31:
            return "negs" if flags else "neg", [d, b, *tail]
        return name, [d, a, b, *tail]
    if w >> 24 & 1:                                                       # three sources
        what, neg, ra = w >> 21 & 7, w >> 15 & 1, w >> 10 & 31
        if w >> 29 & 3:
            raise Unknown
        if what == 0:
            if ra == 31:
                return "mneg" if neg else "mul", [d, a, b]
            return "msub" if neg else "madd", [d, a, b, r(ra, wide)]
        if not wide:
            raise Unknown
        if what in (2, 6):
            if neg:
                raise Unknown
            return ("smulh" if what == 2 else "umulh"), [d, a, b]
        if what not in (1, 5):
            raise Unknown
        sign = "s" if what == 1 else "u"
        if ra == 31:
            return sign + ("mnegl" if neg else "mull"), [d, r(rn, 0), r(rm, 0)]
        return sign + ("msubl" if neg else "maddl"), [d, r(rn, 0), r(rm, 0), r(ra, 1)]
    kind, flags, sub = w >> 21 & 7, w >> 29 & 1, w >> 30 & 1
    if kind == 0:
        if w >> 10 & 63:
            raise Unknown
        name = ("sbc" if sub else "adc") + ("s" if flags else "")
        if sub and rn == 31:
            return "ngc" + ("s" if flags else ""), [d, b]
        return name, [d, a, b]
    if kind == 2:
        if not flags or w >> 10 & 1 or w >> 4 & 1:
            raise Unknown
        b = Number(rm) if w >> 11 & 1 else b
        return "ccmp" if sub else "ccmn", [a, b, Number(w & 15), Shown(COND[w >> 12 & 15])]
    if kind == 4:
        inc, cond = w >> 10 & 3, w >> 12 & 15
        if flags or inc > 1:
            raise Unknown
        if rn == rm and cond < 14 and (inc or sub):
            other = COND[cond ^ 1]
            if rn == 31:
                return "csetm" if sub else "cset", [d, Shown(other)]
            return {(0, 1): "cinc", (1, 0): "cinv", (1, 1): "cneg"}[sub, inc], [d, a, Shown(other)]
        return {(0, 0): "csel", (0, 1): "csinc", (1, 0): "csinv", (1, 1): "csneg"}[sub, inc], [d, a, b, Shown(COND[cond])]
    if kind == 6 and flags and wide and not sub and not w >> 10 & 63:
        return ("cmpp", [r(rn, 1, True), r(rm, 1, True)]) if rd == 31 else ("subps", [d, r(rn, 1, True), r(rm, 1, True)])
    if kind != 6 or flags:
        raise Unknown
    what = w >> 10 & 63
    if sub:                                                               # one source
        if rm == 0:
            names = {0: "rbit", 1: "rev16", 2: "rev32" if wide else "rev", 3: "rev", 4: "clz", 5: "cls", 6: "ctz", 7: "cnt", 8: "abs"}
            if what == 3 and not wide:
                raise Unknown
            return names[what], [d, a]
        if rm == 1 and wide:
            base = r(rn, 1, True)
            names = "pacia pacib pacda pacdb autia autib autda autdb".split()
            if what < 8:
                return names[what], [d, base]
            if what < 16 and rn == 31:
                return names[what - 8][:4] + "z" + names[what - 8][4:], [d]
            if what in (16, 17) and rn == 31:
                return ("xpaci", "xpacd")[what - 16], [d]
        raise Unknown
    if wide and what == 0:
        return "subp", [d, r(rn, 1, True), r(rm, 1, True)]
    if wide and what == 4:
        return "irg", [r(rd, 1, True), r(rn, 1, True)] + ([] if rm == 31 else [b])
    if wide and what == 5:
        return "gmi", [d, r(rn, 1, True), b]
    if what in (2, 3):
        return ("udiv", "sdiv")[what - 2], [d, a, b]
    if 8 <= what < 12:
        return SHIFT[what - 8], [d, a, b]
    if 16 <= what < 24:
        long = what & 3 == 3
        if long != bool(wide):
            raise Unknown
        return f"crc32{'c' if what & 4 else ''}{'bhwx'[what & 3]}", [r(rd, 0), r(rn, 0), r(rm, long)]
    if what == 12 and wide:
        return "pacga", [d, a, r(rm, 1, True)]
    raise Unknown


# ---------------------------------------------------------------------------------------------- numbers with a point, and vectors

THREE = {}                                                                # (u, opcode): (name, sizes allowed)
for _line in """0 0 shadd 012|1 0 uhadd 012|0 1 sqadd 0123|1 1 uqadd 0123|0 2 srhadd 012|1 2 urhadd 012|0 4 shsub 012|1 4 uhsub 012|0 5 sqsub 0123|1 5 uqsub 0123|0 6 cmgt 0123|1 6 cmhi 0123
0 7 cmge 0123|1 7 cmhs 0123|0 8 sshl 0123|1 8 ushl 0123|0 9 sqshl 0123|1 9 uqshl 0123|0 10 srshl 0123|1 10 urshl 0123|0 11 sqrshl 0123|1 11 uqrshl 0123|0 12 smax 012|1 12 umax 012|0 13 smin 012|1 13 umin 012
0 14 sabd 012|1 14 uabd 012|0 15 saba 012|1 15 uaba 012|0 16 add 0123|1 16 sub 0123|0 17 cmtst 0123|1 17 cmeq 0123|0 18 mla 012|1 18 mls 012|0 19 mul 012|1 19 pmul 0|0 20 smaxp 012|1 20 umaxp 012
0 21 sminp 012|1 21 uminp 012|0 22 sqdmulh 12|1 22 sqrdmulh 12|0 23 addp 0123""".replace("\n", "|").split("|"):
    _u, _o, _n, _s = _line.split()
    THREE[int(_u), int(_o)] = _n, _s
FLOAT3 = {(0, 0, 24): "fmaxnm", (0, 0, 25): "fmla", (0, 0, 26): "fadd", (0, 0, 27): "fmulx", (0, 0, 28): "fcmeq", (0, 0, 30): "fmax", (0, 0, 31): "frecps", (0, 1, 24): "fminnm", (0, 1, 25): "fmls",
          (0, 1, 26): "fsub", (0, 1, 30): "fmin", (0, 1, 31): "frsqrts", (1, 0, 24): "fmaxnmp", (1, 0, 26): "faddp", (1, 0, 27): "fmul", (1, 0, 28): "fcmge", (1, 0, 29): "facge", (1, 0, 30): "fmaxp",
          (1, 0, 31): "fdiv", (1, 1, 24): "fminnmp", (1, 1, 26): "fabd", (1, 1, 28): "fcmgt", (1, 1, 29): "facgt", (1, 1, 30): "fminp"}
WIDER = {(0, 0): "saddl", (1, 0): "uaddl", (0, 1): "saddw", (1, 1): "uaddw", (0, 2): "ssubl", (1, 2): "usubl", (0, 3): "ssubw", (1, 3): "usubw", (0, 4): "addhn", (1, 4): "raddhn", (0, 5): "sabal", (1, 5): "uabal",
         (0, 6): "subhn", (1, 6): "rsubhn", (0, 7): "sabdl", (1, 7): "uabdl", (0, 8): "smlal", (1, 8): "umlal", (0, 9): "sqdmlal", (0, 10): "smlsl", (1, 10): "umlsl", (0, 11): "sqdmlsl", (0, 12): "smull",
         (1, 12): "umull", (0, 13): "sqdmull", (0, 14): "pmull"}


def _simd(w: int) -> tuple:
    try:
        name, ops = _older(w)
        if name in ("srshl", "urshl") and str(ops[0])[0] in "bhs" or name in ("urecpe", "ursqrte") and str(ops[0])[-1] == "d":       # sizes no processor has
            raise Unknown
        return name, ops
    except (Unknown, KeyError, IndexError):
        from . import neon_last
        return neon_last.simd(w)


def _older(w: int) -> tuple:
    if w >> 28 & 1:
        if w >> 30 & 1 or w >> 31 and not w >> 30 & 1 or w >> 29 == 0:
            if not w >> 30 & 1:
                return _scalar_float(w)
            return _one_lane(w)
        return _one_lane(w) if w >> 30 & 1 else _scalar_float(w)
    if w >> 31:
        return _crypto3(w)
    return _vector(w)


def _f(size: int, n: int) -> str:
    return f"{'sd?h'[size]}{n}"


def _scalar_float(w: int) -> tuple:
    size, rd, rn, rm, wide = w >> 22 & 3, w & 31, w >> 5 & 31, w >> 16 & 31, w >> 31
    if w >> 29 & 3 or size == 2 and not (w >> 10 & 0x7FF in (0x5C0,) or True):
        raise Unknown
    if w >> 24 & 1:
        if wide or size == 2:
            raise Unknown
        name = (("fmadd", "fmsub"), ("fnmadd", "fnmsub"))[w >> 21 & 1][w >> 15 & 1]
        return name, [_f(size, rd), _f(size, rn), _f(size, rm), _f(size, w >> 10 & 31)]
    if not w >> 21 & 1:                                                   # with a fixed point
        mode, what, scale = w >> 19 & 3, w >> 16 & 7, 64 - (w >> 10 & 63)
        if size == 2 or not wide and scale > 32:
            raise Unknown
        if (mode, what) in ((0, 2), (0, 3)):
            return ("scvtf", "ucvtf")[what - 2], [_f(size, rd), r(rn, wide), Number(scale, True)]
        if (mode, what) in ((3, 0), (3, 1)):
            return ("fcvtzs", "fcvtzu")[what], [r(rd, wide), _f(size, rn), Number(scale, True)]
        raise Unknown
    if not w >> 10 & 63:
        mode, what = w >> 19 & 3, w >> 16 & 7
        if size == 2:
            if wide and mode == 1 and what == 6:
                return "fmov", [r(rd, 1), Shown(f"v{rn}.d[1]")]
            if wide and mode == 1 and what == 7:
                return "fmov", [Shown(f"v{rd}.d[1]"), r(rn, 1)]
            raise Unknown
        if what in (6, 7) and mode == 0:
            if (size, wide) not in ((0, 0), (1, 1), (3, 0), (3, 1)):
                raise Unknown
            return "fmov", [r(rd, wide), _f(size, rn)] if what == 6 else [_f(size, rd), r(rn, wide)]
        if what in (2, 3) and mode == 0:
            return ("scvtf", "ucvtf")[what - 2], [_f(size, rd), r(rn, wide)]
        if what == 6 and mode == 3 and size == 1 and not wide:
            return "fjcvtzs", [r(rd, 0), _f(1, rn)]
        if what in (0, 1) or what in (4, 5) and mode == 0:
            return f"fcvt{'a' if what > 3 else 'npmz'[mode]}{'su'[what & 1]}", [r(rd, wide), _f(size, rn)]
        raise Unknown
    if wide or size == 2 and w >> 10 & 0x1F != 16:
        raise Unknown
    low = w >> 10 & 3
    if low == 0:
        if w >> 12 & 1:
            if w >> 5 & 31:
                raise Unknown
            return "fmov", [_f(size, rd), Shown(_float_text(w >> 13 & 255))]
        if w >> 13 & 1:
            if w >> 14 & 3 or w & 7:
                raise Unknown
            zero = w >> 3 & 1
            if zero and rm:
                raise Unknown
            return "fcmpe" if w >> 4 & 1 else "fcmp", [_f(size, rn), Shown("#0.0") if zero else _f(size, rm)]
        if w >> 14 & 1:
            what = w >> 15 & 63
            if what in (4, 5, 7):
                to = {4: 0, 5: 1, 7: 3}[what]
                if to == size or size == 2:
                    raise Unknown
                return "fcvt", [_f(to, rd), _f(size, rn)]
            names = {0: "fmov", 1: "fabs", 2: "fneg", 3: "fsqrt", 8: "frintn", 9: "frintp", 10: "frintm", 11: "frintz", 12: "frinta", 14: "frintx", 15: "frinti",
                     16: "frint32z", 17: "frint32x", 18: "frint64z", 19: "frint64x"}
            if size == 2 or size == 3 and what > 15:
                raise Unknown
            return names[what], [_f(size, rd), _f(size, rn)]
        raise Unknown
    if low == 1:
        return "fccmpe" if w >> 4 & 1 else "fccmp", [_f(size, rn), _f(size, rm), Number(w & 15), Shown(COND[w >> 12 & 15])]
    if low == 2:
        return "fmul fdiv fadd fsub fmax fmin fmaxnm fminnm fnmul".split()[w >> 12 & 15], [_f(size, rd), _f(size, rn), _f(size, rm)]
    return "fcsel", [_f(size, rd), _f(size, rn), _f(size, rm), Shown(COND[w >> 12 & 15])]


def _v(n: int, kind: str) -> Shown:
    return Shown(f"v{n}.{kind}")


def _element(w: int) -> tuple:
    """Size and place of one element, from the five bits that hold both."""
    imm = w >> 16 & 31
    size = next((i for i in range(4) if imm >> i & 1), None)
    if size is None:
        raise Unknown
    return size, imm >> size + 1


def _vector(w: int) -> tuple:
    q, u, size, rd, rn, rm = w >> 30 & 1, w >> 29 & 1, w >> 22 & 3, w & 31, w >> 5 & 31, w >> 16 & 31
    kind = KINDS[size << 1 | q]
    if w >> 24 & 1:
        if not w >> 10 & 1:
            return _by_element(w, q, u, size, rd, rn, False)
        if w >> 23 & 1:
            raise Unknown
        if not w >> 19 & 15:
            return _fixed(w, q, u, rd)
        return _shifts(w, q, u, rd, rn, False)
    if w >> 21 & 1:
        low = w >> 10 & 3
        if low & 1:                                                       # three of the same kind
            what = w >> 11 & 31
            if what == 3:
                name = (("and", "bic", "orr", "orn"), ("eor", "bsl", "bit", "bif"))[u][size]
                k = "16b" if q else "8b"
                if name == "orr" and rn == rm:
                    return "mov", [_v(rd, k), _v(rn, k)]
                return name, [_v(rd, k), _v(rn, k), _v(rm, k)]
            if what > 23:
                wide = size & 1
                if wide and not q:
                    raise Unknown
                k = ("2s", "4s", "", "2d")[wide << 1 | q]
                if (u, size >> 1, what) in ((0, 0, 29), (0, 1, 29)):      # fmlal, fmlsl
                    raise Unknown
                return FLOAT3[u, size >> 1, what], [_v(rd, k), _v(rn, k), _v(rm, k)]
            name, sizes = THREE[u, what]
            if str(size) not in sizes or kind == "1d":
                raise Unknown
            return name, [_v(rd, kind), _v(rn, kind), _v(rm, kind)]
        if low == 0:                                                      # results twice as long
            what = w >> 12 & 15
            name = WIDER[u, what] + ("2" if q else "")
            if name.startswith("pmull"):
                if size not in (0, 3):
                    raise Unknown
                return name, [_v(rd, "1q" if size else "8h"), _v(rn, kind), _v(rm, kind)]
            if size == 3 or name.startswith("sqd") and not size:
                raise Unknown
            long = KINDS[size + 1 << 1 | 1]
            if what in (4, 6):
                return name, [_v(rd, kind), _v(rn, long), _v(rm, long)]
            return name, [_v(rd, long), _v(rn, long if what in (1, 3) else kind), _v(rm, kind)]
        if w >> 17 & 15 == 0:
            return _two(w, q, u, size, rd, rn, False)
        if w >> 17 & 15 == 8:
            return _across(w, q, u, size, rd, rn)
        if w >> 17 & 15 == 4 and size == 0 and q and not u:
            return {4: "aese", 5: "aesd", 6: "aesmc", 7: "aesimc"}[w >> 12 & 31], [_v(rd, "16b"), _v(rn, "16b")]
        raise Unknown
    if w >> 10 & 1 and not w >> 15 & 1 and not size:                      # copies of one element
        size, spot = _element(w)
        if u:
            if not q:
                raise Unknown
            return "mov", [Shown(f"v{rd}.{'bhsd'[size]}[{spot}]"), Shown(f"v{rn}.{'bhsd'[size]}[{(w >> 11 & 15) >> size}]")]
        what = w >> 11 & 15
        if what < 2:
            k = KINDS[size << 1 | q]
            if k == "1d":
                raise Unknown
            return "dup", [_v(rd, k), r(rn, size == 3) if what else Shown(f"v{rn}.{'bhsd'[size]}[{spot}]")]
        if what == 3:
            if not q:
                raise Unknown
            return "mov", [Shown(f"v{rd}.{'bhsd'[size]}[{spot}]"), r(rn, size == 3)]
        if what == 5 and size < 2 + q:
            return "smov", [r(rd, q), Shown(f"v{rn}.{'bhsd'[size]}[{spot}]")]
        if what == 7 and (q == (size == 3)):
            return "mov" if size > 1 else "umov", [r(rd, q), Shown(f"v{rn}.{'bhsd'[size]}[{spot}]")]
        raise Unknown
    if w >> 15 & 1 and w >> 10 & 1:                                       # dot products, complex numbers
        what = w >> 11 & 15
        if what == 2 and size == 2:
            return ("udot" if u else "sdot"), [_v(rd, "4s" if q else "2s"), _v(rn, "16b" if q else "8b"), _v(rm, "16b" if q else "8b")]
        if what in (0, 1) and u and size in (1, 2) and not w >> 21 & 1:
            return ("sqrdmlah", "sqrdmlsh")[what], [_v(rd, kind), _v(rn, kind), _v(rm, kind)]
        raise Unknown
    if not w >> 10 & 3 and not u and not w >> 15 & 1:
        if not size:                                                      # tbl, tbx
            n = (w >> 13 & 3) + 1
            k = "16b" if q else "8b"
            return "tbx" if w >> 12 & 1 else "tbl", [_v(rd, k), Shown(_list([f"v{(rn + i) % 32}.16b" for i in range(n)])), _v(rm, k)]
        raise Unknown
    if w >> 10 & 3 == 2 and not u and not w >> 15 & 1:
        name = {1: "uzp1", 2: "trn1", 3: "zip1", 5: "uzp2", 6: "trn2", 7: "zip2"}[w >> 12 & 7]
        if kind == "1d":
            raise Unknown
        return name, [_v(rd, kind), _v(rn, kind), _v(rm, kind)]
    if not w >> 10 & 1 and u and not size and not w >> 15 & 1:
        place = w >> 11 & 15
        if not q and place > 7:
            raise Unknown
        k = "16b" if q else "8b"
        return "ext", [_v(rd, k), _v(rn, k), _v(rm, k), Number(place, True)]
    raise Unknown


TWO = {(0, 0): "rev64", (1, 0): "rev32", (0, 1): "rev16", (0, 2): "saddlp", (1, 2): "uaddlp", (0, 3): "suqadd", (1, 3): "usqadd", (0, 4): "cls", (1, 4): "clz", (0, 5): "cnt", (0, 6): "sadalp", (1, 6): "uadalp",
       (0, 7): "sqabs", (1, 7): "sqneg", (0, 8): "cmgt", (1, 8): "cmge", (0, 9): "cmeq", (1, 9): "cmle", (0, 10): "cmlt", (0, 11): "abs", (1, 11): "neg"}
TWO_FLOAT = {(0, 1, 12): "fcmgt", (1, 1, 12): "fcmge", (0, 1, 13): "fcmeq", (1, 1, 13): "fcmle", (0, 1, 14): "fcmlt", (0, 1, 15): "fabs", (1, 1, 15): "fneg", (0, 0, 24): "frintn", (0, 0, 25): "frintm", (0, 1, 24): "frintp",
             (0, 1, 25): "frintz", (1, 0, 24): "frinta", (1, 0, 25): "frintx", (1, 1, 25): "frinti", (0, 0, 26): "fcvtns", (0, 0, 27): "fcvtms", (0, 0, 28): "fcvtas", (0, 0, 29): "scvtf", (1, 0, 26): "fcvtnu",
             (1, 0, 27): "fcvtmu", (1, 0, 28): "fcvtau", (1, 0, 29): "ucvtf", (0, 1, 26): "fcvtps", (0, 1, 27): "fcvtzs", (1, 1, 26): "fcvtpu", (1, 1, 27): "fcvtzu", (0, 1, 28): "urecpe", (1, 1, 28): "ursqrte",
             (0, 1, 29): "frecpe", (1, 1, 29): "frsqrte", (1, 1, 31): "fsqrt"}


def _two(w, q, u, size, rd, rn, scalar):
    what = w >> 12 & 31
    kind = KINDS[size << 1 | q]

    def reg(n, k):
        return Shown(f"{'bhsd'[('8b', '4h', '2s', '1d').index(k) if k in ('8b', '4h', '2s', '1d') else KINDS.index(k) >> 1]}{n}") if scalar else _v(n, k)
    if what == 5 and u:
        if size > 1 or scalar:
            raise Unknown
        k = "16b" if q else "8b"
        return ("mvn", "rbit")[size], [_v(rd, k), _v(rn, k)]
    if what in (18, 20):                                                  # results half as long
        name = {(0, 18): "xtn", (1, 18): "sqxtun", (0, 20): "sqxtn", (1, 20): "uqxtn"}[u, what]
        if size == 3 or scalar and name == "xtn":
            raise Unknown
        return name + ("2" if q and not scalar else ""), [reg(rd, kind), reg(rn, KINDS[size + 1 << 1 | 1])]
    if what == 19 and u and not scalar:
        if size == 3:
            raise Unknown
        return "shll" + ("2" if q else ""), [_v(rd, KINDS[size + 1 << 1 | 1]), _v(rn, kind), Number(8 << size, True)]
    if what in (22, 23) and not size >> 1:
        long, short = ("2d", "4s")[not size & 1], (("4h", "8h"), ("2s", "4s"))[size & 1][q]
        if what == 22:
            if u:
                if not size & 1:
                    raise Unknown
                return "fcvtxn" + ("2" if q and not scalar else ""), [reg(rd, short), reg(rn, long)]
            if scalar:
                raise Unknown
            return "fcvtn" + ("2" if q else ""), [_v(rd, short), _v(rn, long)]
        if u or scalar:
            raise Unknown
        return "fcvtl" + ("2" if q else ""), [_v(rd, long), _v(rn, short)]
    if what > 11:
        name = TWO_FLOAT[u, size >> 1, what]
        k = ("2s", "4s", "1d", "2d")[(size & 1) << 1 | q]
        if k == "1d" and not scalar or scalar and name[:5] in ("frint", "fabs", "fneg", "fsqrt", "ursqr", "urecp"):
            raise Unknown
        if what == 31 and scalar:
            raise Unknown
        zero = [Shown("#0.0")] if 12 <= what <= 14 else []
        return name, [reg(rd, k), reg(rn, k), *zero]
    name = TWO[u, what]
    if kind == "1d" and not scalar:
        raise Unknown
    if what in (2, 6):
        if size == 3 or scalar:
            raise Unknown
        return name, [_v(rd, KINDS[(size << 1 | q) + 2 - (0 if True else 0)] if False else ("4h", "8h", "2s", "4s", "1d", "2d")[size << 1 | q]), _v(rn, kind)]
    if what < 2 and size >= (3, 2, 1)[0 if (u, what) == (0, 0) else 1 if u else 2] or what == 4 and size == 3 or what == 5 and size:
        raise Unknown
    if scalar and (what < 3 or what in (4, 5) or what > 7 and size != 3):
        raise Unknown
    zero = [Number(0, True)] if 8 <= what <= 10 else []
    return name, [reg(rd, kind), reg(rn, kind), *zero]


def _across(w, q, u, size, rd, rn):
    what = w >> 12 & 31
    if what in (12, 15):
        if not u or not q or size & 1:
            raise Unknown
        return {(0, 12): "fmaxnmv", (1, 12): "fminnmv", (0, 15): "fmaxv", (1, 15): "fminv"}[size >> 1, what], [Shown(f"s{rd}"), _v(rn, "4s")]
    kind = KINDS[size << 1 | q]
    if size == 3 or kind == "2s":
        raise Unknown
    if what == 3:
        return ("uaddlv" if u else "saddlv"), [Shown(f"{'hsd'[size]}{rd}"), _v(rn, kind)]
    return {(0, 10): "smaxv", (1, 10): "umaxv", (0, 26): "sminv", (1, 26): "uminv", (0, 27): "addv"}[u, what], [Shown(f"{'bhs'[size]}{rd}"), _v(rn, kind)]


def _fixed(w, q, u, rd):
    """Vectors filled with a number that stands in the instruction."""
    mode, imm = w >> 12 & 15, (w >> 16 & 7) << 5 | w >> 5 & 31
    if w >> 11 & 1:
        raise Unknown
    if mode == 15:
        if u and not q:
            raise Unknown
        return "fmov", [_v(rd, "2d" if u else "4s" if q else "2s"), Shown(_float_text(imm))]
    if mode == 14:
        if u:
            value = sum(0xFF << 8 * i for i in range(8) if imm >> i & 1)
            return "movi", [_v(rd, "2d") if q else Shown(f"d{rd}"), Number(value)]
        return "movi", [_v(rd, "16b" if q else "8b"), Number(imm)]
    if mode >> 2 == 3:
        return ("mvni" if u else "movi"), [_v(rd, "4s" if q else "2s"), Number(imm), Shown(f"msl #{16 if mode & 1 else 8}")]
    half = mode >> 3
    shift = (mode >> 1 & (1 if half else 3)) * 8
    name = ("bic" if u else "orr") if mode & 1 else ("mvni" if u else "movi")
    kind = ("4h", "8h")[q] if half else ("2s", "4s")[q]
    return name, [_v(rd, kind), Number(imm)] + ([Shown(f"lsl #{shift}")] if shift else [])


SHIFTS = {(0, 0): "sshr", (1, 0): "ushr", (0, 2): "ssra", (1, 2): "usra", (0, 4): "srshr", (1, 4): "urshr", (0, 6): "srsra", (1, 6): "ursra", (1, 8): "sri", (0, 10): "shl", (1, 10): "sli", (1, 12): "sqshlu", (0, 14): "sqshl",
          (1, 14): "uqshl"}
NARROW = {(0, 16): "shrn", (0, 17): "rshrn", (1, 16): "sqshrun", (1, 17): "sqrshrun", (0, 18): "sqshrn", (0, 19): "sqrshrn", (1, 18): "uqshrn", (1, 19): "uqrshrn"}


def _shifts(w, q, u, rd, rn, scalar):
    what, both = w >> 11 & 31, w >> 16 & 127
    size = (both >> 3).bit_length() - 1
    if size < 0:
        raise Unknown
    bits, kind = 8 << size, KINDS[size << 1 | q]

    def reg(n, k, letter):
        return Shown(f"{letter}{n}") if scalar else _v(n, k)
    letter = "bhsd"[size]
    if what in (28, 31):
        if size < 1 + (not scalar and False) or kind == "1d" and not scalar:
            raise Unknown
        name = {(0, 28): "scvtf", (1, 28): "ucvtf", (0, 31): "fcvtzs", (1, 31): "fcvtzu"}[u, what]
        return name, [reg(rd, kind, letter), reg(rn, kind, letter), Number(2 * bits - both, True)]
    if what == 20:
        if size == 3 or scalar:
            raise Unknown
        name, amount = ("ushll" if u else "sshll"), both - bits
        long = KINDS[size + 1 << 1 | 1]
        if not amount:
            return ("uxtl" if u else "sxtl") + ("2" if q else ""), [_v(rd, long), _v(rn, kind)]
        return name + ("2" if q else ""), [_v(rd, long), _v(rn, kind), Number(amount, True)]
    if what in (16, 17, 18, 19):
        if size == 3 or scalar and (0, what) in ((u, 16), (u, 17)) and not u:
            raise Unknown
        return NARROW[u, what] + ("2" if q and not scalar else ""), [reg(rd, kind, letter), reg(rn, KINDS[size + 1 << 1 | 1], "hsd?"[size]), Number(2 * bits - both, True)]
    name = SHIFTS[u, what]
    if kind == "1d" and not scalar or scalar and size != 3 and what not in (12, 14):
        raise Unknown
    amount = both - bits if what in (10, 12, 14) else 2 * bits - both
    return name, [reg(rd, kind, letter), reg(rn, kind, letter), Number(amount, True)]


BY_ELEMENT = {(0, 2): "smlal", (1, 2): "umlal", (0, 3): "sqdmlal", (0, 6): "smlsl", (1, 6): "umlsl", (0, 7): "sqdmlsl", (0, 8): "mul", (1, 0): "mla", (1, 4): "mls", (0, 10): "smull", (1, 10): "umull", (0, 11): "sqdmull",
              (0, 12): "sqdmulh", (0, 13): "sqrdmulh", (1, 13): "sqrdmlah", (1, 15): "sqrdmlsh", (0, 14): "sdot", (1, 14): "udot", (0, 1): "fmla", (0, 5): "fmls", (0, 9): "fmul", (1, 9): "fmulx"}


def _by_element(w, q, u, size, rd, rn, scalar):
    what, h, l, m = w >> 12 & 15, w >> 11 & 1, w >> 21 & 1, w >> 20 & 1
    name, rm = BY_ELEMENT[u, what], w >> 16 & 15
    if what in (1, 5, 9):
        if size < 2:
            raise Unknown
        wide = size & 1
        if wide and l or not scalar and wide and not q:
            raise Unknown
        spot, k = h if wide else h << 1 | l, ("2s", "4s", "", "2d")[wide << 1 | q]
        element = Shown(f"v{m << 4 | rm}.{'sd'[wide]}[{spot}]")
        return name, ([Shown(f"{'sd'[wide]}{rd}"), Shown(f"{'sd'[wide]}{rn}")] if scalar else [_v(rd, k), _v(rn, k)]) + [element]
    if what == 14:
        if size != 2 or scalar:
            raise Unknown
        return name, [_v(rd, "4s" if q else "2s"), _v(rn, "16b" if q else "8b"), Shown(f"v{m << 4 | rm}.4b[{h << 1 | l}]")]
    if size not in (1, 2):
        raise Unknown
    element = Shown(f"v{rm}.h[{h << 2 | l << 1 | m}]" if size == 1 else f"v{m << 4 | rm}.s[{h << 1 | l}]")
    kind = KINDS[size << 1 | q]
    if what in (2, 3, 6, 7, 10, 11):
        if scalar:
            if not name.startswith("sqd"):
                raise Unknown
            return name, [Shown(f"{'sd'[size - 1]}{rd}"), Shown(f"{'hs'[size - 1]}{rn}"), element]
        return name + ("2" if q else ""), [_v(rd, KINDS[size + 1 << 1 | 1]), _v(rn, kind), element]
    if scalar:
        if not name.startswith("sq"):
            raise Unknown
        return name, [Shown(f"{'hs'[size - 1]}{rd}"), Shown(f"{'hs'[size - 1]}{rn}"), element]
    return name, [_v(rd, kind), _v(rn, kind), element]


def _one_lane(w: int) -> tuple:
    """The vector operations on one number in a vector register."""
    u, size, rd, rn, rm = w >> 29 & 1, w >> 22 & 3, w & 31, w >> 5 & 31, w >> 16 & 31
    if w >> 31:
        raise Unknown
    letter = "bhsd"[size]
    if w >> 24 & 1:
        if not w >> 10 & 1:
            return _by_element(w, 1, u, size, rd, rn, True)
        if w >> 23 & 1:
            raise Unknown
        return _shifts(w, 1, u, rd, rn, True)
    if not w >> 21 & 1:
        if size == 0 and not u and w >> 10 & 63 == 1:
            size, spot = _element(w)
            return "mov", [Shown(f"{'bhsd'[size]}{rd}"), Shown(f"v{rn}.{'bhsd'[size]}[{spot}]")]
        if size == 0 and not u and not w >> 15 & 1 and not w >> 10 & 3:
            name = ("sha1c", "sha1p", "sha1m", "sha1su0", "sha256h", "sha256h2", "sha256su1")[w >> 12 & 7]
            if name in ("sha1su0", "sha256su1"):
                return name, [_v(rd, "4s"), _v(rn, "4s"), _v(rm, "4s")]
            return name, [Shown(f"q{rd}"), Shown(f"{'s' if name[3] == '1' else 'q'}{rn}"), _v(rm, "4s")]
        raise Unknown
    low = w >> 10 & 3
    if low & 1:
        what = w >> 11 & 31
        if what > 23:
            name = FLOAT3[u, size >> 1, what]
            if name not in ("fmulx", "fcmeq", "frecps", "frsqrts", "fcmge", "facge", "fabd", "fcmgt", "facgt"):
                raise Unknown
            f = "sd"[size & 1]
            return name, [Shown(f"{f}{rd}"), Shown(f"{f}{rn}"), Shown(f"{f}{rm}")]
        name, sizes = THREE[u, what]
        if name[-4:] not in ("qadd", "qsub", "qshl", "rshl", "dmulh", "mulh") and size != 3 or str(size) not in sizes or name not in (
                "sqadd uqadd sqsub uqsub cmgt cmhi cmge cmhs sshl ushl sqshl uqshl srshl urshl sqrshl uqrshl add sub cmtst cmeq sqdmulh sqrdmulh").split():
            raise Unknown
        return name, [Shown(f"{letter}{n}") for n in (rd, rn, rm)]
    if low == 0:
        name = WIDER[u, w >> 12 & 15]
        if not name.startswith("sqd") or size not in (1, 2):
            raise Unknown
        return name, [Shown(f"{'sd'[size - 1]}{rd}"), Shown(f"{letter}{rn}"), Shown(f"{letter}{rm}")]
    if w >> 17 & 15 == 0:
        return _two(w, 1, u, size, rd, rn, True)
    if w >> 17 & 15 == 8:
        what = w >> 12 & 31
        if what == 27 and not u and size == 3:
            return "addp", [Shown(f"d{rd}"), _v(rn, "2d")]
        if u and what in (12, 13, 15):
            name = {(0, 12): "fmaxnmp", (0, 13): "faddp", (0, 15): "fmaxp", (1, 12): "fminnmp", (1, 15): "fminp"}[size >> 1, what]
            return name, [Shown(f"{'sd'[size & 1]}{rd}"), _v(rn, ("2s", "2d")[size & 1])]
        raise Unknown
    if w >> 17 & 15 == 4 and size == 0 and not u:
        what = w >> 12 & 31
        if what == 0:
            return "sha1h", [Shown(f"s{rd}"), Shown(f"s{rn}")]
        return {1: "sha1su1", 2: "sha256su0"}[what], [_v(rd, "4s"), _v(rn, "4s")]
    raise Unknown


def _crypto3(w: int) -> tuple:
    rd, rn, rm, ra = w & 31, w >> 5 & 31, w >> 16 & 31, w >> 10 & 31
    if w >> 21 == 0x670 and not w >> 15 & 1:
        return "eor3", [_v(n, "16b") for n in (rd, rn, rm, ra)]
    if w >> 21 == 0x671 and not w >> 15 & 1:
        return "bcax", [_v(n, "16b") for n in (rd, rn, rm, ra)]
    if w >> 21 == 0x674:
        return "xar", [_v(rd, "2d"), _v(rn, "2d"), _v(rm, "2d"), Number(w >> 10 & 63, True)]
    if w >> 21 == 0x673:
        what = w >> 10 & 63
        if what in (0x20, 0x21):
            return ("sha512h", "sha512h2")[what & 1], [Shown(f"q{rd}"), Shown(f"q{rn}"), _v(rm, "2d")]
        if what in (0x22, 0x23):
            return ("sha512su1", "rax1")[what & 1], [_v(rd, "2d"), _v(rn, "2d"), _v(rm, "2d")]
    if w >> 10 == 0x33B020:
        return "sha512su0", [_v(rd, "2d"), _v(rn, "2d")]
    raise Unknown
