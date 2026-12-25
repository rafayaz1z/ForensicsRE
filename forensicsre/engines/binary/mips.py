"""Own disassembler for MIPS: 32 and 64 bits, both byte orders, MIPS I to MIPS64 release 5 (rx-05, gap G68). Nothing is run.

Analogy: a strict phrase book. Every word has four bytes, and a jump has a habit that surprises readers: the line AFTER the jump is
still carried out before the jump happens (the "delay slot"). The listing shows it where it stands.
The spelling follows GNU objdump, the answer key in the lab. A word that is not known is shown as a number, never guessed.
Left out: release 6 (it gives old words a new meaning), MDMX, and words of single makers. DSP words are in mips_words.py. MSA (the vector unit of release 5) is read
whole since rx-16 (a part since rx-14). microMIPS and MIPS16e have their own readers (micromips.py, mips16.py, rx-16). Word 30 is read as MSA even in code for a processor without MSA (objdump does so only with -M msa).
"""
from __future__ import annotations

import struct

from .arm64 import Place, Shown, Unknown, s
from .disasm import Imm, Instruction, Target

O32 = "zero at v0 v1 a0 a1 a2 a3 t0 t1 t2 t3 t4 t5 t6 t7 s0 s1 s2 s3 s4 s5 s6 s7 t8 t9 k0 k1 gp sp s8 ra".split()
N64 = "zero at v0 v1 a0 a1 a2 a3 a4 a5 a6 a7 t0 t1 t2 t3 s0 s1 s2 s3 s4 s5 s6 s7 t8 t9 k0 k1 gp sp s8 ra".split()
FMT = {16: "s", 17: "d", 20: "w", 21: "l", 22: "ps"}
COMPARE = "f un eq ueq olt ult ole ule sf ngle seq ngl lt nge le ngt".split()
SPECIAL = {0: "sll", 2: "srl", 3: "sra", 4: "sllv", 6: "srlv", 7: "srav", 8: "jr", 9: "jalr", 10: "movz", 11: "movn", 12: "syscall", 13: "break", 15: "sync", 16: "mfhi", 17: "mthi", 18: "mflo", 19: "mtlo",
           20: "dsllv", 22: "dsrlv", 23: "dsrav", 24: "mult", 25: "multu", 26: "div", 27: "divu", 28: "dmult", 29: "dmultu", 30: "ddiv", 31: "ddivu", 32: "add", 33: "addu", 34: "sub", 35: "subu", 36: "and", 37: "or",
           38: "xor", 39: "nor", 42: "slt", 43: "sltu", 44: "dadd", 45: "daddu", 46: "dsub", 47: "dsubu", 48: "tge", 49: "tgeu", 50: "tlt", 51: "tltu", 52: "teq", 54: "tne", 56: "dsll", 58: "dsrl", 59: "dsra",
           60: "dsll32", 62: "dsrl32", 63: "dsra32"}
WIDE = {20, 22, 23, 28, 29, 30, 31, 44, 45, 46, 47, 56, 58, 59, 60, 62, 63}
MEMORY = {32: ("lb", 1), 33: ("lh", 2), 34: ("lwl", 4), 35: ("lw", 4), 36: ("lbu", 1), 37: ("lhu", 2), 38: ("lwr", 4), 39: ("lwu", 4), 40: ("sb", 1), 41: ("sh", 2), 42: ("swl", 4), 43: ("sw", 4), 44: ("sdl", 8),
          45: ("sdr", 8), 46: ("swr", 4), 26: ("ldl", 8), 27: ("ldr", 8), 48: ("ll", 4), 52: ("lld", 8), 55: ("ld", 8), 56: ("sc", 4), 60: ("scd", 8), 63: ("sd", 8), 49: ("lwc1", 4), 53: ("ldc1", 8), 57: ("swc1", 4),
          61: ("sdc1", 8), 50: ("lwc2", 4), 54: ("ldc2", 8), 58: ("swc2", 4), 62: ("sdc2", 8)}
COP0 = ("c0_index c0_random c0_entrylo0 c0_entrylo1 c0_context c0_pagemask c0_wired c0_hwrena c0_badvaddr c0_count c0_entryhi c0_compare c0_status c0_cause c0_epc c0_prid c0_config c0_lladdr c0_watchlo c0_watchhi "
        "c0_xcontext $21 $22 c0_debug c0_depc c0_perfcnt c0_errctl c0_cacheerr c0_taglo c0_taghi c0_errorepc c0_desave").split()


class Word(Instruction):
    __slots__ = ()

    @property
    def text(self) -> str:
        if self.name == "(bad)":
            return f".word {self.operands[0]}"
        return f"{self.name}{' ' if self.operands else ''}{','.join(map(str, self.operands))}"


class Num(Imm):
    """A number as objdump shows it: small signed ones in tens, bit patterns in hexadecimal."""
    __slots__ = ("hexed",)

    def __init__(self, value, hexed=False):
        super().__init__(value)
        self.hexed = hexed

    def __str__(self):
        return f"{self.value:#x}" if self.hexed else str(self.value)


def decode(data, at: int, address: int, bits: int = 32, big: bool = False, names: list | None = None) -> Word:
    if at + 4 > len(data):
        return Word(address, max(len(data) - at, 1), "(bad)", (Shown("end"),))
    w, = struct.unpack_from(">I" if big else "<I", data, at)
    try:
        name, ops = _read(w, address, bits, names or (N64 if bits == 64 else O32))
        return Word(address, 4, name, tuple(ops))
    except (Unknown, IndexError, KeyError):
        if bits == 32 and w >> 26 in (0, 1, 28, 31):                      # DSP words and others that need a table
            from . import mips_words
            try:
                name, ops = mips_words.read(w, address, names or O32)
                return Word(address, 4, name, tuple(ops))
            except (Unknown, IndexError, KeyError):
                pass
        return Word(address, 4, "(bad)", (Shown(f"{w:#x}"),))


def sweep(data, address: int = 0, bits: int = 32, big: bool = False):
    for at in range(0, len(data) - 3, 4):
        yield decode(data, at, address + at, bits, big)


def _read(w: int, pc: int, bits: int, names: list) -> tuple:
    op, rs, rt, rd, sa, fn = w >> 26, names[w >> 21 & 31], names[w >> 16 & 31], names[w >> 11 & 31], w >> 6 & 31, w & 63
    imm, full = s(w & 0xFFFF, 16), (1 << bits) - 1
    goal = Target(pc + 4 + 4 * imm & full)
    if op == 0:
        return _special(w, rs, rt, rd, sa, fn, bits)
    if op == 1:
        what = w >> 16 & 31
        if what == 17 and not w >> 21 & 31:
            return "bal", [goal]
        if what in (0, 1, 2, 3, 16, 17, 18, 19):
            return {0: "bltz", 1: "bgez", 2: "bltzl", 3: "bgezl", 16: "bltzal", 17: "bgezal", 18: "bltzall", 19: "bgezall"}[what], [rs, goal]
        if what == 31:
            return "synci", [_at(names, w, imm, 4)]
        return {8: "tgei", 9: "tgeiu", 10: "tlti", 11: "tltiu", 12: "teqi", 14: "tnei"}[what], [rs, Num(imm)]
    if op == 29:                                                           # rx-16: jalx, into MIPS16e or microMIPS code
        return "jalx", [Target((pc + 4 & ~0xFFFFFFF | (w & 0x3FFFFFF) << 2) & full)]
    if op in (2, 3):
        return ("j", "jal")[op - 2], [Target((pc + 4 & ~0xFFFFFFF | (w & 0x3FFFFFF) << 2) & full)]
    if op in (4, 5, 20, 21):
        like = "l" if op > 7 else ""
        one, two = w >> 21 & 31, w >> 16 & 31
        if op == 4 and not one and not two:
            return "b", [goal]
        name = ("beq", "bne")[op & 1]
        if not two and not (one == 0 and op == 20 and False):
            return name + "z" + like, [rs, goal]
        return name + like, [rs, rt, goal]
    if op in (6, 7, 22, 23):
        if w >> 16 & 31:
            raise Unknown
        return ("blez", "bgtz")[op & 1] + ("l" if op > 7 else ""), [rs, goal]
    if op in (8, 9, 10, 11):
        if op == 9 and not w >> 21 & 31:
            return "li", [rt, Num(imm)]
        return ("addi", "addiu", "slti", "sltiu")[op - 8], [rt, rs, Num(imm)]
    if op in (12, 13, 14):
        if op == 13 and not w >> 21 & 31:
            return "li", [rt, Num(w & 0xFFFF, True)]
        return ("andi", "ori", "xori")[op - 12], [rt, rs, Num(w & 0xFFFF, True)]
    if op == 15:
        if w >> 21 & 31:
            raise Unknown
        return "lui", [rt, Num(w & 0xFFFF, True)]
    if op in (24, 25):
        if bits == 32:
            raise Unknown
        return ("daddi", "daddiu")[op & 1], [rt, rs, Num(imm)]
    if op == 16:
        return _cop0(w, rt, w >> 11 & 31, bits)
    if op == 17 and w >> 21 & 31 in MSA_BRANCH:                            # rx-16: MSA branches bz.v, bnz.v, bz.df, bnz.df
        return MSA_BRANCH[w >> 21 & 31], [_w(w >> 16), goal]
    if op == 17:
        return _cop1(w, pc, rt, goal, bits)
    if op == 18:
        what, sel = w >> 21 & 31, w >> 11 & 31
        if what in (8,):
            return ("bc2f", "bc2t", "bc2fl", "bc2tl")[w >> 16 & 3], [goal] if not w >> 18 & 7 else [Shown(f"$cc{w >> 18 & 7}"), goal]
        raise Unknown
    if op == 19:
        return _cop1x(w, names)
    if op == 28:
        return _special2(w, rs, rt, rd, bits)
    if op == 31:
        return _special3(w, rs, rt, rd, sa, fn, bits, names)
    if op == 30:
        return _msa(w, names, bits)
    if op == 51:
        return "pref", [Num(w >> 16 & 31, True), _at(names, w, imm, 4)]
    if op == 47:
        return "cache", [Num(w >> 16 & 31, True), _at(names, w, imm, 4)]
    name, size = MEMORY[op]
    if bits == 32 and op in (26, 27, 39, 44, 45, 52, 55, 60, 63):
        raise Unknown
    reg = Shown(f"${w >> 16 & 31}") if name.endswith("c2") else Shown(f"$f{w >> 16 & 31}") if name.endswith("c1") else rt
    return name, [reg, _at(names, w, imm, size)]


def _at(names: list, w: int, disp: int, size: int) -> Place:
    base = names[w >> 21 & 31]
    return Place(base, disp, size=size, shown=f"{disp}({base})")


def _special(w, rs, rt, rd, sa, fn, bits) -> tuple:
    one, two, three = w >> 21 & 31, w >> 16 & 31, w >> 11 & 31
    if bits == 32 and fn in WIDE:
        raise Unknown
    if fn in (0, 2, 3, 56, 58, 59, 60, 62, 63):
        name = SPECIAL[fn]
        if fn == 0 and not w >> 11 & 0x7FFF:
            names = {0: "nop", 1: "ssnop", 3: "ehb", 5: "pause"}
            if not one and sa in names:
                return names[sa], []
        if one == 1 and fn in (2, 58, 62):
            return {2: "ror", 58: "dror", 62: "dror32"}[fn], [rd, rt, Num(sa, True)]
        if one:
            raise Unknown
        return name, [rd, rt, Num(sa, True)]
    if fn in (4, 6, 7, 20, 22, 23):
        if sa == 1 and fn in (6, 22):
            return {6: "rorv", 22: "drorv"}[fn], [rd, rt, rs]
        if sa:
            raise Unknown
        return SPECIAL[fn], [rd, rt, rs]
    if fn in (8, 9):
        if two or fn == 8 and three:
            raise Unknown
        name = SPECIAL[fn] + (".hb" if sa & 16 else "")
        if sa & 15:
            raise Unknown
        return name, [rs] if fn == 8 or three == 31 else [rd, rs]
    if fn == 1:                                                           # movf, movt
        if two & 2 or sa:
            raise Unknown
        return ("movt" if two & 1 else "movf"), [rd, rs, Shown(f"$fcc{two >> 2}")]
    if fn in (12, 13):
        code = w >> 6 & 0xFFFFF
        if fn == 12:
            return "syscall", [Num(code, True)] if code else []
        a, b = code >> 10, code & 1023
        return "break", ([Num(a, True)] + ([Num(b, True)] if b else [])) if code else []
    if fn == 15:
        if w >> 11 & 0x7FFF:
            raise Unknown
        names = {0: None, 4: "sync_wmb", 16: "sync_mb", 17: "sync_acquire", 18: "sync_release", 19: "sync_rmb"}
        return (names[sa], []) if names.get(sa) else ("sync", [Num(sa, True)] if sa else [])
    if fn in (16, 18):
        if one or two or sa:
            raise Unknown
        return SPECIAL[fn], [rd]
    if fn in (17, 19):
        if two or three or sa:
            raise Unknown
        return SPECIAL[fn], [rs]
    if 24 <= fn < 32:
        if three or sa:
            raise Unknown
        return SPECIAL[fn], [Shown("zero"), rs, rt] if fn in (26, 27, 30, 31) else [rs, rt]
    if fn in (48, 49, 50, 51, 52, 54):
        code = w >> 6 & 1023
        return SPECIAL[fn], [rs, rt] + ([Num(code, True)] if code else [])
    name = SPECIAL[fn]
    if sa:
        raise Unknown
    if not two and fn in (33, 37, 45) and (fn != 33 or bits == 32 or True) and fn != 33 | 64:
        return "move", [rd, rs]
    if not one and fn in (34, 35, 46, 47):
        return {34: "neg", 35: "negu", 46: "dneg", 47: "dnegu"}[fn], [rd, rt]
    if not two and fn == 39:
        return "not", [rd, rs]
    return name, [rd, rs, rt]


def _special2(w, rs, rt, rd, bits) -> tuple:
    fn, three = w & 63, w >> 11 & 31
    if w >> 6 & 31:
        if fn == 63:
            return "sdbbp", [Num(w >> 6 & 0xFFFFF, True)]
        raise Unknown
    if fn == 2:
        return "mul", [rd, rs, rt]
    if fn in (0, 1, 4, 5):
        if three:
            raise Unknown
        return {0: "madd", 1: "maddu", 4: "msub", 5: "msubu"}[fn], [rs, rt]
    if fn in (32, 33, 36, 37):
        if w >> 16 & 31 != three or bits == 32 and fn > 33:
            raise Unknown
        return {32: "clz", 33: "clo", 36: "dclz", 37: "dclo"}[fn], [rd, rs]
    if fn == 63:
        code = w >> 6 & 0xFFFFF
        return "sdbbp", [Num(code, True)] if code else []
    raise Unknown


def _special3(w, rs, rt, rd, sa, fn, bits, names) -> tuple:
    three = w >> 11 & 31
    if fn in (0, 1, 2, 3, 4, 5, 6, 7):
        if fn and fn != 4 and bits == 32:
            raise Unknown
        if fn < 4:
            low, size = sa + (32 if fn == 2 else 0), three + 1 + (32 if fn == 1 else 0)
            return "dext" if fn else "ext", [rt, rs, Num(low, True), Num(size, True)]
        low, high = sa + (32 if fn == 6 else 0), three + (32 if fn in (5, 6) else 0)
        if high < low:
            raise Unknown
        return "ins" if fn == 4 else "dins", [rt, rs, Num(low, True), Num(high - low + 1, True)]
    if fn == 32:
        if w >> 21 & 31:
            raise Unknown
        return {2: "wsbh", 16: "seb", 24: "seh"}[sa], [rd, rt]
    if fn == 36 and bits == 64:
        if w >> 21 & 31:
            raise Unknown
        return {2: "dsbh", 5: "dshd"}[sa], [rd, rt]
    if fn == 59:
        if w >> 21 & 31 or sa >> 3:
            raise Unknown
        shown = {0: "hwr_cpunum", 1: "hwr_synci_step", 2: "hwr_cc", 3: "hwr_ccres"}.get(three, f"${three}")
        return "rdhwr", [rt, Shown(shown)] + ([Num(sa & 7)] if sa & 7 else [])
    raise Unknown


def _cop0(w, rt, three, bits) -> tuple:
    what, sel = w >> 21 & 31, w & 7
    if what & 16:
        names = {1: "tlbr", 2: "tlbwi", 6: "tlbwr", 8: "tlbp", 24: "eret", 31: "deret", 3: "tlbinv", 4: "tlbinvf"}
        if w >> 6 & 0x7FFFF:
            if w & 63 != 32:
                raise Unknown
        if w & 63 == 32:
            code = w >> 6 & 0x7FFFF
            return "wait", [Num(code, True)] if code else []
        return names[w & 63], []
    if what == 11:
        if w & 0xFFDF != 0x6000:
            raise Unknown
        return ("ei" if w >> 5 & 1 else "di"), [] if rt == "zero" else [rt]
    if w >> 3 & 0xFF:
        raise Unknown
    if what in (0, 4) or what in (1, 5) and bits == 64:
        return {0: "mfc0", 1: "dmfc0", 4: "mtc0", 5: "dmtc0"}[what], [rt, Shown(COP0[three])] if not sel else [rt, Shown(f"${three}"), Num(sel)]
    raise Unknown


def _cop1(w, pc, rt, goal, bits) -> tuple:
    what, ft, fs, fd, fn = w >> 21 & 31, w >> 16 & 31, w >> 11 & 31, w >> 6 & 31, w & 63
    if what in (0, 1, 3, 4, 5, 7):
        if w & 0x7FF or what & 3 == 1 and bits == 32:
            raise Unknown
        return {0: "mfc1", 1: "dmfc1", 3: "mfhc1", 4: "mtc1", 5: "dmtc1", 7: "mthc1"}[what], [rt, Shown(f"$f{fs}")]
    if what in (2, 6):
        if w & 0x7FF:
            raise Unknown
        shown = {0: "c1_fir", 1: "c1_ufr", 4: "c1_unfr", 25: "c1_fccr", 26: "c1_fexr", 28: "c1_fenr", 31: "c1_fcsr"}.get(fs, f"${fs}")
        return ("cfc1" if what == 2 else "ctc1"), [rt, Shown(shown)]
    if what == 8:
        name = ("bc1f", "bc1t", "bc1fl", "bc1tl")[ft & 3]
        return name, [goal] if not ft >> 2 else [Shown(f"$fcc{ft >> 2}"), goal]
    f = FMT[what]
    a, b, c = (Shown(f"$f{n}") for n in (fd, fs, ft))
    if fn >= 48:
        if what > 17 and what != 22 or fd & 3:
            raise Unknown
        cc = fd >> 2
        return f"c.{COMPARE[fn - 48]}.{f}", ([Shown(f"$fcc{cc}")] if cc else []) + [b, c]
    if fn < 4:
        if what in (20, 21) or what == 22 and fn == 3:
            raise Unknown
        return ("add", "sub", "mul", "div")[fn] + "." + f, [a, b, c]
    if fn in (17, 18, 19):
        if what in (20, 21):
            raise Unknown
        if fn == 17:
            if ft & 2:
                raise Unknown
            return ("movt." if ft & 1 else "movf.") + f, [a, b, Shown(f"$fcc{ft >> 2}")]
        return ("movz.", "movn.")[fn - 18] + f, [a, b, rt]
    if fn == 38 and what == 16:
        return "cvt.ps.s", [a, b, c]
    if 44 <= fn < 48 and what == 22:
        return ("pll.ps", "plu.ps", "pul.ps", "puu.ps")[fn - 44], [a, b, c]
    if ft:
        raise Unknown
    if fn in (4, 5, 6, 7, 21, 22) or 8 <= fn < 16:
        if what in (20, 21) or what == 22 and fn not in (5, 6, 7):
            raise Unknown
        names = {4: "sqrt", 5: "abs", 6: "mov", 7: "neg", 8: "round.l", 9: "trunc.l", 10: "ceil.l", 11: "floor.l", 12: "round.w", 13: "trunc.w", 14: "ceil.w", 15: "floor.w", 21: "recip", 22: "rsqrt"}
        return f"{names[fn]}.{f}", [a, b]
    to = {32: "s", 33: "d", 36: "w", 37: "l"}[fn] if what != 22 else {32: "s.pu", 40: "s.pl"}[fn]
    if what == 22:
        return f"cvt.{to}", [a, b]
    if to == f or what in (20, 21) and fn > 33:
        raise Unknown
    return f"cvt.{to}.{f}", [a, b]


def _cop1x(w, names) -> tuple:
    base, index, fs, fd, fn = names[w >> 21 & 31], names[w >> 16 & 31], w >> 11 & 31, w >> 6 & 31, w & 63
    at = Place(base, 0, index=index, size=8, shown=f"{index}({base})")
    if fn in (0, 1, 5):
        if fs:
            raise Unknown
        at.size = 4 if not fn else 8
        return {0: "lwxc1", 1: "ldxc1", 5: "luxc1"}[fn], [Shown(f"$f{fd}"), at]
    if fn in (8, 9, 13):
        if fd:
            raise Unknown
        at.size = 4 if fn == 8 else 8
        return {8: "swxc1", 9: "sdxc1", 13: "suxc1"}[fn], [Shown(f"$f{fs}"), at]
    if fn == 15:
        if fd:
            raise Unknown
        return "prefx", [Num(fs, True), at]
    if fn == 30:
        return "alnv.ps", [Shown(f"$f{fd}"), Shown(f"$f{fs}"), Shown(f"$f{w >> 16 & 31}"), base]
    if fn >= 32:
        name = {4: "madd", 5: "msub", 6: "nmadd", 7: "nmsub"}[fn >> 3]
        f = {0: "s", 1: "d", 6: "ps"}[fn & 7]
        return f"{name}.{f}", [Shown(f"$f{n}") for n in (fd, w >> 21 & 31, fs, w >> 16 & 31)]
    raise Unknown


# --- MSA, the vector unit of MIPS release 5 (rx-14): a part of it. Major opcode 30; the last six bits say the form. -----------------
# Read: every MSA word: loads and stores (MI10), whole-register logic (VEC), 8-bit and 5-bit constants (I8, I5), BIT, the three-register
# families (3R, 3RF), ELM, 2R, 2RF and the MSA branches (rx-16; objdump: every random word equal).
DF = "bhwd"
MSA_3R = {
    0x0D: ("sll", "sra", "srl", "bclr", "bset", "bneg", "binsl", "binsr"),
    0x0E: ("addv", "subv", "max_s", "max_u", "min_s", "min_u", "max_a", "min_a"),
    0x0F: ("ceq", None, "clt_s", "clt_u", "cle_s", "cle_u", None, None),
    0x10: ("add_a", "adds_a", "adds_s", "adds_u", "ave_s", "ave_u", "aver_s", "aver_u"),
    0x11: ("subs_s", "subs_u", "subsus_u", "subsuu_s", "asub_s", "asub_u", None, None),
    0x12: ("mulv", "maddv", "msubv", None, "div_s", "div_u", "mod_s", "mod_u"),
    0x13: ("dotp_s", "dotp_u", "dpadd_s", "dpadd_u", "dpsub_s", "dpsub_u", None, None),
    0x14: ("sld", "splat", "pckev", "pckod", "ilvl", "ilvr", "ilvev", "ilvod"),
    0x15: ("vshf", "srar", "srlr", None, "hadd_s", "hadd_u", "hsub_s", "hsub_u"),
}
NO_BYTES = {"dotp_s", "dotp_u", "dpadd_s", "dpadd_u", "dpsub_s", "dpsub_u", "hadd_s", "hadd_u", "hsub_s", "hsub_u"}   # they have no .b form
MSA_VEC = ("and.v", "or.v", "nor.v", "xor.v", "bmnz.v", "bmz.v", "bsel.v")
MSA_I5A = ("addvi", "subvi", "maxi_s", "maxi_u", "mini_s", "mini_u", None, None)
MSA_I5B = ("ceqi", None, "clti_s", "clti_u", "clei_s", "clei_u", None, None)
I5_SIGNED = {"maxi_s", "mini_s", "ceqi", "clti_s", "clei_s"}
MSA_BIT9 = ("slli", "srai", "srli", "bclri", "bseti", "bnegi", "binsli", "binsri")
MSA_BITA = ("sat_s", "sat_u", "srari", "srlri", None, None, None, None)
MSA_I8 = {0x00: ("andi.b", "ori.b", "nori.b", "xori.b"), 0x01: ("bmnzi.b", "bmzi.b", "bseli.b", None), 0x02: ("shf.b", "shf.h", "shf.w", None)}


def _w(n: int) -> Shown:
    return Shown(f"$w{n & 31}")


MSA_BRANCH = {0x0B: "bz.v", 0x0F: "bnz.v", **{0x18 + i: f"bz.{d}" for i, d in enumerate(DF)}, **{0x1C + i: f"bnz.{d}" for i, d in enumerate(DF)}}
# rx-16: ELM (element) words, the float and fixed-point three-register words (3RF), 2R and 2RF
MSA_CONTROL = ("msa_ir", "msa_csr", "msa_access", "msa_save", "msa_modify", "msa_request", "msa_map", "msa_unmap")
MSA_ELM = ("sldi", "splati", "copy_s", "copy_u", "insert", "insve")
MSA_3RF = {
    0x1A: ("fcaf", "fcun", "fceq", "fcueq", "fclt", "fcult", "fcle", "fcule", "fsaf", "fsun", "fseq", "fsueq", "fslt", "fsult", "fsle", "fsule"),
    0x1B: ("fadd", "fsub", "fmul", "fdiv", "fmadd", "fmsub", None, "fexp2", "fexdo", None, "ftq", None, "fmin", "fmin_a", "fmax", "fmax_a"),
    0x1C: (None, "fcor", "fcune", "fcne", "mul_q", "madd_q", "msub_q", None, None, "fsor", "fsune", "fsne", "mulr_q", "maddr_q", "msubr_q", None),
}
HALF_FORMS = {"fexdo", "ftq", "mul_q", "madd_q", "msub_q", "mulr_q", "maddr_q", "msubr_q"}     # .h and .w, not .w and .d
MSA_2R = ("fill", "pcnt", "nloc", "nlzc")
MSA_2RF = ("fclass", "ftrunc_s", "ftrunc_u", "fsqrt", "frsqrt", "frcp", "frint", "flog2", "fexupl", "fexupr", "ffql", "ffqr",
           "ftint_s", "ftint_u", "ffint_s", "ffint_u")


def _elm(w: int, names: list, bits: int) -> tuple:
    op, dfn, ws, wd = w >> 22 & 15, w >> 16 & 63, w >> 11 & 31, w >> 6 & 31
    if dfn == 0x3E:                                                        # the MSA control registers and move.v
        if op == 0:
            return "ctcmsa", [Shown(MSA_CONTROL[wd] if wd < 8 else f"${wd}"), names[ws]]
        if op == 1:
            return "cfcmsa", [names[wd], Shown(MSA_CONTROL[ws] if ws < 8 else f"${ws}")]
        if op == 2:
            return "move.v", [_w(wd), _w(ws)]
        raise Unknown
    for df, top, keep in ((0, 0x00, 0x30), (1, 0x20, 0x38), (2, 0x30, 0x3C), (3, 0x38, 0x3E)):
        if dfn & keep == top:
            n = dfn & ~keep & 63
            break
    else:
        raise Unknown
    if op >= len(MSA_ELM):
        raise Unknown
    name = MSA_ELM[op]
    if name in ("copy_s", "insert") and df == 3 and bits == 32 or name == "copy_u" and (df == 3 or df == 2 and bits == 32):
        raise Unknown                                                      # 64-bit elements into general registers: MIPS64 only
    if name in ("sldi", "splati"):
        return f"{name}.{DF[df]}", [_w(wd), Shown(f"$w{ws}[{n}]")]
    if name in ("copy_s", "copy_u"):
        return f"{name}.{DF[df]}", [names[wd], Shown(f"$w{ws}[{n}]")]
    if name == "insert":
        return f"insert.{DF[df]}", [Shown(f"$w{wd}[{n}]"), names[ws]]
    return f"insve.{DF[df]}", [Shown(f"$w{wd}[{n}]"), Shown(f"$w{ws}[0]")]


def _msa(w: int, names: list, bits: int = 32) -> tuple:
    minor, wd, ws, wt = w & 63, w >> 6 & 31, w >> 11 & 31, w >> 16 & 31
    if minor == 0x19:
        return _elm(w, names, bits)
    if minor in MSA_3RF:
        name = MSA_3RF[minor][w >> 22 & 15]
        if name is None:
            raise Unknown
        return f"{name}.{('hw' if name in HALF_FORMS else 'wd')[w >> 21 & 1]}", [_w(wd), _w(ws), _w(wt)]
    if minor == 0x1E and w >> 21 & 31 == 0x18:                             # 2R: fill, pcnt, nloc, nlzc
        op, df = w >> 18 & 7, w >> 16 & 3
        if op >= 4 or op == 0 and df == 3 and bits == 32:
            raise Unknown
        return f"{MSA_2R[op]}.{DF[df]}", [_w(wd), names[ws] if op == 0 else _w(ws)]
    if minor == 0x1E and w >> 21 & 31 == 0x19:                             # 2RF: one float register in, one out
        return f"{MSA_2RF[w >> 17 & 15]}.{'wd'[w >> 16 & 1]}", [_w(wd), _w(ws)]
    if 0x20 <= minor <= 0x27:                                              # MI10: ld.df / st.df wd, s10 * size (rs)
        df = minor & 3
        disp = s(w >> 16 & 0x3FF, 10) << df
        base = names[w >> 11 & 31]
        return ("ld." if minor < 0x24 else "st.") + DF[df], [_w(wd), Place(base, disp, size=16, shown=f"{disp}({base})")]
    if minor in MSA_I8:
        name = MSA_I8[minor][w >> 24 & 3]
        if name is None:
            raise Unknown
        return name, [_w(wd), _w(ws), Num(w >> 16 & 0xFF, True)]
    if minor == 0x1E and not w >> 24 & 3 and (w >> 21 & 7) < 7:                # VEC: and.v ... bsel.v
        return MSA_VEC[w >> 21 & 7], [_w(wd), _w(ws), _w(wt)]
    if minor in (0x06, 0x07):                                              # I5: a 5-bit constant; ldi takes 10 bits
        op, df = w >> 23 & 7, w >> 21 & 3
        if minor == 0x07 and op == 6:
            return f"ldi.{DF[df]}", [_w(wd), Num(s(w >> 11 & 0x3FF, 10))]
        name = (MSA_I5A if minor == 0x06 else MSA_I5B)[op]
        if name is None:
            raise Unknown
        imm = w >> 16 & 31
        return f"{name}.{DF[df]}", [_w(wd), _w(ws), Num(s(imm, 5) if name in I5_SIGNED else imm)]
    if minor in (0x09, 0x0A):                                              # BIT: the element size and the bit number share 7 bits
        dfm = w >> 16 & 0x7F
        for df, top, bits in ((3, 0x00, 6), (2, 0x40, 5), (1, 0x60, 4), (0, 0x70, 3)):
            if dfm >> bits == top >> bits:
                break
        else:
            raise Unknown
        name = (MSA_BIT9 if minor == 0x09 else MSA_BITA)[w >> 23 & 7]
        if name is None:
            raise Unknown
        return f"{name}.{DF[df]}", [_w(wd), _w(ws), Num(dfm & (1 << bits) - 1, True)]
    if minor in MSA_3R:
        name, df = MSA_3R[minor][w >> 23 & 7], w >> 21 & 3
        if name is None or name in NO_BYTES and df == 0:
            raise Unknown
        if name in ("sld", "splat"):                                       # the third one is a general register, in brackets
            return f"{name}.{DF[df]}", [_w(wd), Shown(f"$w{ws}[{names[wt]}]")]
        return f"{name}.{DF[df]}", [_w(wd), _w(ws), _w(wt)]
    raise Unknown
