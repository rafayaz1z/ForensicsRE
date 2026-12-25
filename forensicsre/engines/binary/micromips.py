"""Own reader for microMIPS (release 3 to 5, 32 bits): words of 16 and 32 bits mixed (rx-16, gap G68). Nothing is run.

Analogy: the same language as MIPS, written in shorthand. Common words are cut to half their length; the first six bits of
every half word say whether a long or a short word starts there.

Read: the 16-bit words (POOL16A to POOL16F, the short loads, stores, moves, jumps and branches) and the common 32-bit words
(arithmetic, logic, shifts, loads and stores, branches and jumps, the POOL32A and POOL32I families, the trap and system words).
Floating point (POOL32F) is in micromips_float.py.
Not read (shown as numbers, "(bad)"): DSP, MSA, coprocessor 2, virtualisation and the release 6
microMIPS words. Listing only: no pseudo-C is made for these functions.
"""
import struct

from .arm64 import Shown, Unknown, s
from .micromips_float import pool32f
from .mips import MSA_BRANCH, O32, Num, Place, Target, Word

R3 = [O32[r] for r in (16, 17, 2, 3, 4, 5, 6, 7)]                       # the 3-bit register numbers of the short words
R3_STORE = [O32[r] for r in (0, 17, 2, 3, 4, 5, 6, 7)]                 # stores: zero in place of s0
LONG = {0x00, 0x04, 0x05, 0x06, 0x07, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x14, 0x15, 0x16, 0x17, 0x18, 0x1C, 0x1D, 0x1E, 0x1F,
        0x20, 0x24, 0x25, 0x26, 0x27, 0x28, 0x2C, 0x2D, 0x2E, 0x2F, 0x30, 0x34, 0x35, 0x36, 0x37, 0x38, 0x3C, 0x3D, 0x3E, 0x3F,
        0x08, 0x2A, 0x32, 0x3A, 0x22, 0x3B, 0x16}


def size_at(data, at: int, big: bool) -> int:
    h, = struct.unpack_from(">H" if big else "<H", data, at)
    return 4 if h >> 10 & 7 in (0, 4, 5, 6, 7) else 2


def decode(data, at: int, address: int, big: bool = False, bits: int = 32) -> Word:
    if at + 2 > len(data):
        return Word(address, max(len(data) - at, 1), "(bad)", (Shown("end"),))
    order = ">H" if big else "<H"
    h, = struct.unpack_from(order, data, at)
    try:
        if h >> 10 & 7 in (0, 4, 5, 6, 7):
            if at + 4 > len(data):
                return Word(address, len(data) - at, "(bad)", (Shown("end"),))
            w = h << 16 | struct.unpack_from(order, data, at + 2)[0]
            name, ops = _long(w, address, bits)
            return Word(address, 4, name, tuple(ops))
        name, ops = _short(h, address)
        return Word(address, 2, name, tuple(ops))
    except (Unknown, IndexError, KeyError):
        size = 4 if h >> 10 & 7 in (0, 4, 5, 6, 7) and at + 4 <= len(data) else 2
        return Word(address, size, "(bad)", (Shown(f"{h:#x}"),))


def sweep(data, address: int = 0, big: bool = False, bits: int = 32):
    at = 0
    while at + 1 < len(data):
        one = decode(data, at, address + at, big, bits)
        yield one
        at += one.size


def _at(base: str, disp: int, size: int) -> Place:
    return Place(base, disp, size=size, shown=f"{disp}({base})")


# ------------------------------------------------------------------------------------------------- the 16-bit words
# Names as GNU objdump writes them: the short words keep the plain name (addu, lw, li); the "16" of the manual is left out.
ANDI_VALUES = (128, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 255, 32768, 65535)
ADDIUR2_VALUES = (1, 4, 8, 12, 16, 20, 24, -1)
MOVEP_PAIRS = (("a1", "a2"), ("a1", "a3"), ("a2", "a3"), ("a0", "s5"), ("a0", "s6"), ("a0", "a1"), ("a0", "a2"), ("a0", "a3"))
MOVEP_FROM = ("zero", "s1", "v0", "v1", "s0", "s2", "s3", "s4")
LISTS = ("s0,ra", "s0-s1,ra", "s0-s2,ra", "s0-s3,ra")


def _short(h: int, pc: int) -> tuple:
    op = h >> 10
    one, two, three = R3[h >> 7 & 7], R3[h >> 4 & 7], R3[h >> 1 & 7]
    if op == 0x01:                                                         # addu16 / subu16
        return ("addu", "subu")[h & 1], [one, three, two]
    if op == 0x09:                                                         # sll16 / srl16: a shift of 0 means 8
        return ("sll", "srl")[h & 1], [one, two, Num(h >> 1 & 7 or 8)]
    if op == 0x11:
        return _pool16c(h)
    if op == 0x13:                                                         # addius5 / addiusp
        if h & 1:
            enc = h >> 1 & 0x1FF
            v = {0: 256, 1: 257, 0x1FE: -258, 0x1FF: -257}.get(enc, s(enc, 9))
            return "addiu", [Shown("sp"), Shown("sp"), Num(v << 2)]
        reg = O32[h >> 5 & 31]
        return "addiu", [reg, reg, Num(s(h >> 1 & 15, 4))]
    if op == 0x1B:                                                         # addiur2 / addiur1sp
        if h & 1:
            return "addiu", [one, Shown("sp"), Num((h >> 1 & 63) << 2)]
        return "addiu", [one, two, Num(ADDIUR2_VALUES[h >> 1 & 7])]
    if op == 0x21:                                                         # movep
        if h & 1:
            raise Unknown
        pair = MOVEP_PAIRS[h >> 7 & 7]
        return "movep", [Shown(pair[0]), Shown(pair[1]), Shown(MOVEP_FROM[h >> 1 & 7]), Shown(MOVEP_FROM[h >> 4 & 7])]
    if op in (0x02, 0x0A, 0x1A):                                           # lbu16, lhu16, lw16
        size = {0x02: 1, 0x0A: 2, 0x1A: 4}[op]
        disp = -1 if op == 0x02 and h & 15 == 15 else (h & 15) * size
        return ("lbu", "lhu", "lw")[(0x02, 0x0A, 0x1A).index(op)], [one, _at(two, disp, size)]
    if op in (0x22, 0x2A, 0x3A):                                           # sb16, sh16, sw16: register 0 is zero, not s0
        size = {0x22: 1, 0x2A: 2, 0x3A: 4}[op]
        return ("sb", "sh", "sw")[(0x22, 0x2A, 0x3A).index(op)], [R3_STORE[h >> 7 & 7], _at(two, (h & 15) * size, size)]
    if op in (0x12, 0x32):                                                 # lwsp, swsp
        return ("lw", "sw")[op == 0x32], [O32[h >> 5 & 31], _at("sp", (h & 31) << 2, 4)]
    if op == 0x19:                                                         # lwgp
        return "lw", [one, _at("gp", s(h & 0x7F, 7) << 2, 4)]
    if op == 0x03:                                                         # move16 (and nop)
        return ("nop", []) if h == 0x0C00 else ("move", [O32[h >> 5 & 31], O32[h & 31]])
    if op == 0x0B:
        return "andi", [one, two, Num(ANDI_VALUES[h & 15], True)]
    if op == 0x3B:                                                         # li16
        return "li", [one, Num(-1 if h & 0x7F == 0x7F else h & 0x7F)]
    if op in (0x23, 0x2B):                                                 # beqz16, bnez16
        return ("beqz", "bnez")[op == 0x2B], [one, Target(pc + 2 + (s(h & 0x7F, 7) << 1) & 0xFFFFFFFF)]
    if op == 0x33:                                                         # b16
        return "b", [Target(pc + 2 + (s(h & 0x3FF, 10) << 1) & 0xFFFFFFFF)]
    raise Unknown


def _pool16c(h: int) -> tuple:
    minor, d, r = h >> 6 & 15, R3[h >> 3 & 7], R3[h & 7]
    if minor == 0:
        return "not", [d, r]
    if minor <= 3:                                                         # xor16, and16, or16: the first one is read and written
        return ("xor", "and", "or")[minor - 1], [d, d, r]
    if minor in (4, 5):                                                    # lwm16, swm16
        return ("lwm", "swm")[minor - 4], [Shown(LISTS[h >> 4 & 3]), _at("sp", (h & 15) << 2, 4)]
    if minor in (6, 7):                                                    # jr16 / jrc, jalr16 / jalrs16
        return (("jr", "jrc"), ("jalr", "jalrs"))[minor - 6][h >> 5 & 1], [O32[h & 31]]
    if minor in (8, 9) and not h & 0x20:                                   # mfhi16, mflo16
        return ("mfhi", "mflo")[minor - 8], [O32[h & 31]]
    if minor in (10, 11) and not h & 0x30:                                 # break16, sdbbp16
        return ("break", "sdbbp")[minor - 10], [Num(h & 15, True)] if h & 15 else []
    if minor == 12 and not h & 0x20:
        return "jraddiusp", [Num((h & 31) << 2)]
    raise Unknown

# ------------------------------------------------------------------------------------------------- the 32-bit words
IMM = {0x04: "addi", 0x0C: "addiu", 0x24: "slti", 0x2C: "sltiu", 0x14: "ori", 0x1C: "xori", 0x34: "andi", 0x17: "daddiu"}
LOGIC = {"ori", "xori", "andi"}                                            # constants without a sign, written in hex
MEM = {0x05: ("lbu", 1), 0x06: ("sb", 1), 0x07: ("lb", 1), 0x0D: ("lhu", 2), 0x0E: ("sh", 2), 0x0F: ("lh", 2), 0x3E: ("sw", 4),
       0x3F: ("lw", 4), 0x36: ("sd", 8), 0x37: ("ld", 8), 0x26: ("swc1", 4), 0x27: ("lwc1", 4), 0x2E: ("sdc1", 8), 0x2F: ("ldc1", 8)}
WIDE = {"daddiu", "sd", "ld", "ldl", "ldr", "lld", "sdl", "sdr", "scd", "lwu", "ldp", "sdp", "ldm", "sdm", "ldc2", "sdc2"}
POOL32A3 = {0x110: "add", 0x150: "addu", 0x190: "sub", 0x1D0: "subu", 0x210: "mul", 0x250: "and", 0x290: "or", 0x2D0: "nor",
            0x310: "xor", 0x350: "slt", 0x390: "sltu", 0x018: "movn", 0x058: "movz"}
SHIFT = {0x000: "sll", 0x040: "srl", 0x080: "sra", 0x0C0: "ror"}
SHIFTV = {0x010: "sllv", 0x050: "srlv", 0x090: "srav", 0x0D0: "rorv"}
TRAP = {0x00: "teq", 0x08: "tge", 0x10: "tgeu", 0x20: "tlt", 0x28: "tltu", 0x30: "tne"}
AXF_TWO = {0x2B3C: "seb", 0x3B3C: "seh", 0x4B3C: "clo", 0x5B3C: "clz", 0x7B3C: "wsbh"}
AXF_MUL = {0x8B3C: "mult", 0x9B3C: "multu", 0xCB3C: "madd", 0xDB3C: "maddu", 0xEB3C: "msub", 0xFB3C: "msubu"}
AXF_ACC = {0x0CBC: "mult", 0x1CBC: "multu", 0x0ABC: "madd", 0x1ABC: "maddu", 0x2ABC: "msub", 0x3ABC: "msubu"}
AXF_JALR = {0x0F3C: "jalr", 0x1F3C: "jalr.hb", 0x4F3C: "jalrs", 0x5F3C: "jalrs.hb"}
AXF_HILO = {0x0D7C: "mfhi", 0x1D7C: "mflo", 0x2D7C: "mthi", 0x3D7C: "mtlo"}
AXF_HILO_AC = {0x007C: "mfhi", 0x107C: "mflo", 0x207C: "mthi", 0x307C: "mtlo"}
AXF_ALONE = {0xF37C: "eret", 0xE37C: "deret", 0x037C: "tlbp", 0x137C: "tlbr", 0x237C: "tlbwi", 0x337C: "tlbwr", 0x437C: "tlbinv",
             0x537C: "tlbinvf"}
AXF_CODE = {0x8B7C: "syscall", 0x937C: "wait", 0xDB7C: "sdbbp"}
POOL32B = {0x0: ("lwc2", 4), 0x1: ("lwp", 8), 0x2: ("ldc2", 8), 0x4: ("ldp", 16), 0x5: ("lwm", 4), 0x6: ("cache", 4), 0x7: ("ldm", 8),
           0x8: ("swc2", 4), 0x9: ("swp", 8), 0xA: ("sdc2", 8), 0xC: ("sdp", 16), 0xD: ("swm", 4), 0xF: ("sdm", 8)}
POOL32C = {0x0: ("lwl", 4), 0x1: ("lwr", 4), 0x2: ("pref", 4), 0x3: ("ll", 4), 0x4: ("ldl", 8), 0x5: ("ldr", 8), 0x7: ("lld", 8),
           0x8: ("swl", 4), 0x9: ("swr", 4), 0xB: ("sc", 4), 0xC: ("sdl", 8), 0xD: ("sdr", 8), 0xE: ("lwu", 4), 0xF: ("scd", 8)}
EVA_LOAD = ("lbue", "lhue", "lwle", "lwre", "lbe", "lhe", "lle", "lwe")
EVA_STORE = ("swle", "swre", "prefe", "cachee", "sbe", "she", "sce", "swe")
POOL32I_BRANCH = {0x00: "bltz", 0x01: "bltzal", 0x02: "bgez", 0x03: "bgezal", 0x04: "blez", 0x05: "bnezc", 0x06: "bgtz", 0x07: "beqzc",
                  0x11: "bltzals", 0x13: "bgezals"}
POOL32I_ALONE = {0x02: "b", 0x03: "bal", 0x07: "bc", 0x13: "bals"}         # the forms with register 0
POOL32I_TRAP = {0x08: "tlti", 0x09: "tgei", 0x0A: "tltiu", 0x0B: "tgeiu", 0x0C: "tnei", 0x0E: "teqi"}
POOL32I_CC = {0x14: "bc2f", 0x15: "bc2t", 0x1C: "bc1f", 0x1D: "bc1t", 0x1B: "bposge32"}


def _list(code: int) -> str:
    """The register list of lwm32 and swm32: the low 4 bits count s0, s1 ... (s8 is fp), bit 4 adds ra."""
    n, ra = code & 15, code >> 4 & 1
    if n > 9 or not n and not ra:
        raise Unknown
    names = ["s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8"]
    part = "" if not n else names[0] if n == 1 else f"s0-{names[n - 1]}" if n <= 8 else "s0-s7,s8"
    return ",".join(x for x in (part, "ra" if ra else "") if x)


def _long(w: int, pc: int, bits: int = 32) -> tuple:
    op, hi_reg, lo_reg = w >> 26, w >> 21 & 31, w >> 16 & 31
    full = (1 << bits) - 1
    imm = s(w & 0xFFFF, 16)
    rt, rs = O32[hi_reg], O32[lo_reg]
    goal = Target(pc + 4 + (imm << 1) & full)
    if op in IMM:
        name = IMM[op]
        if name in WIDE and bits == 32:
            raise Unknown
        if lo_reg == 0 and name in ("addiu", "ori"):
            return "li", [rt, Num(w & 0xFFFF, True) if name == "ori" else Num(imm)]
        return name, [rt, rs, Num(w & 0xFFFF, True) if name in LOGIC else Num(imm)]
    if op in MEM:
        name, size = MEM[op]
        if name in WIDE and bits == 32:
            raise Unknown
        reg = Shown(f"$f{hi_reg}") if name.endswith("c1") else rt
        return name, [reg, _at(rs, imm, size)]
    if op in (0x25, 0x2D):                                                 # beq, bne (and beqz, bnez, b)
        name = ("beq", "bne")[op == 0x2D]
        if hi_reg == 0:
            return ("b", [goal]) if lo_reg == 0 and op == 0x25 else (name + "z", [rs, goal])
        return name, [rs, rt, goal]
    if op in (0x35, 0x3D, 0x1D):                                           # j, jal, jals: 26 bits, half words
        return {0x35: "j", 0x3D: "jal", 0x1D: "jals"}[op], [Target((pc + 4 & ~0x7FFFFFF | (w & 0x3FFFFFF) << 1) & full)]
    if op == 0x3C:                                                         # jalx: into ordinary MIPS code, whole words
        return "jalx", [Target((pc + 4 & ~0xFFFFFFF | (w & 0x3FFFFFF) << 2) & full)]
    if op == 0x1E:                                                         # addiupc
        return "addiu", [R3[w >> 23 & 7], Shown("$pc"), Num(s(w & 0x7FFFFF, 23) << 2)]
    if op == 0x10:
        return _pool32i(w, pc, full)
    if op == 0x00:
        return _pool32a(w)
    if op == 0x15:
        return pool32f(w, O32, bits)
    if op == 0x16 and bits == 64:
        return _pool32s(w)
    if op == 0x20 and hi_reg in MSA_BRANCH:                                # MSA branches
        return MSA_BRANCH[hi_reg], [Shown(f"$w{lo_reg}"), goal]
    if op == 0x08 and w >> 12 & 15 in (0x3, 0xB) and not w >> 24 & 3:     # aset, aclr (MCU): a bit number, a place
        return ("aset", "aclr")[w >> 15 & 1], [Num(w >> 21 & 7, True), _at(rs, s(w & 0xFFF, 12), 1)]
    if op == 0x18 and w >> 12 & 15 in (0x6, 0xA):                         # EVA: loads and stores of the user space, 9-bit offsets
        name = (EVA_LOAD if w >> 12 & 15 == 0x6 else EVA_STORE)[w >> 9 & 7]
        place = _at(rs, s(w & 0x1FF, 9), 4)
        return name, [Num(hi_reg, True) if name in ("prefe", "cachee") else rt, place]
    if op in (0x08, 0x18):
        table = POOL32B if op == 0x08 else POOL32C
        name, size = table[w >> 12 & 15]                                   # KeyError: not read
        if name in WIDE and bits == 32:
            raise Unknown
        place = _at(rs, s(w & 0xFFF, 12), size)
        if name in ("lwm", "swm", "ldm", "sdm"):
            return name, [Shown(_list(hi_reg)), place]
        if name in ("cache", "pref"):
            return name, [Num(hi_reg, True), place]
        if name.endswith("c2"):
            return name, [Shown(f"${hi_reg}"), place]
        return name, [rt, place]
    raise Unknown


def _pool32i(w: int, pc: int, full: int) -> tuple:
    minor, reg, imm = w >> 21 & 31, w >> 16 & 31, s(w & 0xFFFF, 16)
    goal = Target(pc + 4 + (imm << 1) & full)
    if minor in POOL32I_BRANCH:
        if reg == 0 and minor in POOL32I_ALONE:
            return POOL32I_ALONE[minor], [goal]
        return POOL32I_BRANCH[minor], [O32[reg], goal]
    if minor in POOL32I_TRAP:
        return POOL32I_TRAP[minor], [O32[reg], Num(imm)]
    if minor == 0x0D:
        return "lui", [O32[reg], Num(w & 0xFFFF, True)]
    if minor == 0x10:
        return "synci", [_at(O32[reg], imm, 4)]
    if minor in POOL32I_CC and reg == 0:
        return POOL32I_CC[minor], [goal]
    raise Unknown


LONG_SHIFT = {0x000: "dsll", 0x040: "dsrl", 0x080: "dsra", 0x0C0: "dror", 0x008: "dsll32", 0x048: "dsrl32", 0x088: "dsra32", 0x0C8: "dror32"}
LONG_SHIFTV = {0x010: "dsllv", 0x050: "dsrlv", 0x090: "dsrav", 0x0D0: "drorv"}
LONG_THREE = {0x110: "dadd", 0x150: "daddu", 0x190: "dsub", 0x1D0: "dsubu"}
LONG_TWO = {0x4B3C: "dclo", 0x5B3C: "dclz", 0x7B3C: "dsbh", 0xFB3C: "dshd"}
LONG_MUL = {0x8B3C: "dmult", 0x9B3C: "dmultu", 0xAB3C: "ddiv", 0xBB3C: "ddivu"}
LONG_C0 = {0x0FC: "dmfc0", 0x2FC: "dmtc0", 0x4FC: "dmfgc0", 0x6FC: "dmtgc0"}
LONG_BITS = {0x2C: ("dext", 0, 0), 0x24: ("dext", 0, 32), 0x14: ("dext", 32, 0), 0x0C: ("dins", 0, 0), 0x04: ("dins", 0, 32), 0x34: ("dins", 32, 32)}      # what is added to place and size


def _pool32s(w: int) -> tuple:
    """The words of 64-bit processors (reva-final-08)."""
    rt, rs, rd, five = O32[w >> 21 & 31], O32[w >> 16 & 31], O32[w >> 11 & 31], w >> 11 & 31
    code, low = w & 0x7FF, w & 0xFFFF
    if code in LONG_SHIFT:
        return LONG_SHIFT[code], [rt, rs, Num(five, True)]
    if code in LONG_SHIFTV:
        return LONG_SHIFTV[code], [rd, rt, rs]
    if code in LONG_THREE:
        name = LONG_THREE[code]
        if name == "daddu" and rt == "zero":
            return "move", [rd, rs]
        if name[:4] == "dsub" and rs == "zero":
            return "dneg" + name[4:], [rd, rt]
        return name, [rd, rs, rt]
    if w & 0x3F in LONG_BITS:
        name, more, wide = LONG_BITS[w & 0x3F]
        at = (w >> 6 & 31) + more
        return name, [rt, rs, Num(at, True), Num(five + wide + 1 if name == "dext" else five + wide + 1 - at & 0xFFFFFFFF, True)]
    if w & 0x3F == 0x1C:
        return "daddi", [rt, rs, Num(s(w >> 6 & 0x3FF, 10))]
    if w & 0x73F == 0x20:
        return "dlsa", [rd, rs, rt, Num((w >> 6 & 3) + 1, True)]
    if low in LONG_TWO:
        return LONG_TWO[low], [rt, rs]
    if low in LONG_MUL:
        return LONG_MUL[low], [Shown("zero"), rs, rt] if "div" in LONG_MUL[low] else [rs, rt]
    if code in LONG_C0 and not w >> 14 & 3:
        return LONG_C0[code], [rt, Shown(f"${w >> 16 & 31}")] + ([Shown(str(w >> 11 & 7))] if w >> 11 & 7 else [])
    raise Unknown


def _pool32a(w: int) -> tuple:
    rt, rs, rd = O32[w >> 21 & 31], O32[w >> 16 & 31], O32[w >> 11 & 31]
    minor, low = w & 0x7FF, w & 0xFFFF                                       # bit 10 belongs to the sub-code
    if minor in POOL32A3:                                                  # objdump's short forms: move, not, neg, negu
        name = POOL32A3[minor]
        if name in ("addu", "or") and rt == "zero":
            return "move", [rd, rs]
        if name == "nor" and rt == "zero":
            return "not", [rd, rs]
        if name in ("sub", "subu") and rs == "zero":
            return ("neg", "negu")[name == "subu"], [rd, rt]
        return name, [rd, rs, rt]
    if minor in SHIFT and not w >> 10 & 1:
        if w in (0, 0x0800, 0x1800, 0x2800):
            return {0: "nop", 0x0800: "ssnop", 0x1800: "ehb", 0x2800: "pause"}[w], []
        return SHIFT[minor], [rt, rs, Num(w >> 11 & 31, True)]
    if minor in SHIFTV:
        return SHIFTV[minor], [rd, rt, rs]
    if minor == 0x118:
        return "lwxs", [rd, Shown(f"{rt}({rs})")]
    if w & 0x73F == 0x20:                                                  # lsa
        return "lsa", [rd, rs, rt, Num((w >> 6 & 3) + 1, True)]
    if w & 0x3F in (0x2C, 0x0C):                                           # ext, ins
        pos, top = w >> 6 & 31, w >> 11 & 31
        size = top + 1 if w & 0x3F == 0x2C else top - pos + 1 & 0xFFFFFFFF
        return ("ext" if w & 0x3F == 0x2C else "ins"), [rt, rs, Num(pos, True), Num(size, True)]
    if w & 0x3F == 0x07:                                                   # break: two codes
        one, two = w >> 16 & 0x3FF, w >> 6 & 0x3FF
        return "break", ([Num(one, True)] if one or two else []) + ([Num(two, True)] if two else [])
    if w & 0x3F != 0x3C:
        raise Unknown
    if w >> 6 & 63 in TRAP:                                                # teq ... with a 4-bit code
        code = w >> 12 & 15
        return TRAP[w >> 6 & 63], [rs, rt] + ([Num(code, True)] if code else [])
    if low in AXF_TWO:
        return AXF_TWO[low], [rt, rs]
    if low in AXF_MUL:
        return AXF_MUL[low], [rs, rt]
    if low & 0x3FFF in AXF_ACC:
        return AXF_ACC[low & 0x3FFF], [Shown(f"$ac{low >> 14}"), rs, rt]
    if low in (0xAB3C, 0xBB3C):
        return ("div", "divu")[low == 0xBB3C], [Shown("zero"), rs, rt]
    if low in AXF_JALR:
        name = AXF_JALR[low]
        if rt == "zero":
            return name.replace("jal", "j"), [rs]
        return (name, [rs]) if rt == "ra" else (name, [rt, rs])
    if low == 0x6B3C:
        return "rdhwr", [rt, Shown(f"${w >> 16 & 31}")]
    if rt != "zero" and (low in AXF_HILO or low & 0x3FFF in AXF_HILO_AC or low in (0x477C, 0x577C, 0x6B7C)):
        raise Unknown                                                      # these leave the first register field empty
    if low in AXF_HILO:                                                    # mfhi, mflo, mthi, mtlo
        return AXF_HILO[low], [rs]
    if low & 0x3FFF in AXF_HILO_AC:
        return AXF_HILO_AC[low & 0x3FFF], [rs, Shown(f"$ac{low >> 14}")]
    if low in (0x477C, 0x577C):                                            # di, ei
        return ("di", "ei")[low == 0x577C], [rs] if rs != "zero" else []
    if low == 0x6B7C:                                                      # sync and its kind
        return "sync", [Num(w >> 16 & 31, True)] if w >> 16 & 31 else []
    if low in (0xE17C, 0xF17C):
        return ("rdpgpr", "wrpgpr")[low == 0xF17C], [rt, rs]
    if low in AXF_ALONE and not w >> 16 & 0x3FF:
        return AXF_ALONE[low], []
    if low in AXF_CODE:
        code = w >> 16 & 0x3FF
        return AXF_CODE[low], [Num(code, True)] if code else []
    if low & 0x7FF in (0x0FC, 0x2FC, 0x0F4, 0x2F4) and not w >> 14 & 3:  # mfc0, mtc0, mfhc0, mthc0 with a select
        sel = w >> 11 & 7
        name = {0x0FC: "mfc0", 0x2FC: "mtc0", 0x0F4: "mfhc0", 0x2F4: "mthc0"}[low & 0x7FF]
        return name, [rt, Shown(f"${w >> 16 & 31}")] + ([Shown(str(sel))] if sel else [])
    raise Unknown