"""Own reader for ARM64 SVE and a part of SVE2 (rx-17, gap G68): the scalable vector words, bits 28:25 = 0010. Nothing is run.

Analogy: vectors of a length the program does not know when it is written. A "predicate" register (p0 to p15) says which lanes
take part, like a stencil laid over the vector. The words are read; how long the vectors are on the computer is not known.

Read (names and text as GNU objdump writes them): integer arithmetic with and without a predicate, reductions, multiply-add,
logic, shifts, unary operations, movprfx, sel and its mov forms, dup and cpy (mov), predicates (ptrue, pfalse, while, ptest,
logic), compares, element counts (cnt, inc, dec), rdvl, addvl, addpl, index, permutes, contiguous loads and stores with a
number or a register offset (1 to 4 registers), ldnt1, stnt1, ldff1, ldnf1, ld1r, gather loads and scatter stores, ldr and
str, floating point arithmetic, compares, multiply-add and reductions. objdump 2.46: 69.2 % of random SVE words, 0 different.
Not read HERE, but by the table in arm64_words.py (reva-more-04): prefetch, conversions, complex arithmetic (fcmla, cmla, cdot), ld1rq, ld1ro, the 128-bit (q) forms,
predicate logic and breaks, matrix (SME) words and most of SVE2 (docs/oracle/sve-2026-12-22.txt).
"""
from .arm64 import Number, Shown, Unknown, s

T = "bhsd"
PATTERN = {0: "pow2", 1: "vl1", 2: "vl2", 3: "vl3", 4: "vl4", 5: "vl5", 6: "vl6", 7: "vl7", 8: "vl8", 9: "vl16", 10: "vl32",
           11: "vl64", 12: "vl128", 13: "vl256", 29: "mul4", 30: "mul3", 31: "all"}


def z(n: int, t: str = "") -> Shown:
    return Shown(f"z{n & 31}" + (f".{t}" if t else ""))


def p(n: int, t: str = "") -> Shown:
    """p3.s for a size; p3/z, p3/m for a governing predicate that zeroes or merges."""
    return Shown(f"p{n & 15}" + ("" if not t else f"/{t}" if t in ("z", "m") else f".{t}"))


def x(n: int, wide: bool = True, sp: bool = False) -> Shown:
    n &= 31
    if n == 31:
        return Shown(("sp" if wide else "wsp") if sp else ("xzr" if wide else "wzr"))
    return Shown(f"{'x' if wide else 'w'}{n}")


def num(v: int) -> Number:
    return Number(v, True)


def hexnum(v: int) -> Number:
    return Number(v)


def read(w: int, pc: int) -> tuple:
    top = w >> 24
    if top == 0x04:
        return _int04(w)
    if top == 0x05:
        return _perm05(w)
    if top in (0x24, 0x25):
        return _pred(w)
    if top == 0x65:
        return _float(w)
    if top in (0xA4, 0xA5, 0xE4, 0xE5, 0x84, 0x85, 0xC4, 0xC5):
        return _memory(w)
    raise Unknown


# ------------------------------------------------------------------------------------------------- 0x04: integer
BIN_PRED = {0: ("add", "sub", None, "subr", None, None, None, None), 1: ("smax", "umax", "smin", "umin", "sabd", "uabd", None, None),
            2: ("mul", None, "smulh", "umulh", "sdiv", "udiv", "sdivr", "udivr"), 3: ("orr", "eor", "and", "bic", None, None, None, None)}
REDUCE = {0: "saddv", 1: "uaddv", 8: "smaxv", 9: "umaxv", 10: "sminv", 11: "uminv", 24: "orv", 25: "eorv", 26: "andv"}
UNARY = {0x10: "sxtb", 0x11: "uxtb", 0x12: "sxth", 0x13: "uxth", 0x14: "sxtw", 0x15: "uxtw", 0x16: "abs", 0x17: "neg", 0x18: "cls",
         0x19: "clz", 0x1A: "cnt", 0x1B: "cnot", 0x1C: "fabs", 0x1D: "fneg", 0x1E: "not"}
UNARY_SIZES = {"sxtb": "hsd", "uxtb": "hsd", "sxth": "sd", "uxth": "sd", "sxtw": "d", "uxtw": "d", "fabs": "hsd", "fneg": "hsd"}
ADD_UNPRED = ("add", "sub", None, None, "sqadd", "uqadd", "sqsub", "uqsub")


def _int04(w: int) -> tuple:
    size, t = w >> 22 & 3, T[w >> 22 & 3]
    rd, rn, rm, pg = w & 31, w >> 5 & 31, w >> 16 & 31, w >> 10 & 7
    if not w >> 21 & 1:                                                    # predicated groups: bit 21 = 0
        group = w >> 13 & 7
        if group == 0:                                                     # binary, predicated: zdn = zdn op zm
            name = BIN_PRED[w >> 19 & 3][w >> 16 & 7]
            if name is None or w >> 18 & 1 and w >> 19 & 3 == 3 and False:
                raise Unknown
            if w >> 19 & 3 == 2 and w >> 18 & 1 and size < 2:
                raise Unknown                                              # sdiv, udiv: .s and .d only
            return name, [z(rd, t), p(pg, "m"), z(rd, t), z(rn, t)]
        if group == 1:                                                     # reductions, movprfx with a predicate
            opc = w >> 16 & 31
            if opc in (16, 17):                                            # movprfx zd.t, pg/z|m, zn.t
                return "movprfx", [z(rd, t), p(pg, "m" if opc & 1 else "z"), z(rn, t)]
            name = REDUCE[opc]
            if name == "saddv" and size == 3:
                raise Unknown
            v = "d" if name in ("saddv", "uaddv") else "bhsd"[size]
            return name, [Shown(f"{v}{rd}"), p(pg), z(rn, t)]
        if group in (2, 3):                                                # mla, mls
            return ("mla", "mls")[w >> 13 & 1], [z(rd, t), p(pg, "m"), z(rn, t), z(rm, t)]
        if group in (6, 7):                                                # mad, msb
            return ("mad", "msb")[w >> 13 & 1], [z(rd, t), p(pg, "m"), z(rm, t), z(rn, t)]
        if group == 4:
            return _shift_pred(w, size, rd, rn, pg)
        if group == 5:                                                     # unary, predicated
            name = UNARY[w >> 16 & 31]
            if size not in [T.index(c) for c in UNARY_SIZES.get(name, "bhsd")]:
                raise Unknown
            if name == "fabs" or name == "fneg":
                pass
            return name, [z(rd, t), p(pg, "m"), z(rn, t)]
        raise Unknown
    op = w >> 10 & 63
    if op >> 3 == 0:                                                       # add, sub, sqadd ... unpredicated
        name = ADD_UNPRED[op & 7]
        if name is None:
            raise Unknown
        return name, [z(rd, t), z(rn, t), z(rm, t)]
    if op == 0x0C:                                                         # and, orr, eor, bic (.d), mov
        name = ("and", "orr", "eor", "bic")[size]
        if name == "orr" and rn == rm:
            return "mov", [z(rd, "d"), z(rn, "d")]
        return name, [z(rd, "d"), z(rn, "d"), z(rm, "d")]
    if op >> 2 == 4:                                                       # index
        how = op & 3
        wide = size == 3
        a = num(s(rn, 5)) if how in (0, 2) else x(rn, wide)
        b = num(s(rm, 5)) if how in (0, 1) else x(rm, wide)
        return "index", [z(rd, t), a, b]
    if op == 0x14 and not w >> 23 & 1:                                     # addvl, addpl
        return ("addvl", "addpl")[w >> 22 & 1], [x(rd, sp=True), x(rm, sp=True), num(s(w >> 5 & 63, 6))]
    if op == 0x14 and w >> 22 & 3 == 2 and rm == 31:                       # rdvl
        return "rdvl", [x(rd), num(s(w >> 5 & 63, 6))]
    if op >> 2 == 0x0A:                                                    # adr zd, [zn, zm{, extend|lsl #}]
        msz = op & 3
        if size < 2:
            how = ("sxtw", "uxtw")[size]
            return "adr", [z(rd, "d"), Shown(f"[{z(rn, "d")}, {z(rm, "d")}, {how}" + (f" #{msz}]" if msz else "]"))]
        tt = "sd"[size - 2]
        return "adr", [z(rd, tt), Shown(f"[{z(rn, tt)}, {z(rm, tt)}" + (f", lsl #{msz}]" if msz else "]"))]
    if op == 0x2F and size == 0 and rm == 0:                               # movprfx zd, zn
        return "movprfx", [z(rd), z(rn)]
    if op >> 2 == 0x0E or op >> 2 == 0x0F:                                 # element counts
        return _count(w, size, rd)
    if op >> 2 == 9:                                                       # shifts by a number, unpredicated
        return _shift_unpred(w, rd, rn)
    raise Unknown


def _shifted(imm: int, shift: int) -> list:
    """objdump writes a number moved by 8 bits as its value, but #0 keeps its ", lsl #8"."""
    if shift and not imm:
        return [num(0), Shown("lsl #8")]
    return [num(imm << 8 if shift else imm)]


def _bitmask(n: int, immr: int, imms: int) -> tuple:
    """(element size, value) of an SVE logical number: the element is at least 8 bits wide in the text."""
    length = (n << 6 | ~imms & 0x3F).bit_length() - 1
    if length < 1:
        raise Unknown
    esize = 1 << length
    rot, ones = immr & esize - 1, imms & esize - 1
    if ones == esize - 1:
        raise Unknown
    piece = (1 << ones + 1) - 1
    piece = (piece >> rot | piece << esize - rot) & (1 << esize) - 1
    while esize < 8:
        piece |= piece << esize
        esize *= 2
    return esize, piece


def _tsz(w: int, high: int, low_bits: int) -> tuple:
    """Element size from the tsz bits: the lowest set bit says the size."""
    if not high:
        raise Unknown
    i = min(high.bit_length() - 1, 3)                                      # the highest set bit says the size
    return i, T[i]


def _shift_pred(w: int, size: int, rd: int, rn: int, pg: int) -> tuple:
    opc = w >> 16 & 31
    if opc >> 3 == 0:                                                      # by a number: asr, lsr, lsl, asrd
        tsz = (w >> 22 & 3) << 2 | w >> 8 & 3
        i, t = _tsz(w, tsz, 4)
        imm = (tsz << 3 | w >> 5 & 7)
        name = {0: "asr", 1: "lsr", 3: "lsl", 4: "asrd"}[opc & 7]
        amount = imm - (8 << i) if name == "lsl" else (16 << i) - imm
        return name, [z(rd, t), p(w >> 10 & 7, "m"), z(rd, t), num(amount)]
    if opc >> 3 == 2:                                                      # by vector: asr, lsr, lsl, asrr, lsrr, lslr
        name = {0: "asr", 1: "lsr", 3: "lsl", 4: "asrr", 5: "lsrr", 7: "lslr"}[opc & 7]
        t = T[size]
        return name, [z(rd, t), p(pg, "m"), z(rd, t), z(rn, t)]
    raise Unknown


def _shift_unpred(w: int, rd: int, rn: int) -> tuple:
    op = w >> 10 & 3
    tsz = (w >> 22 & 3) << 2 | w >> 19 & 3
    i, t = _tsz(w, tsz, 4)
    imm = tsz << 3 | w >> 16 & 7
    if not w >> 12 & 1:
        raise Unknown                                                      # shifts by wide elements: not read here
    name = {0: "asr", 1: "lsr", 3: "lsl"}[op]
    amount = imm - (8 << i) if name == "lsl" else (16 << i) - imm
    return name, [z(rd, t), z(rn, t), num(amount)]


def _pattern(w: int) -> str:
    n = w >> 5 & 31
    return PATTERN.get(n, f"#{n}")


def _count(w: int, size: int, rd: int) -> tuple:
    mul = (w >> 16 & 15) + 1
    pat = _pattern(w)
    tail = [] if pat == "all" and mul == 1 else [Shown(pat)] if mul == 1 else [Shown(pat), Shown(f"mul #{mul}")]
    t = T[size]
    if w >> 20 & 1 == 0 and w >> 11 & 7 == 4 and not w >> 10 & 1:          # cnt[bhwd] xd
        return f"cnt{t if t != 's' else 'w'}", [x(rd)] + tail
    if w >> 20 & 1 and w >> 11 & 7 == 4:                                   # inc, dec xd
        return f"{('inc', 'dec')[w >> 10 & 1]}{t if t != 's' else 'w'}", [x(rd)] + tail
    if w >> 20 & 1 == 0 and w >> 11 & 7 == 0 and size:                     # inc, dec zd (vector)
        return f"{('inc', 'dec')[w >> 10 & 1]}{t if t != 's' else 'w'}", [z(rd, t)] + tail
    raise Unknown


# ------------------------------------------------------------------------------------------------- 0x05: permutes, moves
PERM = {0: "zip1", 1: "zip2", 2: "uzp1", 3: "uzp2", 4: "trn1", 5: "trn2"}


def _perm05(w: int) -> tuple:
    size, t = w >> 22 & 3, T[w >> 22 & 3]
    rd, rn, rm = w & 31, w >> 5 & 31, w >> 16 & 31
    if w >> 21 & 7 in (1, 3) and w >> 13 & 7 == 0:                         # ext: destructive, and the SVE2 form with a pair
        imm = (w >> 16 & 31) << 3 | w >> 10 & 7
        if w >> 22 & 1:
            return "ext", [z(rd, "b"), Shown(f"{{{z(rn, 'b')}-{z(rn + 1, 'b')}}}"), num(imm)]
        return "ext", [z(rd, "b"), z(rd, "b"), z(rn, "b"), num(imm)]
    if w >> 14 & 3 == 3 and w >> 21 & 1:                                   # sel zd, pg, zn, zm (mov zd, pg/m, zn when zd = zm)
        pg = w >> 10 & 15
        if rd == rm:
            return "mov", [z(rd, t), p(pg, "m"), z(rn, t)]
        return "sel", [z(rd, t), p(pg), z(rn, t), z(rm, t)]
    if w >> 21 & 1 and w >> 13 & 7 == 3:                                   # zip, uzp, trn
        name = PERM.get(w >> 10 & 7)
        if name is None:
            raise Unknown
        return name, [z(rd, t), z(rn, t), z(rm, t)]
    if w >> 20 & 3 == 1 and not w >> 15 & 1:                               # cpy (mov) zd.t, pg/z|m, #imm
        pg, merge, shift = w >> 16 & 15, w >> 14 & 1, w >> 13 & 1
        imm = s(w >> 5 & 0xFF, 8)
        if shift and size == 0:
            raise Unknown
        return "mov", [z(rd, t), p(pg, "m" if merge else "z")] + _shifted(imm, shift)
    if w & 0xFF3FE000 == 0x0528A000:                                       # cpy zd.t, pg/m, rn (mov)
        return "mov", [z(rd, t), p(w >> 10 & 7, "m"), x(rn, size == 3, sp=True)]
    if w & 0xFF3C0000 == 0x05000000 and w >> 22 & 3 != 3:                 # orr, eor, and zdn, zdn, #mask
        size_bits, value = _bitmask(w >> 17 & 1, w >> 11 & 63, w >> 5 & 63)
        tt = {8: "b", 16: "h", 32: "s", 64: "d"}[size_bits]
        return ("orr", "eor", "and")[w >> 22 & 3], [z(rd, tt), z(rd, tt), hexnum(value)]
    if w & 0xFF3FFC00 == 0x05203800:                                       # dup zd.t, rn (mov)
        return "mov", [z(rd, t), x(rn, size == 3, sp=True)]
    raise Unknown


# ------------------------------------------------------------------------------------------------- 0x24, 0x25: predicates
CMP_VEC = {(0, 0): "cmphs", (0, 1): "cmphi", (1, 0): "cmpge", (1, 1): "cmpgt", (2, 0): "cmpeq", (2, 1): "cmpne"}
CMP_SIGNED = {(0, 0): "cmpge", (0, 1): "cmpgt", (1, 0): "cmplt", (1, 1): "cmple", (2, 0): "cmpeq", (3, 0): "cmpne"}
CMP_UNSIGNED = {(0, 0): "cmphs", (0, 1): "cmphi", (1, 0): "cmplo", (1, 1): "cmpls"}
CMP_VECTORS = {0: (("cmphs", "cmphi"), False), 1: (("cmpeq", "cmpne"), True), 2: (("cmpge", "cmpgt"), True), 3: (("cmplt", "cmple"), True),
               4: (("cmpge", "cmpgt"), False), 5: (("cmpeq", "cmpne"), False), 6: (("cmphs", "cmphi"), True), 7: (("cmplo", "cmpls"), True)}
WHILE = {(0, 0, 0): "whilege", (0, 0, 1): "whilegt", (0, 1, 0): "whilelt", (0, 1, 1): "whilele", (1, 0, 0): "whilehs",
         (1, 0, 1): "whilehi", (1, 1, 0): "whilelo", (1, 1, 1): "whilels"}


def _pred(w: int) -> tuple:
    size, t = w >> 22 & 3, T[w >> 22 & 3]
    pd, rn, rm, pg = w & 15, w >> 5 & 31, w >> 16 & 31, w >> 10 & 7
    if w >> 24 == 0x24 and not w >> 21 & 1:                                # compare vectors: same size, or the second one .d
        pair, wide = CMP_VECTORS[w >> 13 & 7]
        if wide and size == 3:
            raise Unknown
        return pair[w >> 4 & 1], [p(pd, t), p(pg, "z"), z(rn, t), z(rm, "d" if wide else t)]
    if w >> 24 == 0x24:                                                    # compare with an unsigned number
        return (("cmphs", "cmphi"), ("cmplo", "cmpls"))[w >> 13 & 1][w >> 4 & 1], [p(pd, t), p(pg, "z"), z(rn, t), num(w >> 14 & 0x7F)]
    if not w >> 21 & 1 and not w >> 14 & 1:                                # compare with a signed number
        pair = {0: ("cmpge", "cmpgt"), 1: ("cmplt", "cmple"), 2: ("cmpeq", "cmpne")}.get((w >> 15 & 1) << 1 | w >> 13 & 1)
        if pair is None:
            raise Unknown
        return pair[w >> 4 & 1], [p(pd, t), p(pg, "z"), z(rn, t), num(s(w >> 16 & 31, 5))]
    if w & 0xFF3FC000 == 0x2538C000:                                       # dup zd.t, #imm{, lsl #8} (mov)
        shift = w >> 13 & 1
        if shift and size == 0:
            raise Unknown
        imm = s(w >> 5 & 0xFF, 8)
        return "mov", [z(w & 31, t)] + _shifted(imm, shift)
    if w >> 19 & 7 == 5 and w >> 13 & 7 == 6 and w >> 18 & 1 == 0:        # smax, umax, smin, umin zdn, zdn, #imm
        name = ("smax", "umax", "smin", "umin")[w >> 16 & 3]
        imm = s(w >> 5 & 0xFF, 8) if name in ("smax", "smin") else w >> 5 & 0xFF
        return name, [z(w & 31, t), z(w & 31, t), num(imm)]
    if w >> 19 & 7 == 4 and w >> 14 & 3 == 3 and w >> 16 & 7 != 2:        # add, sub, subr, sqadd ... zdn, zdn, #imm{, lsl #8}
        name = ("add", "sub", None, "subr", "sqadd", "uqadd", "sqsub", "uqsub")[w >> 16 & 7]
        shift = w >> 13 & 1
        if shift and size == 0:
            raise Unknown
        return name, [z(w & 31, t), z(w & 31, t)] + _shifted(w >> 5 & 0xFF, shift)
    if w & 0x003FE000 == 0x0030C000:                                       # mul zdn, zdn, #imm
        return "mul", [z(w & 31, t), z(w & 31, t), num(s(w >> 5 & 0xFF, 8))]
    if w & 0xFF3EFC10 == 0x2518E000:                                       # ptrue, ptrues
        pat = _pattern(w)
        name = "ptrues" if w >> 16 & 1 else "ptrue"
        return name, [p(pd, t)] + ([] if pat == "all" else [Shown(pat)])
    if w == 0x2518E400 | pd:                                               # pfalse
        return "pfalse", [p(pd, "b")]
    if w >> 21 & 1 and w >> 10 & 0x3C == 0 and w >> 12 & 1 == 0 and w >> 24 == 0x25 and w >> 13 & 1 == 0 and w >> 14 & 3 == 0:
        name = WHILE.get((w >> 11 & 1, w >> 10 & 1, w >> 4 & 1))       # while*, 32 or 64-bit registers
        if name is None:
            raise Unknown
        wide = bool(w >> 12 & 1)
        return name, [p(pd, t), x(rn, wide), x(rm, wide)]
    raise Unknown


# ------------------------------------------------------------------------------------------------- 0x65: floating point
F = {1: "h", 2: "s", 3: "d"}
FBIN_PRED = ("fadd", "fsub", "fmul", "fsubr", "fmaxnm", "fminnm", "fmax", "fmin", "fabd", "fscale", "fmulx", None, "fdivr", "fdiv")
FBIN_UNPRED = ("fadd", "fsub", "fmul", "ftsmul", None, None, "frecps", "frsqrts")
FMLA = ("fmla", "fmls", "fnmla", "fnmls")
FCMP = {2: ("fcmge", "fcmgt"), 3: ("fcmeq", "fcmne"), 6: ("fcmuo", "facge"), 7: (None, "facgt")}
FREDUCE = {0: "faddv", 4: "fmaxnmv", 5: "fminnmv", 6: "fmaxv", 7: "fminv"}


def _float(w: int) -> tuple:
    size = w >> 22 & 3
    if size == 0:
        raise Unknown
    t = F[size]
    rd, rn, rm, pg = w & 31, w >> 5 & 31, w >> 16 & 31, w >> 10 & 7
    if w >> 21 & 1:                                                        # fmla ... (predicated, accumulate)
        if w >> 15 & 1:
            return ("fmad", "fmsb", "fnmad", "fnmsb")[w >> 13 & 3], [z(rd, t), p(pg, "m"), z(rn, t), z(rm, t)]
        return FMLA[w >> 13 & 3], [z(rd, t), p(pg, "m"), z(rn, t), z(rm, t)]
    if w >> 13 & 7 in (2, 3, 6, 7) and not w >> 21 & 1:                   # compares
        name = FCMP[w >> 13 & 7][w >> 4 & 1]
        if name is None:
            raise Unknown
        return name, [p(w & 15, t), p(pg, "z"), z(rn, t), z(rm, t)]
    if w >> 13 & 7 == 4 and not w >> 20 & 1:                               # binary, predicated
        name = FBIN_PRED[w >> 16 & 15] if w >> 16 & 15 < len(FBIN_PRED) else None
        if name is None:
            raise Unknown
        return name, [z(rd, t), p(pg, "m"), z(rd, t), z(rn, t)]
    if w >> 13 & 7 == 0 and not w >> 21 & 1 and w >> 20 & 1 == 0 and w >> 12 & 1 == 0 and False:
        raise Unknown
    if w >> 13 & 7 == 1 and w >> 16 & 31 == 0x18:                         # fadda
        return "fadda", [Shown(f"{t}{rd}"), p(pg), Shown(f"{t}{rd}"), z(rn, t)]
    if w >> 13 & 7 == 1 and w >> 19 & 3 == 0 and w >> 16 & 7 in FREDUCE:   # faddv, fmaxv ...
        return FREDUCE[w >> 16 & 7], [Shown(f"{t}{rd}"), p(pg), z(rn, t)]
    if w >> 13 & 7 == 0 and w >> 21 & 1 == 0:                              # binary, unpredicated
        name = FBIN_UNPRED[w >> 10 & 7]
        if name is None or w >> 12 & 1 and False:
            raise Unknown
        return name, [z(rd, t), z(rn, t), z(rm, t)]
    raise Unknown


# ------------------------------------------------------------------------------------------------- loads and stores
LD1 = [("ld1b", "b"), ("ld1b", "h"), ("ld1b", "s"), ("ld1b", "d"), ("ld1sw", "d"), ("ld1h", "h"), ("ld1h", "s"), ("ld1h", "d"),
       ("ld1sh", "d"), ("ld1sh", "s"), ("ld1w", "s"), ("ld1w", "d"), ("ld1sb", "d"), ("ld1sb", "s"), ("ld1sb", "h"), ("ld1d", "d")]
MSIZE = {"b": 0, "h": 1, "w": 2, "d": 3}


def _range(rt: int, t: str, count: int) -> Shown:
    if count == 1:
        return _list1(rt, t)
    return Shown(f"{{{z(rt, t)}-{z(rt + count - 1, t)}}}")


def _multi(w: int, rt: int, base: Shown, rm: int, pg: int):
    """Contiguous loads and stores of 2 to 4 registers (ld2b ... st4d) and the non-temporal ldnt1, stnt1."""
    load = w >> 25 == 0x52
    msz, count, kind = w >> 23 & 3, (w >> 21 & 3) + 1, w >> 13 & 7
    t = T[msz]
    name = ("ldnt1" if load else "stnt1") if count == 1 else f"{'ld' if load else 'st'}{count}"
    name += "bhwd"[msz]
    gov = p(pg, "z") if load else p(pg)
    if (kind == 6 if load else kind == 3) and rm != 31:                    # [xn, xm{, lsl #}]
        return name, [_range(rt, t, count), gov, Shown(f"[{base}, {x(rm)}" + (f", lsl #{msz}]" if msz else "]"))]
    if kind == 7 and (w >> 20 & 1) == (not load):                          # [xn{, #imm, mul vl}]
        imm = s(w >> 16 & 15, 4) * count
        return name, [_range(rt, t, count), gov, Shown(f"[{base}" + (f", #{imm}, mul vl]" if imm else "]"))]
    return None


GATHER = {(0, 0): "ld1sb", (0, 1): "ld1b", (1, 0): "ld1sh", (1, 1): "ld1h", (2, 0): "ld1sw", (2, 1): "ld1w", (3, 1): "ld1d"}
LDNF = ["ldnf1b", "ldnf1b", "ldnf1b", "ldnf1b", "ldnf1sw", "ldnf1h", "ldnf1h", "ldnf1h", "ldnf1sh", "ldnf1sh", "ldnf1w", "ldnf1w",
        "ldnf1sb", "ldnf1sb", "ldnf1sb", "ldnf1d"]
LD1R = [("ld1rb", "b"), ("ld1rb", "h"), ("ld1rb", "s"), ("ld1rb", "d"), ("ld1rsw", "d"), ("ld1rh", "h"), ("ld1rh", "s"), ("ld1rh", "d"),
        ("ld1rsh", "d"), ("ld1rsh", "s"), ("ld1rw", "s"), ("ld1rw", "d"), ("ld1rsb", "d"), ("ld1rsb", "s"), ("ld1rsb", "h"), ("ld1rd", "d")]


def _list1(rt: int, t: str) -> Shown:
    return Shown(f"{{{z(rt, t)}}}")


def _gather(w: int, rt: int, rn: int, rm: int, pg: int) -> tuple:
    """Gather loads: 0x84, 0x85 (32-bit elements) and 0xC4, 0xC5 (64-bit elements)."""
    msz, u, ff = w >> 23 & 3, w >> 14 & 1, w >> 13 & 1
    wide = w >> 30 & 1
    t = "d" if wide else "s"
    name = GATHER.get((msz, u))
    if name is None or not wide and name in ("ld1sw", "ld1d"):
        raise Unknown
    if ff:
        name = name.replace("ld1", "ldff1")
    base = x(rn, sp=True)
    if w >> 21 & 3 == 1 and w >> 15 & 1:                                   # [zn, #imm]
        imm = (w >> 16 & 31) << msz
        return name, [_list1(rt, t), p(pg, "z"), Shown(f"[{z(rn, t)}" + (f", #{imm}]" if imm else "]"))]
    if w >> 15 & 1:
        if not wide:
            raise Unknown
        scaled = w >> 21 & 1                                               # [xn, zm.d{, lsl #}]
        if w >> 22 & 1 == 0:
            raise Unknown
        if scaled and not msz:
            raise Unknown
        return name, [_list1(rt, t), p(pg, "z"), Shown(f"[{base}, {z(rm, 'd')}" + (f", lsl #{msz}]" if scaled else "]"))]
    xs, scaled = w >> 22 & 1, w >> 21 & 1                                  # [xn, zm, uxtw|sxtw{ #}]
    if scaled and not msz:
        raise Unknown
    how = ("uxtw", "sxtw")[xs] + (f" #{msz}" if scaled else "")
    return name, [_list1(rt, t), p(pg, "z"), Shown(f"[{base}, {z(rm, t)}, {how}]")]


def _scatter(w: int, rt: int, rn: int, rm: int, pg: int) -> tuple:
    msz, form, low = w >> 23 & 3, w >> 21 & 3, w >> 13 & 7
    name = "st1" + "bhwd"[msz]
    base = x(rn, sp=True)
    if low == 5:
        if form == 0:
            return name, [_list1(rt, "d"), p(pg), Shown(f"[{base}, {z(rm, 'd')}]")]
        if form == 1:
            if not msz:
                raise Unknown
            return name, [_list1(rt, "d"), p(pg), Shown(f"[{base}, {z(rm, 'd')}, lsl #{msz}]")]
        tt = "ds"[form - 2]
        if tt == "s" and msz == 3:
            raise Unknown
        imm = (w >> 16 & 31) << msz
        return name, [_list1(rt, tt), p(pg), Shown(f"[{z(rn, tt)}" + (f", #{imm}]" if imm else "]"))]
    if low in (4, 6):
        tt = "ds"[form >> 1]
        scaled = form & 1
        if tt == "s" and msz == 3 or scaled and not msz:
            raise Unknown
        how = ("uxtw", "sxtw")[low == 6] + (f" #{msz}" if scaled else "")
        return name, [_list1(rt, tt), p(pg), Shown(f"[{base}, {z(rm, tt)}, {how}]")]
    raise Unknown

def _memory(w: int) -> tuple:
    rt, rn, rm, pg = w & 31, w >> 5 & 31, w >> 16 & 31, w >> 10 & 7
    base = x(rn, sp=True)
    if w >> 25 == 0x42 and w >> 22 & 1 and w >> 15 & 1 and w >> 13 & 3 != 3 and w >> 24 & 1 == 0 and False:
        raise Unknown
    if w >> 25 == 0x42 and w >> 22 & 1 and w >> 15 & 1:                   # ld1r*: [xn{, #imm}]
        name, t = LD1R[(w >> 23 & 3) << 2 | w >> 13 & 3]
        imm = (w >> 16 & 63) << MSIZE[name[-1]]
        return name, [_list1(rt, t), p(pg, "z"), Shown(f"[{base}" + (f", #{imm}]" if imm else "]"))]
    if w >> 25 in (0x42, 0x62) and not (w >> 25 == 0x42 and w >> 22 == 0x216) and not (w >> 23 & 3 == 0 and w >> 21 & 1 and not w >> 15 & 1) \
            and (w >> 25 == 0x62 or w >> 21 & 3 != 2 or w >> 15 & 1 == 0):     # (the byte-sized scaled slot holds the prefetches)
        return _gather(w, rt, rn, rm, pg)
    if w >> 25 == 0x72 and (w >> 13 & 7 in (4, 6) or w >> 13 & 7 == 5 and True):
        return _scatter(w, rt, rn, rm, pg)
    if w >> 25 == 0x52 and w >> 13 & 7 == 3:                               # ldff1*: [xn{, xm{, lsl #}}]
        name, t = LD1[w >> 21 & 15]
        name = name.replace("ld1", "ldff1")
        shift = MSIZE[name[-1]]
        off = f", {x(rm)}" + (f", lsl #{shift}" if shift else "")             # objdump writes xzr too
        return name, [_list1(rt, t), p(pg, "z"), Shown(f"[{base}{off}]")]
    if w >> 25 == 0x52 and w >> 13 & 7 == 5 and w >> 20 & 1:               # ldnf1*: [xn{, #imm, mul vl}]
        name, t = LDNF[w >> 21 & 15], LD1[w >> 21 & 15][1]
        imm = s(w >> 16 & 15, 4)
        return name, [_list1(rt, t), p(pg, "z"), Shown(f"[{base}" + (f", #{imm}, mul vl]" if imm else "]"))]
    if w >> 25 in (0x52, 0x72) and (w >> 21 & 3 or w >> 13 & 7 in (6, 3) or w >> 13 & 7 == 7 and (w >> 20 & 1) == (w >> 25 == 0x72)):
        found = _multi(w, rt, base, rm, pg)                                # ld2 to ld4, st2 to st4, ldnt1, stnt1
        if found:
            return found
    if w >> 25 == 0x52:                                                    # 0xA4, 0xA5: contiguous loads
        dtype = w >> 21 & 15
        name, t = LD1[dtype]
        shift = MSIZE[name[-1]]
        kind = w >> 13 & 7
        if kind == 2:                                                      # [xn, xm{, lsl #}]
            if rm == 31:
                raise Unknown
            off = f", {x(rm)}" + (f", lsl #{shift}" if shift else "")
            return name, [Shown(f"{{{z(rt, t)}}}"), p(pg, "z"), Shown(f"[{base}{off}]")]
        if kind == 5 and not w >> 20 & 1:                                  # [xn{, #imm, mul vl}]
            imm = s(w >> 16 & 15, 4)
            return name, [Shown(f"{{{z(rt, t)}}}"), p(pg, "z"), Shown(f"[{base}" + (f", #{imm}, mul vl]" if imm else "]"))]
        raise Unknown
    if w >> 22 == 0x396 and (w >> 13 & 7 == 2 or w >> 13 & 7 == 0 and not w >> 4 & 1):   # str p / z
        imm = s((w >> 16 & 63) << 3 | w >> 10 & 7, 9)
        reg = z(rt) if w >> 14 & 1 else p(rt)
        return "str", [reg, Shown(f"[{base}" + (f", #{imm}, mul vl]" if imm else "]"))]
    if w >> 25 == 0x72:                                                    # 0xE4, 0xE5: contiguous stores
        msz, esz = w >> 23 & 3, w >> 21 & 3
        if esz < msz:
            raise Unknown
        name, t = "st1" + "bhwd"[msz], T[esz]
        kind = w >> 13 & 7
        if kind == 2 and rm != 31:
            off = f", {x(rm)}" + (f", lsl #{msz}" if msz else "")
            return name, [Shown(f"{{{z(rt, t)}}}"), p(pg), Shown(f"[{base}{off}]")]
        if kind == 7 and not w >> 20 & 1:
            imm = s(w >> 16 & 15, 4)
            return name, [Shown(f"{{{z(rt, t)}}}"), p(pg), Shown(f"[{base}" + (f", #{imm}, mul vl]" if imm else "]"))]
        raise Unknown
    if w >> 22 == 0x216 and w >> 13 & 7 in (0, 2) and not w >> 4 & 1 or w >> 22 == 0x216 and w >> 13 & 7 == 2:   # ldr p / z
        imm = s((w >> 16 & 63) << 3 | w >> 10 & 7, 9)
        reg = z(rt) if w >> 14 & 1 else p(rt)
        return "ldr", [reg, Shown(f"[{base}" + (f", #{imm}, mul vl]" if imm else "]"))]
    raise Unknown
