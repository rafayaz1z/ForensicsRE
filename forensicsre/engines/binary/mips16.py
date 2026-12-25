"""Own reader for MIPS16e (and the 64-bit MIPS16e words): a short form of MIPS with 16-bit words (rx-16, gap G68). Nothing is run.

Analogy: a pocket edition of the MIPS phrase book. Most words are two bytes and reach only 8 of the 32 registers; a word
called EXTEND can stand in front of the next one and give it a longer number.

Read: every MIPS16e word (with EXTEND, JAL and JALX), and the MIPS16e words of 64-bit processors when bits == 64.
Not read (shown as numbers, "(bad)"): the MIPS16e2 words (gp-relative loads, ext, ins, andi/ori/xori/lui with EXTEND, ll, sc,
lwl, lwr, swl, swr, cache, pref, mfc0/mtc0, movz/movn, asmacro). Listing only: no pseudo-C is made for these functions.
Names and the shape of the text follow GNU objdump.
"""
import struct

from .arm64 import Shown, Unknown, s
from .mips import N64, O32, Num, Place, Target, Word

R = [O32[r] for r in (16, 17, 2, 3, 4, 5, 6, 7)]                         # the 3-bit register numbers
WIDE = {"dsll", "ld", "sd", "daddiu", "daddu", "dsubu", "dsrl", "dsra", "lwu", "dsllv", "dsrlv", "dsrav", "dmult", "dmultu",
        "ddiv", "ddivu", "dla", "zew", "sew"}
MEM = {0x07: ("ld", 8), 0x0F: ("sd", 8), 0x10: ("lb", 1), 0x11: ("lh", 2), 0x13: ("lw", 4), 0x14: ("lbu", 1), 0x15: ("lhu", 2),
       0x17: ("lwu", 4), 0x18: ("sb", 1), 0x19: ("sh", 2), 0x1B: ("sw", 4)}
RR = {0x02: "slt", 0x03: "sltu", 0x04: "sllv", 0x06: "srlv", 0x07: "srav", 0x0A: "cmp", 0x0B: "neg", 0x0C: "and", 0x0D: "or",
      0x0E: "xor", 0x0F: "not", 0x14: "dsllv", 0x16: "dsrlv", 0x17: "dsrav", 0x18: "mult", 0x19: "multu", 0x1A: "div", 0x1B: "divu",
      0x1C: "dmult", 0x1D: "dmultu", 0x1E: "ddiv", 0x1F: "ddivu"}
SHIFT_BY = {"sllv", "srlv", "srav", "dsllv", "dsrlv", "dsrav"}             # written: the register shifted, then the amount
CNVT = {0: "zeb", 1: "zeh", 2: "zew", 4: "seb", 5: "seh", 6: "sew"}
ARGS = (0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 0, 3, 3, 4, 3)                    # save/restore: argument registers ...
STATICS = (0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 4, 0, 1, 0, 3)                # ... and the ones kept as statics


def decode(data, at: int, address: int, big: bool = False, bits: int = 32) -> Word:
    if at + 2 > len(data):
        return Word(address, max(len(data) - at, 1), "(bad)", (Shown("end"),))
    order = ">H" if big else "<H"
    h, = struct.unpack_from(order, data, at)
    size = 4 if h >> 11 in (0x1E, 0x03) else 2
    try:
        if size == 4:
            if at + 4 > len(data):
                return Word(address, len(data) - at, "(bad)", (Shown("end"),))
            i, = struct.unpack_from(order, data, at + 2)
            if h >> 11 == 0x03:
                name, ops = _jal(h, i, address, bits)
            else:
                if i >> 11 in (0x1E, 0x03):                                # EXTEND in front of EXTEND or JAL: not valid
                    raise Unknown
                name, ops = _read(i, address, bits, h & 0x7FF)
        else:
            name, ops = _read(h, address, bits, None)
        if name in WIDE and bits == 32:
            raise Unknown
        return Word(address, size, name, tuple(ops))
    except (Unknown, IndexError, KeyError):
        return Word(address, size, "(bad)", (Shown(f"{h:#x}"),))


def sweep(data, address: int = 0, big: bool = False, bits: int = 32):
    at = 0
    while at + 1 < len(data):
        one = decode(data, at, address + at, big, bits)
        yield one
        at += one.size


def _at(base: str, disp: int, size: int) -> Place:
    return Place(base, disp, size=size, shown=f"{disp}({base})")


def _jal(h: int, i: int, pc: int, bits: int) -> tuple:
    goal = (h & 31) << 21 | (h >> 5 & 31) << 16 | i
    full = (1 << bits) - 1
    return ("jalx" if h >> 10 & 1 else "jal"), [Target((pc + 4 & ~0x0FFFFFFF | goal << 2) & full)]


def _range(names: list) -> str:
    """s0, s1, s2, s3 -> s0-s3; s0, s2, s3 -> s0,s2-s3"""
    nums = sorted(int(n[1:]) for n in names)
    parts, run = [], [nums[0]] if nums else []
    for n in nums[1:]:
        if n == run[-1] + 1:
            run.append(n)
        else:
            parts.append(run)
            run = [n]
    if run:
        parts.append(run)
    return ",".join(f"s{r[0]}" if len(r) == 1 else f"s{r[0]}-s{r[-1]}" for r in parts)


def _svrs(h: int, ext) -> tuple:
    name = "save" if h & 0x80 else "restore"
    if ext is None:
        frame, xs, aregs = (h & 15 or 16) * 8, 0, 0
    else:
        frame, xs, aregs = ((ext >> 4 & 15) << 4 | h & 15) * 8, ext >> 8 & 7, ext & 15
    out = []
    if ARGS[aregs]:
        out.append("a0" if ARGS[aregs] == 1 else f"a0-a{ARGS[aregs] - 1}")
    out.append(str(frame))
    if h & 0x40:
        out.append("ra")
    saved = (["s0"] if h & 0x20 else []) + (["s1"] if h & 0x10 else []) + [f"s{n}" for n in range(2, 2 + xs)]
    if saved:
        out.append(_range(saved))
    if STATICS[aregs]:
        out.append("a3" if STATICS[aregs] == 1 else f"a{4 - STATICS[aregs]}-a3")
    return name, [Shown(x) for x in out]


def _read(h: int, pc: int, bits: int, ext) -> tuple:
    op, rx, ry, rz = h >> 11, R[h >> 8 & 7], R[h >> 5 & 7], R[h >> 2 & 7]
    full = (1 << bits) - 1
    imm8 = h & 0xFF
    if ext is not None:                                                   # EXTEND: a 16-bit number from three pieces
        big16 = (ext & 31) << 11 | (ext >> 5 & 63) << 5 | (h & 31)
    if op == 0x00:                                                        # addiu rx, sp
        return "addiu", [rx, Shown("sp"), Num(s(big16, 16) if ext is not None else imm8 << 2)]
    if op in (0x01, 0x16):                                                # la (addiupc), lw rx from a place near the code
        base = pc & ~3
        goal = base + (s(big16, 16) if ext is not None else imm8 << 2) & full
        return ("la", "lw")[op == 0x16], [rx, Target(goal)]
    if op == 0x02:                                                        # b
        off = s(big16, 16) if ext is not None else s(h & 0x7FF, 11)
        return "b", [Target(pc + (4 if ext is not None else 2) + (off << 1) & full)]
    if op in (0x04, 0x05):                                                # beqz, bnez
        off = s(big16, 16) if ext is not None else s(imm8, 8)
        return ("beqz", "bnez")[op == 0x05], [rx, Target(pc + (4 if ext is not None else 2) + (off << 1) & full)]
    if op == 0x06:                                                        # sll, dsll, srl, sra
        f = h & 3
        if ext is not None:
            amount = ext >> 6 & 31 | ((ext >> 5 & 1) << 5 if f == 1 else 0)   # objdump leaves the other bits alone
            return ("sll", "dsll", "srl", "sra")[f], ([rx] if rx == ry else [rx, ry]) + [Num(amount)]
        amount = h >> 2 & 7 or 8
        name = ("sll", "dsll", "srl", "sra")[f]
        return name, ([rx] if rx == ry else [rx, ry]) + [Num(amount)]
    if op == 0x08:                                                        # addiu / daddiu ry, rx (RRI-A)
        if ext is not None:
            v = s((ext & 15) << 11 | (ext >> 4 & 0x7F) << 4 | h & 15, 15)
        else:
            v = s(h & 15, 4)
        return ("daddiu" if h >> 4 & 1 else "addiu"), [ry, rx, Num(v)]
    if op == 0x09:                                                        # addiu rx (8 bits with sign)
        return "addiu", [rx, Num(s(big16, 16) if ext is not None else s(imm8, 8))]
    if op in (0x0A, 0x0B, 0x0E):                                          # slti, sltiu, cmpi
        name = {0x0A: "slti", 0x0B: "sltiu", 0x0E: "cmpi"}[op]
        v = (s(big16, 16) if name != "cmpi" else big16) if ext is not None else imm8
        return name, [rx, Num(v)]
    if op == 0x0D:                                                        # li
        return "li", [rx, Num(big16 if ext is not None else imm8)]
    if op == 0x0C:
        return _i8(h, pc, ext, full)
    if op in MEM:
        name, size = MEM[op]
        disp = s(big16, 16) if ext is not None else (h & 31) * size
        return name, [ry, _at(rx, disp, size)]
    if op in (0x12, 0x1A):                                                # lw / sw rx, imm(sp)
        return ("lw", "sw")[op == 0x1A], [rx, _at("sp", s(big16, 16) if ext is not None else imm8 << 2, 4)]
    if op == 0x1C:                                                        # RRR: addu, subu, daddu, dsubu
        if ext is not None:
            raise Unknown
        name = ("daddu", "addu", "dsubu", "subu")[h & 3]
        return name, ([rz] if rz == rx else [rz, rx]) + [ry]
    if op == 0x1D:
        return _rr(h, ext)
    if op == 0x1F:
        return _i64(h, pc, ext, full)
    raise Unknown


def _i8(h: int, pc: int, ext, full: int) -> tuple:
    f, imm8, names = h >> 8 & 7, h & 0xFF, N64 if full >> 32 else O32
    if ext is not None:
        big16 = (ext & 31) << 11 | (ext >> 5 & 63) << 5 | (h & 31)
    if f in (0, 1):                                                       # bteqz, btnez
        off = s(big16, 16) if ext is not None else s(imm8, 8)
        return ("bteqz", "btnez")[f], [Target(pc + (4 if ext is not None else 2) + (off << 1) & full)]
    if f == 2:                                                            # sw ra, imm(sp)
        return "sw", [Shown("ra"), _at("sp", s(big16, 16) if ext is not None else imm8 << 2, 4)]
    if f == 3:                                                            # addiu sp (adjsp)
        return "addiu", [Shown("sp"), Num(s(big16, 16) if ext is not None else s(imm8, 8) << 3)]
    if f == 4:
        return _svrs(h, ext)
    if ext is not None:
        raise Unknown
    if f == 5:                                                            # move r32, rz: the 5-bit number written in two pieces
        r32 = (h >> 5 & 7) | (h >> 3 & 3) << 3
        if r32 == 0 and h & 7 == 0:
            return "nop", []
        return "move", [names[r32], R[h & 7]]
    if f == 7:                                                            # move ry, r32
        return "move", [R[h >> 5 & 7], names[h & 31]]
    raise Unknown


def _rr(h: int, ext) -> tuple:
    rx, ry, f = R[h >> 8 & 7], R[h >> 5 & 7], h & 31
    if ext is not None:                                                   # only dsrl and dsra take EXTEND here (a 6-bit amount)
        if f not in (0x08, 0x13):
            raise Unknown
        return ("dsrl", "dsra")[f == 0x13], [ry, Num(ext >> 6 & 31 | (ext >> 5 & 1) << 5)]
    if f == 0:                                                            # jr, jrc, jalr, jalrc
        kind = h >> 5 & 7
        if kind in (1, 5):
            if h >> 8 & 7:
                raise Unknown
            return ("jr", "jrc")[kind == 5], [Shown("ra")]
        return {0: "jr", 2: "jalr", 4: "jrc", 6: "jalrc"}[kind], [rx]
    if f in (0x01, 0x05):                                                 # sdbbp, break: a 6-bit code
        code = h >> 5 & 63
        return ("sdbbp", "break")[f == 0x05], [Num(code, True)] if code else []
    if f in (0x08, 0x13):                                                 # dsrl, dsra: the amount stands in the rx field
        return ("dsrl", "dsra")[f == 0x13], [ry, Num(h >> 8 & 7 or 8)]
    if f in (0x10, 0x12):                                                 # mfhi, mflo
        if h >> 5 & 7:
            raise Unknown
        return ("mfhi", "mflo")[f == 0x12], [rx]
    if f == 0x11:                                                         # zeb, zeh, zew, seb, seh, sew
        return CNVT[h >> 5 & 7], [rx]
    if f in RR:
        name = RR[f]
        if name in ("neg", "not") and rx == ry:
            return name, [rx]
        if name in ("div", "divu", "ddiv", "ddivu"):
            return name, [Shown("zero"), rx, ry]
        return name, [ry, rx] if name in SHIFT_BY else [rx, ry]
    raise Unknown


def _i64(h: int, pc: int, ext, full: int) -> tuple:
    f, ry, imm8, imm5 = h >> 8 & 7, R[h >> 5 & 7], h & 0xFF, h & 31
    if ext is not None:
        big16 = (ext & 31) << 11 | (ext >> 5 & 63) << 5 | (h & 31)
    if f in (0, 1):                                                       # ld / sd ry, imm(sp)
        return ("ld", "sd")[f], [ry, _at("sp", s(big16, 16) if ext is not None else imm5 << 3, 8)]
    if f == 2:                                                            # sd ra, imm(sp)
        return "sd", [Shown("ra"), _at("sp", s(big16, 16) if ext is not None else imm8 << 3, 8)]
    if f == 3:                                                            # daddiu sp
        return "daddiu", [Shown("sp"), Num(s(big16, 16) if ext is not None else s(imm8, 8) << 3)]
    if f in (4, 6):                                                       # ld from near the code, dla
        base = pc & ~7 if f == 4 else pc & ~3
        goal = base + (s(big16, 16) if ext is not None else imm5 << (3 if f == 4 else 2)) & full
        return ("ld", "dla")[f == 6], [ry, Target(goal)]
    if f == 5:                                                            # daddiu ry, imm5
        return "daddiu", [ry, Num(s(big16, 16) if ext is not None else s(imm5, 5))]
    return "daddiu", [ry, Shown("sp"), Num(s(big16, 16) if ext is not None else imm5 << 2)]
