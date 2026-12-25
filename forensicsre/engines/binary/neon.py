"""The floating point (VFP) and vector (NEON) words of 32-bit ARM, for arm32.py (rx-05, gap G68). Nothing is run.

Half-size numbers and bfloat16 words are in neon_half.py. Complex numbers, matrix products and vqrdmlah are in neon_last.py.
"""
from __future__ import annotations

from .arm64 import Place, Shown, Unknown, s
from .disasm import Target

M = 0xFFFFFFFF
REG = [f"r{i}" for i in range(10)] + ["sl", "fp", "ip", "sp", "lr", "pc"]
VCOND = ("eq", "vs", "ge", "gt")


def _float(v: int) -> float:
    return (-1 if v & 0x80 else 1) * (1 + (v & 15) / 16) * 2.0 ** (((v >> 4 & 7) ^ 4) - 3)


def _shown_float(v: int) -> str:
    """The number as objdump writes it: 1.0 becomes 1.0, 0.5 becomes 5.0e-01."""
    text = f"{_float(v):e}"
    head, _, power = text.partition("e")
    head = head.rstrip("0")
    return f"#{v}" if False else f"{head}{'0' if head.endswith('.') else ''}" + ("" if power == "+00" else f"e{power}")


def _r(w: int, double: int, low: int, high: int) -> str:
    """A register from its four bits and the extra one."""
    a, b = w >> low & 15, w >> high & 1
    return f"d{b << 4 | a}" if double else f"s{a << 1 | b}"


def _row(first: str, count: int) -> Shown:
    n = int(first[1:])
    if n + count > 32 or not count:
        raise Unknown
    return Shown("{" + (first if count == 1 else f"{first}-{first[0]}{n + count - 1}") + "}")


def _at(w: int) -> Place:
    disp, up, base = (w & 255) * 4, w >> 23 & 1, REG[w >> 16 & 15]
    return Place(base, disp if up else -disp, size=8 if w >> 8 & 1 else 4, shown=f"[{base}{f', #{str() if up else chr(45)}{disp}' if disp or not up else ''}]")


def float_(w: int, pc: int, c: str) -> tuple:
    double = w >> 8 & 1
    kind, load = w >> 25 & 7, w >> 20 & 1
    d, n, m = _r(w, double, 12, 22), _r(w, double, 16, 7), _r(w, double, 0, 5)
    f = f".f{64 if double else 32}"
    if kind == 6:
        mode, rn = w >> 23 & 3, w >> 16 & 15                              # bits 24 and 23: before, up
        back = w >> 21 & 1
        if mode >> 1 and not back:
            return ("vldr" if load else "vstr") + c, [d, _at(w)]
        if not mode and not back:
            if not w >> 22 & 1 or w >> 6 & 3 or not w >> 4 & 1:
                raise Unknown
            a, b, m0 = REG[w >> 12 & 15], REG[rn], (w & 15) << 1 | w >> 5 & 1
            pair = [f"d{w >> 1 & 16 | w & 15}"] if double else [f"s{m0}", f"s{m0 + 1}"]
            return "vmov" + c, [a, b, *pair] if load else [*pair, a, b]
        if mode == 3 or mode == 0:
            raise Unknown
        count = w & 255
        if double and count & 1:
            name = ("fldm" if load else "fstm") + ("db" if mode == 2 else "ia") + "x"
            return name + c, [Shown(REG[rn] + ("!" if back else "")), _row(d, count >> 1)]
        what = _row(d, count >> 1 if double else count)
        if rn == 13 and back and (mode == 1) == bool(load):
            return ("vpop" if load else "vpush") + c, [what]
        return ("vldm" if load else "vstm") + ("db" if mode == 2 else "ia") + c, [Shown(REG[rn] + ("!" if back else "")), what]
    if kind != 7:
        raise Unknown
    if w >> 4 & 1:
        return _moves(w, c, double)
    if w >> 28 == 15:
        what = w >> 20 & 15
        if not what & 8:
            if w >> 6 & 1:
                raise Unknown
            return "vsel" + VCOND[what & 3] + f, [d, n, m]
        if what & 11 == 8:
            return ("vminnm" if w >> 6 & 1 else "vmaxnm") + f, [d, n, m]
        low = w >> 16 & 15
        if what & 11 == 11 and w >> 6 & 1:
            if low & 12 == 8 and not w >> 7 & 1:
                return f"vrint{'anpm'[low & 3]}{f}", [d, m]
            if low & 12 == 12:
                return f"vcvt{'anpm'[low & 3]}.{'s' if w >> 7 & 1 else 'u'}32{f}", [_r(w, 0, 12, 22), m]
        raise Unknown
    what = (w >> 23 & 1) << 2 | w >> 20 & 3
    alt = w >> 6 & 1
    names = {(0, 0): "vmla", (0, 1): "vmls", (1, 0): "vnmls", (1, 1): "vnmla", (2, 0): "vmul", (2, 1): "vnmul", (3, 0): "vadd", (3, 1): "vsub", (4, 0): "vdiv", (5, 0): "vfnms", (5, 1): "vfnma", (6, 0): "vfma",
             (6, 1): "vfms"}
    if what < 7:
        return names[what, alt] + c + f, [d, n, m]
    low, top = w >> 16 & 15, w >> 7 & 1
    if not alt:
        if w >> 5 & 1 or top:
            raise Unknown
        return "vmov" + c + f, [d, Shown(f"#{(w >> 12 & 0xF0) | w & 15}")]
    if low < 2:
        return ("vmov", "vabs", "vneg", "vsqrt")[low << 1 | top] + c + f, [d, m]
    if low in (2, 3):                                                     # to and from half precision
        t = "t" if top else "b"
        if low == 2:
            return f"vcvt{t}{c}{f}.f16", [d, _r(w, 0, 0, 5)]
        return f"vcvt{t}{c}.f16{f}", [_r(w, 0, 12, 22), m]
    if low in (4, 5):
        name = "vcmpe" if top else "vcmp"
        if low == 5:
            if w & 0x2F:
                raise Unknown
            return name + c + f, [d, Shown("#0.0")]
        return name + c + f, [d, m]
    if low == 6:
        return ("vrintz" if top else "vrintr") + c + f, [d, m]
    if low == 7:
        if not top:
            return "vrintx" + c + f, [d, m]
        return f"vcvt{c}.f{32 if double else 64}{f}", [_r(w, not double, 12, 22), m]
    if low == 8:
        return f"vcvt{c}{f}.{'s' if top else 'u'}32", [d, _r(w, 0, 0, 5)]
    if low in (12, 13):
        return f"vcvt{'' if top else 'r'}{c}.{'s' if low & 1 else 'u'}32{f}", [_r(w, 0, 12, 22), m]
    if low in (10, 11, 14, 15):
        bits = 32 if top else 16
        left = bits - ((w & 15) << 1 | w >> 5 & 1)
        if left < 0:
            raise Unknown
        kind = f".{'u' if low & 1 else 's'}{bits}"
        return f"vcvt{c}" + (kind + f if low & 4 else f + kind), [d, d, Shown(f"#{left}")]
    raise Unknown


STATUS = {0: "fpsid", 1: "fpscr", 5: "mvfr2", 6: "mvfr1", 7: "mvfr0", 8: "fpexc", 9: "fpinst", 10: "fpinst2"}


def _moves(w: int, c: str, double: int) -> tuple:
    """Between one normal register and the floating point registers."""
    what, load, rt, dn = w >> 21 & 7, w >> 20 & 1, w >> 12 & 15, w >> 3 & 16 | w >> 16 & 15
    if w >> 28 == 15:
        raise Unknown
    if not double:
        if w & 0x6F:
            raise Unknown
        if what == 0:
            reg = _r(w, 0, 16, 7)
            return "vmov" + c, [REG[rt], reg] if load else [reg, REG[rt]]
        if what == 7 and not w >> 7 & 1:
            name = STATUS[w >> 16 & 15]
            if load:
                return "vmrs" + c, [Shown("APSR_nzcv") if rt == 15 and name == "fpscr" else REG[rt], Shown(name)]
            return "vmsr" + c, [Shown(name), REG[rt]]
        raise Unknown
    if w & 15:
        raise Unknown
    sel = (what & 3) << 2 | w >> 5 & 3
    if what & 4 and not load:                                             # vdup
        if w >> 6 & 1 or what & 1 and dn & 1:
            raise Unknown
        size = {0: 32, 1: 16, 2: 8}[(what >> 1 & 1) << 1 | w >> 5 & 1]
        return f"vdup{c}.{size}", [f"q{dn >> 1}" if what & 1 else f"d{dn}", REG[rt]]
    if sel & 8:
        size, spot = "8", sel & 7
    elif sel & 1:
        size, spot = "16", sel >> 1 & 3
    elif not sel & 3:
        size, spot = "32", sel >> 2 & 1
    else:
        raise Unknown
    if load:
        if size == "32" and what & 4:
            raise Unknown
        sign = "" if size == "32" else "u" if what & 4 else "s"
        return f"vmov{c}.{sign}{size}", [REG[rt], Shown(f"d{dn}[{spot}]")]
    return f"vmov{c}.{size}", [Shown(f"d{dn}[{spot}]"), REG[rt]]


# ------------------------------------------------------------------------------------------------ vectors
def vector(w: int, pc: int) -> tuple:
    try:
        return _older(w, pc)
    except (Unknown, KeyError, IndexError):
        from . import neon_half, neon_last
        try:
            return neon_half.vector(w)
        except (Unknown, KeyError, IndexError):
            return neon_last.always(w)


def _older(w: int, pc: int) -> tuple:
    if w >> 24 == 0xF4:
        return _many(w)
    if w >> 24 in (0xF2, 0xF3):
        return _three(w) if not w >> 23 & 1 else _rest(w)
    if w >> 24 == 0xFE and w >> 8 & 15 in (10, 11):
        return float_(w, pc, "")
    if w >> 23 == 0x1F8 and w >> 20 & 3 == 2 and w >> 8 & 15 == 13:       # vsdot, vudot
        q = w >> 6 & 1
        return f"v{'u' if w >> 4 & 1 else 's'}dot.{'u' if w >> 4 & 1 else 's'}8", _regs(w, q)
    if w >> 24 == 0xFE and w >> 20 & 3 == 2 and w >> 8 & 15 == 13 and not w >> 23 & 1:
        u, first = w >> 4 & 1, _regs(w & ~0x2F, w >> 6 & 1)[:2]
        return f"v{'us'[not u]}dot.{'us'[not u]}8", [*first, Shown(f"d{w & 15}[{w >> 5 & 1}]")]
    raise Unknown


def _reg(w: int, low: int, high: int, q: int) -> str:
    n = (w >> high & 1) << 4 | w >> low & 15
    if q:
        if n & 1:
            raise Unknown
        return f"q{n >> 1}"
    return f"d{n}"


def _regs(w: int, q: int) -> list:
    return [_reg(w, 12, 22, q), _reg(w, 16, 7, q), _reg(w, 0, 5, q)]


SAME = {(0, 0): "vhadd s", (0, 1): "vqadd sl", (1, 0): "vrhadd s", (2, 0): "vhsub s", (2, 1): "vqsub sl", (3, 0): "vcgt s", (3, 1): "vcge s", (4, 0): "vshl slr", (4, 1): "vqshl slr", (5, 0): "vrshl slr", (5, 1): "vqrshl slr",
        (6, 0): "vmax s", (6, 1): "vmin s", (7, 0): "vabd s", (7, 1): "vaba s"}


def _three(w: int) -> tuple:
    u, size, what, b, q = w >> 24 & 1, w >> 20 & 3, w >> 8 & 15, w >> 4 & 1, w >> 6 & 1
    d, n, m = _regs(w, q)
    bits = 8 << size
    if (what, b) in SAME:
        name, how = SAME[what, b].split()
        if size == 3 and "l" not in how:
            raise Unknown
        return f"{name}.{'u' if u else 's'}{bits}", [d, m, n] if "r" in how else [d, n, m]
    if what == 1:
        if u:
            return ("veor", "vbsl", "vbit", "vbif")[size], [d, n, m]
        if size == 2 and n == m:
            return "vmov", [d, n]
        return ("vand", "vbic", "vorr", "vorn")[size], [d, n, m]
    if what == 8:
        if b:
            if size == 3:
                raise Unknown
            return f"vceq.i{bits}" if u else f"vtst.{bits}", [d, n, m]
        return f"{'vsub' if u else 'vadd'}.i{bits}", [d, n, m]
    if what == 9:
        if size == 3 or b and u and size:
            raise Unknown
        return ((f"vmul.p{bits}" if u else f"vmul.i{bits}") if b else f"{'vmls' if u else 'vmla'}.i{bits}"), [d, n, m]
    if what == 10:
        if size == 3 or q:
            raise Unknown
        return f"{'vpmin' if b else 'vpmax'}.{'u' if u else 's'}{bits}", [d, n, m]
    if what == 11:
        if b:
            if u or size == 3 or q:
                raise Unknown
            return f"vpadd.i{bits}", [d, n, m]
        if size not in (1, 2):
            raise Unknown
        return f"{'vqrdmulh' if u else 'vqdmulh'}.s{bits}", [d, n, m]
    if what == 12:
        if not b:
            name = {0: "sha1c", 1: "sha1p", 2: "sha1m", 3: "sha1su0"}[size] if not u else {0: "sha256h", 1: "sha256h2", 2: "sha256su1"}[size]
            if not q:
                raise Unknown
            return name + ".32", [d, n, m]
        if u or size & 1:
            raise Unknown
        return f"{'vfms' if size else 'vfma'}.f32", [d, n, m]
    if size & 1:
        raise Unknown
    top = size >> 1
    names = {(13, 0, 0, 0): "vadd", (13, 0, 0, 1): "vsub", (13, 0, 1, 0): "vpadd", (13, 0, 1, 1): "vabd", (13, 1, 0, 0): "vmla", (13, 1, 0, 1): "vmls", (13, 1, 1, 0): "vmul", (14, 0, 0, 0): "vceq", (14, 0, 1, 0): "vcge",
             (14, 0, 1, 1): "vcgt", (14, 1, 1, 0): "vacge", (14, 1, 1, 1): "vacgt", (15, 0, 0, 0): "vmax", (15, 0, 0, 1): "vmin", (15, 0, 1, 0): "vpmax", (15, 0, 1, 1): "vpmin", (15, 1, 0, 0): "vrecps", (15, 1, 0, 1): "vrsqrts",
             (15, 1, 1, 0): "vmaxnm", (15, 1, 1, 1): "vminnm"}
    name = names[what, b, u, top]
    if name[:2] == "vp" and q:
        raise Unknown
    return name + ".f32", [d, n, m]


LONG = {0: "vaddl", 1: "vaddw", 2: "vsubl", 3: "vsubw", 5: "vabal", 7: "vabdl", 8: "vmlal", 10: "vmlsl", 12: "vmull"}


def _rest(w: int) -> tuple:
    u, what, q = w >> 24 & 1, w >> 8 & 15, w >> 6 & 1
    size = w >> 20 & 3
    if w >> 4 & 1:
        return _shift(w) if w >> 19 & 7 or w >> 7 & 1 else _fixed(w)
    if size == 3:
        if not u:                                                         # vext
            place = what
            if not q and place > 7:
                raise Unknown
            return "vext.8", [*_regs(w, q), Shown(f"#{place}")]
        if what < 8:
            return _two(w)
        if what < 12:
            n, count = w >> 3 & 16 | w >> 16 & 15, (w >> 8 & 3) + 1
            if n + count > 32:
                raise Unknown
            return ("vtbx" if q else "vtbl") + ".8", [_reg(w, 12, 22, 0), _row(f"d{n}", count), _reg(w, 0, 5, 0)]
        if what == 12 and not w >> 7 & 1:
            pick = w >> 16 & 15
            if not pick & 7:
                raise Unknown
            k = next(i for i in range(3) if pick >> i & 1)
            return f"vdup.{8 << k}", [_reg(w, 12, 22, q), Shown(f"{_reg(w, 0, 5, 0)}[{pick >> k + 1}]")]
        raise Unknown
    bits, sign = 8 << size, "u" if u else "s"
    if not q:                                                             # results twice or half as long
        d, n, m = _reg(w, 12, 22, 1) if what not in (4, 6) else _reg(w, 12, 22, 0), _reg(w, 16, 7, what in (1, 3, 4, 6)), _reg(w, 0, 5, what in (4, 6))
        if what in LONG:
            return f"{LONG[what]}.{sign}{bits}", [d, n, m]
        if what in (4, 6):
            return f"{('vraddhn' if u else 'vaddhn') if what == 4 else ('vrsubhn' if u else 'vsubhn')}.i{2 * bits}", [d, n, m]
        if what in (9, 11, 13) and not u and size:
            return {9: "vqdmlal", 11: "vqdmlsl", 13: "vqdmull"}[what] + f".s{bits}", [d, n, m]
        if what == 14 and not u and size in (0, 2):
            return "vmull.p" + ("64" if size else "8"), [d, n, m]
        raise Unknown
    if size == 0:
        raise Unknown                                                     # one element of a register (w >> 6 & 1 set)
    rm = w & 15
    element = f"d{rm & 7}[{w >> 5 & 1 << 1 | 0 or 0}]" if False else f"d{rm & 7}[{(w >> 5 & 1) << 1 | rm >> 3}]" if size == 1 else f"d{rm}[{w >> 5 & 1}]"
    if what in (0, 1, 4, 5, 8, 9, 12, 13):
        kind = f"f{bits}" if what & 1 and what < 12 else f"s{bits}" if what > 11 else f"i{bits}"
        name = {0: "vmla", 1: "vmla", 4: "vmls", 5: "vmls", 8: "vmul", 9: "vmul", 12: "vqdmulh", 13: "vqrdmulh"}[what]
        return f"{name}.{kind}", [_reg(w, 12, 22, u), _reg(w, 16, 7, u), Shown(element)]
    if what in (2, 6, 10):
        return {2: "vmlal", 6: "vmlsl", 10: "vmull"}[what] + f".{sign}{bits}", [_reg(w, 12, 22, 1), _reg(w, 16, 7, 0), Shown(element)]
    if what in (3, 7, 11) and not u:
        return {3: "vqdmlal", 7: "vqdmlsl", 11: "vqdmull"}[what] + f".s{bits}", [_reg(w, 12, 22, 1), _reg(w, 16, 7, 0), Shown(element)]
    raise Unknown


def _shift(w: int) -> tuple:
    u, what, q = w >> 24 & 1, w >> 8 & 15, w >> 6 & 1
    both = (w >> 7 & 1) << 6 | w >> 16 & 63
    size = 3 if both >> 6 else (both >> 3).bit_length() - 1
    bits = 8 << size
    right, left, sign = (128 if size == 3 else 2 * bits) - both, both - (64 if size == 3 else bits), "u" if u else "s"
    if size == 3:
        right, left = 64 - (both & 63), both & 63
    if what < 5 or what == 5 or what in (6, 7):
        d, m = _reg(w, 12, 22, q), _reg(w, 0, 5, q)
        if what < 4:
            return f"{('vshr', 'vsra', 'vrshr', 'vrsra')[what]}.{sign}{bits}", [d, m, Shown(f"#{right}")]
        if what == 4:
            if not u:
                raise Unknown
            return f"vsri.{bits}", [d, m, Shown(f"#{right}")]
        if what == 5:
            return (f"vsli.{bits}" if u else f"vshl.i{bits}" if True else ""), [d, m, Shown(f"#{left}")]
        if what == 6 and not u:
            raise Unknown
        return (f"vqshlu.s{bits}" if what == 6 else f"vqshl.{sign}{bits}"), [d, m, Shown(f"#{left}")]
    if size == 3 and what < 14:
        raise Unknown
    if what in (8, 9):
        d, m, r = _reg(w, 12, 22, 0), _reg(w, 0, 5, 1), "r" if q else ""
        if what == 8:
            return (f"vq{r}shrun.s{2 * bits}" if u else f"v{r}shrn.i{2 * bits}"), [d, m, Shown(f"#{right}")]
        return f"vq{r}shrn.{sign}{2 * bits}", [d, m, Shown(f"#{right}")]
    if what == 10:
        if q:
            raise Unknown
        d, m = _reg(w, 12, 22, 1), _reg(w, 0, 5, 0)
        return (f"vshll.{sign}{bits}", [d, m, Shown(f"#{left}")]) if left else (f"vmovl.{sign}{bits}", [d, m])
    if what in (12, 13, 14, 15):
        wide = 32 if what > 13 else 16
        if size == 3 or both < 32 or wide == 16 and both < 48:
            raise Unknown
        kind = f"{sign}{wide}"
        return f"vcvt.{f'f{wide}.{kind}' if not what & 1 else f'{kind}.f{wide}'}", [_reg(w, 12, 22, q), _reg(w, 0, 5, q), Shown(f"#{64 - both}")]
    raise Unknown


def _fixed(w: int) -> tuple:
    """Vectors filled with a number that stands in the instruction."""
    mode, flip, q, imm = w >> 8 & 15, w >> 5 & 1, w >> 6 & 1, (w >> 24 & 1) << 7 | (w >> 16 & 7) << 4 | w & 15
    d = _reg(w, 12, 22, q)

    def out(name, size, value):
        return f"{name}.i{size}", [d, Shown(f"#{value}")]
    if mode == 15:
        if flip:
            raise Unknown
        return "vmov.f32", [d, Shown(f"#{imm}")]
    if mode == 14:
        if flip:
            return out("vmov", 64, f"{sum(0xFF << 8 * i for i in range(8) if imm >> i & 1):#018x}")
        return out("vmov", 8, imm)
    if mode > 11:
        return out("vmvn" if flip else "vmov", 32, imm << (16 if mode & 1 else 8) | (0xFFFF if mode & 1 else 0xFF))
    half = mode >> 3
    value = imm << 8 * (mode >> 1 & (1 if half else 3))
    name = ("vbic" if flip else "vorr") if mode & 1 else ("vmvn" if flip else "vmov")
    return out(name, 16 if half else 32, value)


def _two(w: int) -> tuple:
    group, what, size, q = w >> 16 & 3, w >> 7 & 15, w >> 18 & 3, w >> 6 & 1
    bits = 8 << size
    d, m = w >> 12 & 15, w & 15

    def both(qd, qm):
        return [_reg(w, 12, 22, qd), _reg(w, 0, 5, qm)]
    if group == 0:
        if what < 3:
            if size + what >= 3:
                raise Unknown
            return f"vrev{64 >> what}.{bits}", both(q, q)
        if what in (4, 5, 12, 13):
            if size == 3:
                raise Unknown
            return f"{'vpadal' if what > 7 else 'vpaddl'}.{'u' if what & 1 else 's'}{bits}", both(q, q)
        if what in (6, 7) and not size:
            return (("aesd" if q else "aese"), "aesimc" if q else "aesmc")[what - 6] + ".8", both(1, 1)
        if what in (8, 9, 14, 15) and size < 3:
            return {8: "vcls.s", 9: "vclz.i", 14: "vqabs.s", 15: "vqneg.s"}[what] + str(bits), both(q, q)
        if what in (10, 11) and not size:
            return ("vcnt.8", "vmvn")[what - 10], both(q, q)
    elif group == 1:
        low, real = what & 7, what >> 3
        if low == 5 and size == 2 and q and not real:
            return "sha1h.32", both(1, 1)
        if low == 5 or size == 3 or real and size not in (1, 2):
            raise Unknown
        kind = f"f{bits}" if real else ("i" if low == 2 else "s") + str(bits)
        name = ("vcgt", "vcge", "vceq", "vcle", "vclt", "", "vabs", "vneg")[low]
        return f"{name}.{kind}", both(q, q) + ([Shown("#0")] if low < 5 else [])
    elif group == 2:
        if what == 0 and not size:
            return "vswp", both(q, q)
        if what in (1, 2, 3) and size < 3:
            if size == 2 and not q and what > 1:
                raise Unknown
            return ("", "vtrn", "vuzp", "vzip")[what] + f".{bits}", both(q, q)
        if what in (4, 5) and size < 3:
            return (("vqmovun.s" if q else "vmovn.i") if what == 4 else "vqmovn.u" if q else "vqmovn.s") + str(2 * bits), both(0, 1)
        if what == 6 and not q and size < 3:
            return f"vshll.i{bits}", both(1, 0) + [Shown(f"#{bits}")]
        if what == 7 and size == 2:
            return ("sha256su0" if q else "sha1su1") + ".32", both(1, 1)
        if what in (12, 14) and not q and size == 1:
            return ("vcvt.f16.f32", both(0, 1)) if what == 12 else ("vcvt.f32.f16", both(1, 0))
        if what == 12 and q and size == 1:
            return "vcvt.bf16.f32", both(0, 1)
        if what >= 8 and what not in (12, 14) and size in (1, 2):
            return {8: "vrintn", 9: "vrintx", 10: "vrinta", 11: "vrintz", 13: "vrintm", 15: "vrintp"}[what] + f".f{bits}", both(q, q)
    elif size in (1, 2):
        if what < 8:
            return f"vcvt{'anpm'[what >> 1]}.{'u' if what & 1 else 's'}{bits}.f{bits}", both(q, q)
        if what in (8, 9) and size == 1:
            raise Unknown
        if what in (8, 9, 10, 11):
            return ("vrsqrte" if what & 1 else "vrecpe") + (f".f{bits}" if what & 2 else ".u32"), both(q, q)
        return "vcvt." + ("f32.s32", "f32.u32", "s32.f32", "u32.f32")[what - 12].replace("32", str(bits)), both(q, q)
    raise Unknown


def _many(w: int) -> tuple:
    """vld1 to vld4 and vst1 to vst4."""
    load, rn, rm, d = w >> 21 & 1, w >> 16 & 15, w & 15, (w >> 22 & 1) << 4 | w >> 12 & 15
    name, what, total = "vld" if load else "vst", w >> 8 & 15, 8
    if w >> 20 & 1:
        raise Unknown

    def out(n, bits, rows, align):
        base = REG[rn] + (f" :{align}" if align else "")
        tail = "" if rm == 15 else "!" if rm == 13 else f", {REG[rm]}"
        mode = "" if rm == 15 else "post"
        return f"{name}{n}.{bits}", [Shown("{" + rows + "}"), Place(REG[rn], total, mode, REG[rm] if rm not in (13, 15) else None, size=total, shown=f"[{base}]{tail}")]
    if not w >> 23 & 1:
        size, align = w >> 6 & 3, w >> 4 & 3
        n, regs, step = {0: (4, 4, 1), 1: (4, 4, 2), 2: (1, 4, 1), 3: (2, 4, 1), 4: (3, 3, 1), 5: (3, 3, 2), 6: (1, 3, 1), 7: (1, 1, 1), 8: (2, 2, 1), 9: (2, 2, 2), 10: (1, 2, 1)}[what]
        if size == 3 and n > 1 or align > 1 and regs in (1, 3) or align == 3 and regs == 2:
            raise Unknown
        if d + (regs - 1) * step > 31:
            raise Unknown
        total = 8 * regs
        rows = f"d{d}-d{d + regs - 1}" if step == 1 and regs > 1 else ", ".join(f"d{d + i * step}" for i in range(regs)) if regs > 1 else f"d{d}"
        if step == 2:
            rows = ", ".join(f"d{d + i * 2}" for i in range(regs))
        return out(n, 8 << size, rows, (0, 64, 128, 256)[align])
    size, n, low = what >> 2, (what & 3) + 1, w >> 4 & 15
    if size == 3:                                                         # one element into all places
        if not load:
            raise Unknown
        kind, two, align = low >> 2, low >> 1 & 1, low & 1
        if n == 3 and align or kind == 3 and not (n == 4 and align) or n == 1 and not kind and align:
            raise Unknown
        bits = 8 << kind if kind < 3 else 32
        count, step = (1 + two, 1) if n == 1 else (n, 1 + two)
        if d + (count - 1) * step > 31:
            raise Unknown
        total = n * bits // 8
        edge = {1: bits, 2: 2 * bits, 3: 0, 4: 128 if kind == 3 else 4 * bits if kind < 2 else 64}[n] if align else 0
        return out(n, bits, ", ".join(f"d{d + i * step}[]" for i in range(count)) if count != 1 and not (count > 1 and step == 1) else f"d{d}[]" if count == 1 else f"d{d}[]-d{d + count - 1}[]", edge)
    bits, spot, rest = 8 << size, low >> size + 1, low & (1 << size + 1) - 1
    step, align = 1, 0
    if n == 1:
        if size == 0 and rest or size == 1 and rest & 2 or size == 2 and (rest & 4 or rest & 3 not in (0, 3)):
            raise Unknown
        align = bits if rest else 0
    else:
        if size:
            step = 1 + (rest >> size & 1)
        low_bits = rest & (1 << size) - 1 if size else rest
        if n == 3 and low_bits or n == 2 and low_bits > 1 or n == 4 and low_bits == 3:
            raise Unknown
        if low_bits:
            align = 2 * bits if n == 2 else 4 * bits if bits < 32 or low_bits == 2 else 64
    if d + (n - 1) * step > 31:
        raise Unknown
    total = n * bits // 8
    rows = f"d{d}[{spot}]" if n == 1 else f"d{d}[{spot}]-d{d + n - 1}[{spot}]" if step == 1 else ", ".join(f"d{d + i * step}[{spot}]" for i in range(n))
    return out(n, bits, rows, align)
