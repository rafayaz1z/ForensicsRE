"""The last vector words of ARM processors: half-size numbers (16 bits), complex numbers, matrix products, SM3 and SM4 (reva-final-08, gap G68). Nothing is run.

simd() is asked by arm64.py and always() by neon.py when they do not know a word themselves.
Left out (shown as a number): bfloat16, half-size numbers of 32-bit ARM.
"""
from __future__ import annotations

from .arm64 import Number, Shown, Unknown, _float_text, r

THREE = {(0, 0, 0): "fmaxnm", (0, 0, 1): "fmla", (0, 0, 2): "fadd", (0, 0, 3): "fmulx", (0, 0, 4): "fcmeq", (0, 0, 6): "fmax", (0, 0, 7): "frecps",
         (0, 1, 0): "fminnm", (0, 1, 1): "fmls", (0, 1, 2): "fsub", (0, 1, 6): "fmin", (0, 1, 7): "frsqrts",
         (1, 0, 0): "fmaxnmp", (1, 0, 2): "faddp", (1, 0, 3): "fmul", (1, 0, 4): "fcmge", (1, 0, 5): "facge", (1, 0, 6): "fmaxp", (1, 0, 7): "fdiv",
         (1, 1, 0): "fminnmp", (1, 1, 2): "fabd", (1, 1, 4): "fcmgt", (1, 1, 5): "facgt", (1, 1, 6): "fminp"}
ALONE = {"fmulx", "fcmeq", "frecps", "frsqrts", "fcmge", "facge", "fabd", "fcmgt", "facgt"}
BY = {(0, 1): "fmla", (0, 5): "fmls", (0, 9): "fmul", (1, 9): "fmulx"}
LONG = {(0, 0): "fmlal", (0, 4): "fmlsl", (1, 8): "fmlal2", (1, 12): "fmlsl2"}
SM3 = ("sm3tt1a", "sm3tt1b", "sm3tt2a", "sm3tt2b")


def _v(n: int, kind: str) -> Shown:
    return Shown(f"v{n}.{kind}")


def simd(w: int) -> tuple:
    from .arm64 import TWO_FLOAT
    top, rd, rn, rm = w >> 24 & 0x9F, w & 31, w >> 5 & 31, w >> 16 & 31
    if w >> 24 == 0xCE:
        return _ciphers(w, rd, rn, rm)
    q, u, size, scalar = w >> 30 & 1, w >> 29 & 1, w >> 22 & 3, w >> 28 & 1
    if top not in (0x0E, 0x0F, 0x1E, 0x1F) or scalar and not q:
        raise Unknown
    k = "8h" if q else "4h"
    if scalar and w & 0x3FBFFC00 == 0x1EA1F800:
        return "frecpx", [Shown(f"{'sd'[size & 1]}{n}") for n in (rd, rn)]

    def reg(n):
        return Shown(f"h{n}") if scalar else _v(n, k)
    if top & 1:
        return _by_element(w, q, u, size, rd, rn, scalar, reg)
    a = size >> 1
    if not w >> 21 & 1 and w >> 15 & 1 and w >> 10 & 1:                    # the additions of version 8.1 to 8.6
        what = w >> 11 & 15
        if u and what < 2 and size in (1, 2) and scalar:
            return ("sqrdmlah", "sqrdmlsh")[what], [Shown(f"{'?hs'[size]}{n}") for n in (rd, rn, rm)]
        if scalar:
            raise Unknown
        b, s = ("16b", "4s") if q else ("8b", "2s")
        if size == 2 and not u and what == 3:
            return "usdot", [_v(rd, s), _v(rn, b), _v(rm, b)]
        if size == 2 and q and (u, what) in ((0, 4), (1, 4), (0, 5)):
            return {(0, 4): "smmla", (1, 4): "ummla", (0, 5): "usmmla"}[u, what], [_v(rd, s), _v(rn, b), _v(rm, b)]
        if u and what >= 8 and size and (size < 3 or q) and (what < 12 or not what & 1):
            kind = ("", ("4h", "8h"), ("2s", "4s"), ("", "2d"))[size][q]
            name, turn = ("fcmla", (what & 3) * 90) if what < 12 else ("fcadd", 270 if what & 2 else 90)
            return name, [_v(rd, kind), _v(rn, kind), _v(rm, kind), Number(turn, True)]
        raise Unknown
    if w >> 21 & 1 and w >> 10 & 3 == 3 and not size & 1 and not scalar and w >> 11 & 31 in (25, 29):
        if (w >> 11 & 31 == 25) == bool(u):
            return f"fml{'as'[a]}l{'2' if u else ''}", [_v(rd, "4s" if q else "2s"), _v(rn, "4h" if q else "2h"), _v(rm, "4h" if q else "2h")]
        raise Unknown
    if w >> 21 & 3 == 2 and not w >> 14 & 3 and w >> 10 & 1:              # three of the same kind
        name = THREE[u, a, w >> 11 & 7]
        if scalar and name not in ALONE:
            raise Unknown
        return name, [reg(rd), reg(rn), reg(rm)]
    what = w >> 12 & 31
    if w >> 17 & 63 == 0x3C and w >> 10 & 3 == 2:                          # two registers
        if what < 12:
            raise Unknown
        name = {(0, 1, 31): "frecpx"}.get((u, a, what)) if (u, a, what) == (0, 1, 31) else TWO_FLOAT[u, a, what]
        if name in ("urecpe", "ursqrte") or name == "frecpx" and not scalar or scalar and name[:5] in ("frint", "fabs", "fneg", "fsqrt"):
            raise Unknown
        return name, [reg(rd), reg(rn), *([Shown("#0.0")] if 12 <= what <= 14 else [])]
    if w >> 17 & 31 == 0x18 and w >> 10 & 3 == 2 and not size & 1 and not u:       # the whole register becomes one number
        if scalar:
            return {(0, 12): "fmaxnmp", (0, 13): "faddp", (0, 15): "fmaxp", (1, 12): "fminnmp", (1, 15): "fminp"}[a, what], [Shown(f"h{rd}"), _v(rn, "2h")]
        return {(0, 12): "fmaxnmv", (1, 12): "fminnmv", (0, 15): "fmaxv", (1, 15): "fminv"}[a, what], [Shown(f"h{rd}"), _v(rn, k)]
    raise Unknown


def _by_element(w, q, u, size, rd, rn, scalar, reg) -> tuple:
    if w >> 10 & 1:
        if not scalar and not u and w >> 19 & 31 == 0 and w >> 10 & 63 == 0x3F:
            return "fmov", [reg(rd), Shown(_float_text((w >> 16 & 7) << 5 | w >> 5 & 31))]
        raise Unknown
    what, h, l, m = w >> 12 & 15, w >> 11 & 1, w >> 21 & 1, w >> 20 & 1
    low, place = w >> 16 & 15, h << 2 | l << 1 | m
    if size == 0 and (u, what) in BY:
        return BY[u, what], [reg(rd), reg(rn), Shown(f"v{low}.h[{place}]")]
    if scalar:
        raise Unknown
    b, s = ("16b", "4s") if q else ("8b", "2s")
    if not u and what == 15 and size in (0, 2):
        return "usdot" if size else "sudot", [_v(rd, s), _v(rn, b), Shown(f"v{m << 4 | low}.4b[{h << 1 | l}]")]
    if size == 2 and (u, what) in LONG:
        return LONG[u, what], [_v(rd, s), _v(rn, "4h" if q else "2h"), Shown(f"v{low}.h[{place}]")]
    if u and what & 9 == 1 and size in (1, 2):
        if size == 2 and (l or not q) or size == 1 and h and not q:
            raise Unknown
        spot = h if size == 2 else h << 1 | l
        kind = ("4h", "8h")[q] if size == 1 else "4s"
        return "fcmla", [_v(rd, kind), _v(rn, kind), Shown(f"v{m << 4 | low}.{'?hs'[size]}[{spot}]"), Number((what >> 1 & 3) * 90, True)]
    raise Unknown


def _ciphers(w: int, rd: int, rn: int, rm: int) -> tuple:
    if w >> 10 == 0x33B021:
        return "sm4e", [_v(rd, "4s"), _v(rn, "4s")]
    if w >> 21 == 0x673 and w >> 10 & 63 in (0x30, 0x31, 0x32):
        return ("sm3partw1", "sm3partw2", "sm4ekey")[w >> 10 & 3], [_v(n, "4s") for n in (rd, rn, rm)]
    if w >> 21 == 0x672:
        if not w >> 15 & 1:
            return "sm3ss1", [_v(n, "4s") for n in (rd, rn, rm, w >> 10 & 31)]
        if w >> 14 & 3 == 2:
            return SM3[w >> 10 & 3], [_v(rd, "4s"), _v(rn, "4s"), Shown(f"v{rm}.s[{w >> 12 & 3}]")]
    raise Unknown


def always(w: int) -> tuple:
    """The words of 32-bit ARM that have no condition."""
    from .neon import _reg, _regs
    q, low, part = w >> 6 & 1, w >> 8 & 15, w >> 4 & 1
    if w >> 24 == 0xF3 and not w >> 23 & 1 and part and low in (11, 12) and w >> 20 & 3 in (1, 2):
        return ("vqrdmlah", "vqrdmlsh")[low - 11] + f".s{8 << (w >> 20 & 3)}", _regs(w, q)
    if w >> 25 == 0x79 and w >> 23 & 1 and not part and q and low in (14, 15) and w >> 20 & 3 in (1, 2):
        size, u, rm = w >> 20 & 3, w >> 24 & 1, w & 15
        spot = f"d{rm & 7}[{(w >> 5 & 1) << 1 | rm >> 3}]" if size == 1 else f"d{rm}[{w >> 5 & 1}]"
        return ("vqrdmlah", "vqrdmlsh")[low - 14] + f".s{8 << size}", [_reg(w, 12, 22, u), _reg(w, 16, 7, u), Shown(spot)]
    if w >> 25 == 0x7E and low == 8 and not part:
        kind = ".f32" if w >> 20 & 1 else ".f16"
        if w >> 21 & 1:
            return "vcmla" + kind, [*_regs(w, q), Number((w >> 23 & 3) * 90, True)]
        if w >> 23 & 1:
            return "vcadd" + kind, [*_regs(w, q), Number(270 if w >> 24 & 1 else 90)]
    if w >> 24 == 0xFE and low == 8 and not part:
        d, n, m = _reg(w, 12, 22, q), _reg(w, 16, 7, q), w >> 5 & 1
        return ("vcmla.f32" if w >> 23 & 1 else "vcmla.f16"), [d, n, Shown(f"d{m << 4 | w & 15}[0]" if w >> 23 & 1 else f"d{w & 15}[{m}]"), Number((w >> 20 & 3) * 90, True)]
    if w >> 24 == 0xFC and w >> 20 & 3 == 2:
        if low == 13 and w >> 23 & 1 and not part:
            return "vusdot.s8", _regs(w, q)
        if low == 12 and q and not (w >> 23 & 1 and part):
            return "vusmmla.s8" if w >> 23 & 1 else f"v{'su'[part]}mmla.{'su'[part]}8", _regs(w, 1)
    if w >> 24 == 0xFE and w >> 20 & 3 == 0 and low == 13 and w >> 23 & 1:
        return ("vsudot.u8" if part else "vusdot.s8"), [_reg(w, 12, 22, q), _reg(w, 16, 7, q), Shown(f"d{w & 15}[{w >> 5 & 1}]")]
    raise Unknown
