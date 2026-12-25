"""Half-size numbers (16 bits) and bfloat16 of 32-bit ARM, for neon.py and arm32.py (reva-more-04, gap G68). Nothing is run.

A half-size word is the word for normal numbers (32 bits) with one field changed. So that field is turned back, the old reader reads the word, and the kind is renamed.
Analogy: the same recipe for half a cake; only the size on the card differs.
"""
from __future__ import annotations

from .arm64 import Place, Shown, Unknown


def _renamed(got: tuple) -> tuple:
    name, ops = got
    if "f32" not in name:
        raise Unknown
    return name.replace("f32", "f16"), ops


def alone(w: int, pc: int, c: str) -> tuple:
    """One number: helper number 9 where normal numbers have 10."""
    from .neon import REG, _r, float_
    kind = w >> 25 & 7
    if kind == 6:                                                         # load and store
        if not w >> 24 & 1 or w >> 21 & 1:
            raise Unknown
        base, disp = REG[w >> 16 & 15], (w & 255) * 2 * (1 if w >> 23 & 1 else -1)
        tail = f", #{disp}" if disp else "" if w >> 23 & 1 else ", #-0"
        return ("vldr" if w >> 20 & 1 else "vstr") + c + ".16", [_r(w, 0, 12, 22), Place(base, disp, size=2, shown=f"[{base}{tail}]")]
    old = w & ~0xF00 | 0xA00
    if w >> 4 & 1:
        if w >> 21 & 7 or w >> 28 == 15:
            raise Unknown
        name, ops = float_(old, pc, c)
        return name + ".f16", ops
    if w >> 28 != 15 and w >> 23 & 1 and w >> 20 & 3 == 3 and w >> 6 & 1:
        low, top = w >> 16 & 15, w >> 7 & 1
        if low == 3:
            return f"vcvt{'t' if top else 'b'}{c}.bf16.f32", [_r(w, 0, 12, 22), _r(w, 0, 0, 5)]
        if low in (0, 2) and not top or low == 2 or low == 7 and top:
            raise Unknown
    return _renamed(float_(old, pc, c))


def _d(w: int, low: int, high: int) -> str:
    return f"d{(w >> high & 1) << 4 | w >> low & 15}"


def _s(w: int, low: int, high: int) -> str:
    return f"s{(w >> low & 15) << 1 | w >> high & 1}"


def vector(w: int) -> tuple:
    from .neon import _r, _reg, _regs, _three
    q, u, what, b = w >> 6 & 1, w >> 24 & 1, w >> 8 & 15, w >> 4 & 1
    if w >> 25 == 0x79 and not w >> 23 & 1 and what > 11 and w >> 20 & 1 and (what > 12 or b):
        return _renamed(_three(w ^ 1 << 20))
    if w & 0xFFBF0F50 == 0xFEB00A40:                                       # the upper half of a register out or in
        return "vins.f16" if w >> 7 & 1 else "vmovx.f16", [_r(w, 0, 12, 22), _r(w, 0, 0, 5)]
    if w >> 24 == 0xFE and what == 9:
        return alone(w, 0, "")
    top, element = w >> 20 & 11, w >> 24 == 0xFE                          # bit 22 belongs to a register
    if w >> 24 not in (0xFC, 0xFE) or w >> 8 & 15 not in (8, 12, 13):
        raise Unknown
    if what == 13 and not b and top == 0:                                  # products of two pairs, added
        if element:
            return "vdot.bf16", [*_regs(w & ~0x2F, q)[:2], Shown(f"d{w & 15}[{w >> 5 & 1}]")]
        return "vdot.bf16", _regs(w, q)
    if what == 12 and not b and top == 0 and q and not element:
        return "vmmla.bf16", _regs(w, 1)
    if what == 8 and b:
        if top == 3:
            name = f"vfma{'t' if q else 'b'}.bf16"
            if element:
                return name, [_reg(w, 12, 22, 1), _reg(w, 16, 7, 1), Shown(f"d{w & 7}[{(w >> 5 & 1) << 1 | w >> 3 & 1}]")]
            return name, _regs(w, 1)
        if not element and top in (2, 10) or element and top in (0, 1):
            name = "vfmsl.f16" if (top == 10 if not element else top == 1) else "vfmal.f16"
            one = _d if q else _s
            if not element:
                last = one(w, 0, 5)
            elif q:
                last = Shown(f"d{w & 7}[{(w >> 5 & 1) << 1 | w >> 3 & 1}]")
            else:
                last = Shown(f"s{(w & 7) << 1 | w >> 5 & 1}[{w >> 3 & 1}]")
            return name, [_reg(w, 12, 22, q), one(w, 16, 7), last]
    raise Unknown
