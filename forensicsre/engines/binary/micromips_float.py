"""Floating point of microMIPS: the words of the POOL32F family (reva-final-08, gap G68). Part of micromips.py. Nothing is run.

Analogy: one drawer of the shorthand book, with every word for numbers with a point. The lower half of the word says which one it is.
"""
from .arm64 import Shown, Unknown

COMPARE = "f un eq ueq olt ult ole ule sf ngle seq ngl lt nge le ngt".split()
FOUR = {op << 3 | kind: f"{name}.{'s d ps'.split()[f]}" for f in range(3) for op, name, kind in ((0, "madd", 1), (0, "nmadd", 2), (4, "msub", 1), (4, "nmsub", 2)) for op in (op | f,)}
FOUR[0x19] = "alnv.ps"
THREE = {f << 8 | op: f"{name}.{'s d ps'.split()[f]}" for f in range(3) for op, name in ((0x30, "add"), (0x70, "sub"), (0xB0, "mul"), (0xF0, "div")) if (f, op) != (2, 0xF0)}
THREE |= {0x080: "pll.ps", 0x0C0: "plu.ps", 0x100: "pul.ps", 0x140: "puu.ps", 0x180: "cvt.ps.s"}
WITH_WHOLE = {f << 8 | op: f"{name}.{'s d ps'.split()[f]}" for f in range(3) for op, name in ((0x38, "movn"), (0x78, "movz"))}
MEMORY = {0x048: "lwxc1", 0x088: "swxc1", 0x0C8: "ldxc1", 0x108: "sdxc1", 0x148: "luxc1", 0x188: "suxc1", 0x1A0: "prefx"}
FLAG = {f << 9 | op: f"{name}.{'s d ps'.split()[f]}" for f in range(3) for op, name in ((0x20, "movf"), (0x60, "movt"))}
WHOLE_FLAG = {0x17B: "movf", 0x97B: "movt"}
MOVE = {0x103B: "cfc1", 0x183B: "ctc1", 0x203B: "mfc1", 0x243B: "dmfc1", 0x283B: "mtc1", 0x2C3B: "dmtc1", 0x303B: "mfhc1", 0x383B: "mthc1"}
TWO = {0x007B: "mov.s", 0x207B: "mov.d", 0x407B: "mov.ps", 0x037B: "abs.s", 0x237B: "abs.d", 0x437B: "abs.ps", 0x0B7B: "neg.s", 0x2B7B: "neg.d", 0x4B7B: "neg.ps",
       0x137B: "cvt.d.s", 0x337B: "cvt.d.w", 0x537B: "cvt.d.l", 0x1B7B: "cvt.s.d", 0x3B7B: "cvt.s.w", 0x5B7B: "cvt.s.l", 0x213B: "cvt.s.pl", 0x293B: "cvt.s.pu"}
for _f, _name in enumerate("sd"):
    for _code, _word in ((0x013B, "cvt.l"), (0x093B, "cvt.w"), (0x023B, "rsqrt"), (0x0A3B, "sqrt"), (0x123B, "recip"), *(
            (0x033B | _i << 12 | _w << 11, f"{_how}.{'lw'[_w]}") for _i, _how in enumerate(("floor", "ceil", "trunc", "round")) for _w in (0, 1))):
        TWO[_code | _f << 14] = f"{_word}.{_name}"


def pool32f(w: int, o32, bits: int) -> tuple:
    """The word as (name, operands)."""
    def f(at: int) -> Shown:
        return Shown(f"$f{w >> at & 31}")
    low, high, base = w & 0xFFFF, w >> 21 & 31, w >> 16 & 31
    if low & 0x3F in FOUR:
        return FOUR[low & 0x3F], [f(11), f(16), f(21), o32[w >> 6 & 31]] if low & 0x3F == 0x19 else [f(11), f(6), f(16), f(21)]
    code = low & 0x7FF
    if code in THREE:
        return THREE[code], [f(11), f(16), f(21)]
    if code in WITH_WHOLE:
        return WITH_WHOLE[code], [f(11), f(16), o32[high]]
    if code in MEMORY:
        return MEMORY[code], [Shown(f"{w >> 11 & 31:#x}") if code == 0x1A0 else f(11), Shown(f"{o32[high]}({o32[base]})")]
    flag = Shown(f"$fcc{low >> 13}")
    code = low & 0x1FFF
    if code in FLAG:
        return FLAG[code], [f(21), f(16), flag]
    if code in WHOLE_FLAG:
        return WHOLE_FLAG[code], [o32[high], o32[base], flag]
    if code & 0x3F == 0x3C and code >> 10 < 3:
        return f"c.{COMPARE[code >> 6 & 15]}.{'s d ps'.split()[code >> 10]}", ([flag] if low >> 13 else []) + [f(16), f(21)]
    if low in TWO:
        return TWO[low], [f(21), f(16)]
    if low in MOVE and not (bits == 32 and low in (0x243B, 0x2C3B)):
        return MOVE[low], [o32[high], Shown(f"${base}") if low in (0x103B, 0x183B) else f(16)]
    raise Unknown
