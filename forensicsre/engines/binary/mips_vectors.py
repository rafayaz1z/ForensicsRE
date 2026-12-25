"""MIPS vector instructions for the pseudo-C (reva-more-04, gap G68): DSP (four bytes or two halves in one normal register) and MSA (registers of 128 bits). Nothing is run.

Analogy: a tray with several glasses. One helper is one rule for all glasses, for example "add, but stop at the largest number".
DSP keeps notes in a control register (dspctrl): did a sum stop at the limit, the results of a comparison, a position. Where nobody reads the notes, the pseudo-C leaves them out.
MSA registers share their lower half with the floating point registers: here F3 is the lower and W3h the upper half of $w3.

Not done (they stay ASM lines): DSP on 64-bit MIPS, the control registers of MSA, reading or writing user memory from the kernel (EVA).
"""
from __future__ import annotations

import re

from .pseudo import cut, k, op, rel, sx, zx
from .risc_last import fn
from .risc_vectors import Wrong, common, each, inverse, lane, pack, spread

TEXT: dict = {}
S16, S32 = (-32768, 32767), (-2147483648, 2147483647)


def _c(n: int) -> str:
    return f"(-{-n - 1}ll - 1)" if n < 0 else f"{n}ll"


# ================================================================================================ DSP: 32 bits
def _dsp(name: str, w: int, t: str, expr: str, limits=None, stop: bool = False, bit: int = 0, before: str = "", inputs: str = "u32 p, u32 q") -> None:
    """dsp_NAME: the result; dsp_note_NAME: the control register with the note "did not fit". t: type of a glass."""
    body = f"u32 r = 0, no = 0; for (int i = 0; i < 32; i += {w}) {{ i64 a = ({t})(p >> i), b = ({t})(q >> i); {before}i64 x = {expr}; "
    if limits:
        body += f"if (x < {_c(limits[0])} || x > {_c(limits[1])}) {{ no = 1; " + (f"x = x < 0 ? {_c(limits[0])} : {_c(limits[1])}; " if stop else "") + "} "
    body += f"r |= (u32)(u{w})x << i; }} "
    key = name.replace(".", "_")
    TEXT[f"dsp_{key}"] = f"static inline u32 dsp_{key}({inputs}) {{ {body}return r; }}", ()
    if bit:
        TEXT[f"dsp_note_{key}"] = f"static inline u32 dsp_note_{key}(u32 ctrl, {inputs}) {{ {body}return ctrl | no << {bit}; }}", ()


NOTED: dict = {}                                                          # {name: has it a note?}
for _s, _st in (("", False), ("_s", True)):
    for _n, _e in (("add", "a + b"), ("sub", "a - b")):
        for _suffix, _w, _t, _lim in (("q%s.ph", 16, "i16", S16), ("u%s.qb", 8, "u8", (0, 255)), ("u%s.ph", 16, "u16", (0, 65535)), ("q%s.w", 32, "i32", S32)):
            _dsp(_n + _suffix % _s, _w, _t, _e, _lim, _st, 20)
for _n, _e in (("add", "a + b"), ("sub", "a - b")):
    for _r in ("", "_r"):
        _x = f"({_e}{' + 1' if _r else ''}) >> 1"
        _dsp(f"{_n}qh{_r}.ph", 16, "i16", _x)
        _dsp(f"{_n}qh{_r}.w", 32, "i32", _x)
        _dsp(f"{_n}uh{_r}.qb", 8, "u8", _x)
for _f, _w in (("qb", 8), ("ph", 16), ("w", 32)):
    _hi = (1 << _w - 1) - 1
    _dsp(f"absq_s.{_f}", _w, f"i{_w}", "b < 0 ? -b : b", (-_hi - 1, _hi), True, 20)
_dsp("mul.ph", 16, "i16", "a * b", S16, False, 21)
_dsp("mul_s.ph", 16, "i16", "a * b", S16, True, 21)
for _f, _w in (("ph", 16), ("w", 32)):
    _hi = (1 << _w - 1) - 1
    _dsp(f"mulq_rs.{_f}", _w, f"i{_w}", f"a * b + (1ll << {_w - 2}) >> {_w - 1}", (-_hi - 1, _hi), True, 21)
    _dsp(f"mulq_s.{_f}", _w, f"i{_w}", f"a * b >> {_w - 1}", (-_hi - 1, _hi), True, 21)
for _f, _w in (("qb", 8), ("ph", 16), ("w", 32)):                         # q: how far
    _t, _hi = "u8" if _w == 8 else f"i{_w}", (255 if _w == 8 else (1 << _w - 1) - 1)
    _lo = 0 if _w == 8 else -_hi - 1
    _dsp(f"shll.{_f}", _w, _t, f"a * (1ll << (q & {_w - 1}))", (_lo, _hi), False, 22)
    if _w > 8:
        _dsp(f"shll_s.{_f}", _w, _t, f"a * (1ll << (q & {_w - 1}))", (_lo, _hi), True, 22)
    for _r in ("", "_r"):
        _dsp(f"shra{_r}.{_f}", _w, f"i{_w}", f"(q & {_w - 1}) ? (a >> (q & {_w - 1}) - 1) + {int(bool(_r))} >> 1 : a")
    _dsp(f"shrl.{_f}", _w, f"u{_w}", f"a >> (q & {_w - 1})")
_U = "static inline u32 "
_Q15 = "static inline i64 q15(u32 a, u32 b) { i64 x = (i64)(i16)a * (i16)b * 2; return x > 2147483647ll ? 2147483647ll : x; }    /* product of two fractions, stopped at the limit */"
TEXT.update({
    "q15": (_Q15, ()),
    "dsp_muleq_s_w_phl": (_U + "dsp_muleq_s_w_phl(u32 p, u32 q) { return q15(p >> 16, q >> 16); }", ("q15",)),
    "dsp_muleq_s_w_phr": (_U + "dsp_muleq_s_w_phr(u32 p, u32 q) { return q15(p, q); }", ("q15",)),
    "dsp_note_muleq_s_w_phl": (_U + "dsp_note_muleq_s_w_phl(u32 ctrl, u32 p, u32 q) { return ctrl | (p >> 16 == 0x8000 && q >> 16 == 0x8000) << 21; }", ()),
    "dsp_note_muleq_s_w_phr": (_U + "dsp_note_muleq_s_w_phr(u32 ctrl, u32 p, u32 q) { return ctrl | ((u16)p == 0x8000 && (u16)q == 0x8000) << 21; }", ()),
    "dsp_precr_qb_ph": (_U + "dsp_precr_qb_ph(u32 p, u32 q) { return (p >> 16 & 255) << 24 | (p & 255) << 16 | (q >> 16 & 255) << 8 | (q & 255); }", ()),
    "dsp_precrq_qb_ph": (_U + "dsp_precrq_qb_ph(u32 p, u32 q) { return (p >> 24) << 24 | (p >> 8 & 255) << 16 | (q >> 24) << 8 | (q >> 8 & 255); }", ()),
    "dsp_precrq_rs_ph_w": (_U + "dsp_precrq_rs_ph_w(u32 p, u32 q) { i64 a = (i64)(i32)p + 0x8000 >> 16, b = (i64)(i32)q + 0x8000 >> 16; return (u32)(u16)(a > 32767 ? 32767 : a) << 16 | (u16)(b > 32767 ? 32767 : b); }", ()),
    "dsp_note_precrq_rs_ph_w": (_U + "dsp_note_precrq_rs_ph_w(u32 ctrl, u32 p, u32 q) { return ctrl | ((i32)p > 0x7fff7fff || (i32)q > 0x7fff7fff) << 22; }", ()),
    "u8_of_q15": (_U + "u8_of_q15(u32 a) { i32 x = (i16)a; return x < 0 ? 0 : x > 0x7f80 ? 255 : x >> 7; }", ()),
    "dsp_precrqu_s_qb_ph": (_U + "dsp_precrqu_s_qb_ph(u32 p, u32 q) { return u8_of_q15(p >> 16) << 24 | u8_of_q15(p) << 16 | u8_of_q15(q >> 16) << 8 | u8_of_q15(q); }", ("u8_of_q15",)),
    "dsp_note_precrqu_s_qb_ph": (_U + "dsp_note_precrqu_s_qb_ph(u32 ctrl, u32 p, u32 q) { for (int i = 0; i < 32; i += 16) if ((u16)(p >> i) > 0x7f80 || (u16)(q >> i) > 0x7f80) ctrl |= 1 << 22; return ctrl; }", ()),
    "bytes_added": (_U + "bytes_added(u32 p) { return (p & 255) + (p >> 8 & 255) + (p >> 16 & 255) + (p >> 24); }", ()),
    "bits_turned16": (_U + "bits_turned16(u32 p) { u32 r = 0; for (int i = 0; i < 16; i++) r |= (p >> i & 1) << 15 - i; return r; }", ()),
    "dsp_insv": (_U + "dsp_insv(u32 ctrl, u32 old, u32 p) { u32 at = ctrl & 31, n = ctrl >> 7 & 63; u64 mask = ((1ull << n) - 1) << at; return n ? old & ~(u32)mask | (u32)((u64)p << at & mask) : old; }", ()),
    "dsp_modsub": (_U + "dsp_modsub(u32 p, u32 q) { return p ? p - (q & 255) : q >> 8 & 0xffff; }", ()),
    "dsp_note_addsc": (_U + "dsp_note_addsc(u32 ctrl, u32 p, u32 q) { return ctrl & ~(1u << 13) | (u32)(p + q < p) << 13; }", ()),
    "dsp_note_addwc": (_U + "dsp_note_addwc(u32 ctrl, u32 p, u32 q) { i64 x = (i64)(i32)p + (i32)q + (ctrl >> 13 & 1); return ctrl | (x != (i32)x) << 20; }", ()),
    "dsp_mask": (_U + "dsp_mask(u32 which) { return (which & 1 ? 0x3f : 0) | (which & 2 ? 0x1f80 : 0) | (which & 4 ? 0x2000 : 0) | (which & 8 ? 0xff0000 : 0) | (which & 16 ? 0x0f000000 : 0) | (which & 32 ? 0x4000 : 0); }", ()),
    # ---- the pairs hi and lo: 64 bits
    "acc_stop32": ("static inline u64 acc_stop32(u64 x) { i64 a = x; return a > 2147483647ll ? 2147483647ll : a < -2147483648ll ? -2147483648ll : a; }", ()),
    "acc_stop33": ("static inline u64 acc_stop33(u64 x) { return (x >> 32 ^ x >> 31) & 1 ? x >> 32 & 1 ? -2147483648ll : 2147483647ll : (i64)(i32)x; }    /* only the bits 32 and 31 decide */", ()),
    "acc_add_stop": ("static inline u64 acc_add_stop(u64 x, u64 y) { u64 s = x + y; return (~(x ^ y) & (x ^ s)) >> 63 ? (x >> 63 ? 1ull << 63 : ~(1ull << 63)) : s; }", ()),
    "q31_product": ("static inline u64 q31_product(u32 p, u32 q) { return p == 1u << 31 && q == 1u << 31 ? ~(1ull << 63) : (u64)((i64)(i32)p * (i32)q) * 2; }", ()),
    "both_8000": (_U + "both_8000(u32 a, u32 b) { return (u16)a == 0x8000 && (u16)b == 0x8000; }", ()),
    "acc_part": ("static inline i64 acc_part(u64 acc, u32 by, int round) { by &= 31; i64 a = by ? (i64)acc >> by - 1 : (i64)acc; return by ? (a >> 1) + (round & a & 1) : a; }", ()),
    "acc_extr_r": (_U + "acc_extr_r(u64 acc, u32 by) { return acc_part(acc, by, 1); }", ("acc_part",)),
    "acc_extr_rs": (_U + "acc_extr_rs(u64 acc, u32 by) { i64 x = acc_part(acc, by, 1); return x > 2147483647ll || by % 32 == 0 && 0 ? 0x7fffffff : x < -2147483648ll ? 0x80000000 : x; }", ("acc_part",)),
    "acc_extr_s_h": (_U + "acc_extr_s_h(u64 acc, u32 by) { i64 x = (i64)acc >> (by & 31); return x > 32767 ? 32767 : x < -32768 ? -32768 : x; }", ()),
    "dsp_note_extr": (_U + "dsp_note_extr(u32 ctrl, u64 acc, u32 by) { i64 x = acc_part(acc, by, 0), y = acc_part(acc, by, 1); return ctrl | (x != (i32)x || y != (i32)y) << 23; }", ("acc_part",)),
    "dsp_note_extr_s_h": (_U + "dsp_note_extr_s_h(u32 ctrl, u64 acc, u32 by) { i64 x = (i64)acc >> (by & 31); return ctrl | (x != (i16)x) << 23; }", ()),
    "acc_field": ("static inline u64 acc_field(u32 ctrl, u32 old, u64 acc, u32 size, int move) { i32 at = ctrl & 63, end = at - (i32)((size & 31) + 1); if (end < -1) return old | (u64)(ctrl | 1 << 14) << 32; "
                  "u64 x = acc >> end + 1 & ((2ull << (size & 31)) - 1); ctrl &= ~(1u << 14); if (move) ctrl = ctrl & ~63u | (end & 63); return x | (u64)ctrl << 32; }    /* the bits from the noted position down; upper half: the notes */", ()),
    "acc_shift": ("static inline u64 acc_shift(u64 acc, u32 by) { i32 n = (i32)(by << 26) >> 26; return n < 0 ? acc << -n : acc >> n; }", ()),
})
for _c1 in ("eq", "lt", "le"):
    _op = {"eq": "==", "lt": "<", "le": "<="}[_c1]
    for _f, _w, _t in (("ph", 16, "i16"), ("qb", 8, "u8")):
        TEXT[f"dsp_cmp_{_c1}_{_f}"] = _U + f"dsp_cmp_{_c1}_{_f}(u32 p, u32 q) {{ u32 r = 0; for (int i = 0; i < {32 // _w}; i++) r |= (({_t})(p >> {_w} * i) {_op} ({_t})(q >> {_w} * i)) << i; return r; }}", ()
for _f, _w in (("ph", 16), ("qb", 8)):
    TEXT[f"dsp_pick_{_f}"] = _U + f"dsp_pick_{_f}(u32 ctrl, u32 p, u32 q) {{ u32 r = 0; for (int i = 0; i < {32 // _w}; i++) r |= ((ctrl >> 24 + i & 1 ? p : q) >> {_w} * i & {(1 << _w) - 1}) << {_w} * i; return r; }}", ()

NOTES = "dspctrl"
SUMS = {"dpa.w.ph": ("+", "ss", 0), "dps.w.ph": ("-", "ss", 0), "dpax.w.ph": ("+", "ss", 1), "dpsx.w.ph": ("-", "ss", 1)}


def _h(a, high: bool, sign: bool = True):
    """One half of a register as 8 bytes."""
    return (sx if sign else zx)(cut(op(">>", a, k(16, 1), 4) if high else a, 2), 8)


def _byte(a, i: int, size: int = 8):
    return zx(cut(op(">>", a, k(8 * i, 1), 4), 1), size)


def dsp(arch, step) -> list | None:
    """The effects of one DSP instruction; None: not one of these."""
    from .arm64 import Place
    from .risc_lift import if_, joined, load
    from .risc_vectors import number
    n, ops = step.name, step.operands
    if arch.w != 4 or not ops:
        return None
    o, ctrl = ops[0], ("v", NOTES, 4)

    def reg(i):
        return arch.reg(ops[i], 4)

    def value(i):
        return k(ops[i].value if hasattr(ops[i], "value") else number(ops[i]), 4) if type(ops[i]) is not str else reg(i)

    def note(e) -> list:
        return [("set", NOTES, e)]
    if n == "lsa":
        return arch.put(o, op("+", op("<<", reg(1), k(ops[3].value, 1), 4), reg(2), 4))
    if n in ("lwx", "lhx", "lbux"):
        size = {"w": 4, "h": 2, "b": 1}[n[1]]
        return arch.put(o, (zx if n[-2] == "u" else sx)(load(arch.place(ops[1]), size), 4))
    # ---- hi and lo, and the three further pairs
    acc = next((str(x) for x in ops if str(x).startswith("$ac")), None)
    lo, hi = ("lo", "hi") if acc in (None, "$ac0") else (f"lo{acc[3:]}", f"hi{acc[3:]}")
    if acc:
        whole, rest = joined(("v", lo, 4), ("v", hi, 4)), [i for i, x in enumerate(ops) if str(x) != acc]

        def keep(e) -> list:
            return [("pair", lo, hi, e)]
        if n in ("mfhi", "mflo"):
            return arch.put(o, ("v", hi if n == "mfhi" else lo, 4))
        if n in ("mthi", "mtlo"):
            return [("set", hi if n == "mthi" else lo, reg(0))]
        if n in ("mult", "multu", "madd", "maddu", "msub", "msubu"):
            grow = zx if n[-1] == "u" else sx
            r = op("*", grow(reg(rest[0]), 8), grow(reg(rest[1]), 8), 8)
            return keep(r if n[1] == "u" else op("+" if n[1] == "a" else "-", whole, r, 8))
        if n == "mthlip":
            return [("set", hi, ("v", lo, 4)), ("set", lo, reg(0))] + note(op("|", op("&", ctrl, k(~63, 4), 4), op("&", op("+", ctrl, k(32, 4), 4), k(63, 4), 4), 4))
        if n in ("shilo", "shilov"):
            return keep(fn("acc_shift", whole, value(1)))
        if m := re.fullmatch(r"extr(v?)(_r|_rs)?\.w|extr(v?)_s\.h", n):
            by = value(2)
            if n.endswith("_s.h"):
                return arch.put(o, fn("acc_extr_s_h", whole, by, size=4)) + note(fn("dsp_note_extr_s_h", ctrl, whole, by, size=4))
            by = op("&", by, k(31, 4), 4)
            r = fn("acc_extr" + m[2], whole, by, size=4) if m[2] else cut(op(">>", whole, cut(by, 1), 8), 4)
            return arch.put(o, r) + note(fn("dsp_note_extr", ctrl, whole, by, size=4))
        if n in ("extp", "extpv", "extpdp", "extpdpv"):
            e = fn("acc_field", ctrl, reg(0), whole, value(2), k(int("dp" in n[3:]), 4))
            return [("pair", o, NOTES, e)] if o != "zero" else note(cut(op(">>", e, k(32, 1), 8), 4))
        a, b, last = reg(1), reg(2), 16 + int(acc[3:])
        if n in SUMS:
            sign, _, cross = SUMS[n]
            r = op("+", op("*", _h(a, True), _h(b, not cross), 8), op("*", _h(a, False), _h(b, bool(cross)), 8), 8)
            return keep(op(sign, whole, r, 8))
        if n == "mulsa.w.ph":
            return keep(op("+", whole, op("-", op("*", _h(a, True), _h(b, True), 8), op("*", _h(a, False), _h(b, False), 8), 8), 8))
        if m := re.fullmatch(r"dp([as])u\.h\.qb([lr])", n):
            at = (3, 2) if m[2] == "l" else (1, 0)
            r = op("+", *(op("*", _byte(a, i), _byte(b, i), 8) for i in at), 8)
            return keep(op("+" if m[1] == "a" else "-", whole, r, 8))

        def over(*pairs):
            e = None
            for p, q in pairs:
                x = fn("both_8000", p, q, size=4)
                e = x if e is None else op("|", e, x, 4)
            return note(op("|", ctrl, op("<<", e, k(last, 1), 4), 4))

        def up(x):
            return op(">>", x, k(16, 1), 4)
        if m := re.fullmatch(r"dp([as])q(x?)_s(a?)\.w\.ph|mulsaq_s\.w\.ph", n):
            cross, stop, minus = m[2] == "x", m[3] == "a", m[1] == "s"
            one, two = (up(a), b if cross else up(b)), (a, up(b) if cross else b)
            p, q = fn("q15", *one), fn("q15", *two)
            if n[0] == "m":
                return keep(op("+", whole, op("-", p, q, 8), 8)) + over(one, two)
            r = op("-" if minus else "+", whole, op("+", p, q, 8), 8)
            if not stop:
                return keep(r) + over(one, two)
            e = op("|", op("|", fn("both_8000", *one, size=4), fn("both_8000", *two, size=4), 4), if_(rel("!=", fn("acc_stop32", r), r), k(1, 4), k(0, 4), 4), 4)
            return keep(fn("acc_stop32", r)) + note(op("|", ctrl, op("<<", e, k(last, 1), 4), 4))
        if m := re.fullmatch(r"maq_s(a?)\.w\.ph([lr])", n):
            one = (up(a), up(b)) if m[2] == "l" else (a, b)
            r = op("+", whole, fn("q15", *one), 8)
            if not m[1]:
                return keep(r) + over(one)
            e = op("|", fn("both_8000", *one, size=4), op("&", cut(op("^", op(">>", r, k(32, 1), 8), op(">>", r, k(31, 1), 8), 8), 4), k(1, 4), 4), 4)
            return keep(fn("acc_stop33", r)) + note(op("|", ctrl, op("<<", e, k(last, 1), 4), 4))
        if n in ("dpaq_sa.l.w", "dpsq_sa.l.w"):
            x = fn("q31_product", a, b)
            y = x if n[2] == "a" else op("-", k(0, 8), x, 8)
            r = fn("acc_add_stop", whole, y)
            e = op("|", if_(rel("!=", r, op("+", whole, y, 8)), k(1, 4), k(0, 4), 4), if_(rel("==", x, k((1 << 63) - 1, 8)), k(1, 4), k(0, 4), 4), 4)
            return keep(r) + note(op("|", ctrl, op("<<", e, k(last, 1), 4), 4))
        return None
    # ---- notes
    if n in ("rddsp", "wrdsp"):
        which = ops[1].value
        mask = (0x3F if which & 1 else 0) | (0x1F80 if which & 2 else 0) | (0x2000 if which & 4 else 0) | (0xFF0000 if which & 8 else 0) | (0x0F000000 if which & 16 else 0) | (0x4000 if which & 32 else 0)
        if n == "rddsp":
            return arch.put(o, op("&", ctrl, k(mask, 4), 4))
        return note(op("|", op("&", ctrl, k(~mask, 4), 4), op("&", reg(0), k(mask, 4), 4), 4))
    if m := re.fullmatch(r"cmp(u|gu|gdu)?\.(eq|lt|le)\.(ph|qb)", n):
        at = 1 if m[1] in ("gu", "gdu") else 0
        r = fn(f"dsp_cmp_{m[2]}_{m[3]}", reg(at), reg(at + 1), size=4)
        kept = note(op("|", op("&", ctrl, k(~((3 if m[3] == "ph" else 15) << 24), 4), 4), op("<<", r, k(24, 1), 4), 4)) if m[1] != "gu" else []
        return (arch.put(o, r) if at else []) + kept
    if n in ("pick.qb", "pick.ph"):
        return arch.put(o, fn("dsp_" + n.replace(".", "_"), ctrl, reg(1), reg(2), size=4))
    if n == "insv":
        return arch.put(o, fn("dsp_insv", ctrl, reg(0), reg(1), size=4))
    if n in ("addsc", "addwc"):
        r = op("+", reg(1), reg(2), 4)
        return arch.put(o, r if n == "addsc" else op("+", r, op("&", op(">>", ctrl, k(13, 1), 4), k(1, 4), 4), 4)) + note(fn(f"dsp_note_{n}", ctrl, reg(1), reg(2), size=4))
    # ---- moves
    if n in ("append", "prepend", "balign"):
        by, old, a = ops[2].value, reg(0), reg(1)
        if n == "balign":
            by = by & 3
            return arch.put(o, op("|", op("<<", old, k(8 * by, 1), 4), op(">>", a, k(32 - 8 * by, 1), 4), 4) if by else old)
        if not by:
            return arch.put(o, old)
        if n == "append":
            return arch.put(o, op("|", op("<<", old, k(by, 1), 4), op("&", a, k((1 << by) - 1, 4), 4), 4))
        return arch.put(o, op("|", op("<<", a, k(32 - by, 1), 4), op(">>", old, k(by, 1), 4), 4))
    if n in ("repl.qb", "repl.ph"):
        v = ops[1].value
        return arch.put(o, k((v & 255) * 0x01010101 if n[-1] == "b" else (v & 0xFFFF) * 0x10001, 4))
    if n in ("replv.qb", "replv.ph"):
        return arch.put(o, op("*", zx(cut(reg(1), 1 if n[-1] == "b" else 2), 4), k(0x01010101 if n[-1] == "b" else 0x10001, 4), 4))
    if n == "packrl.ph":
        return arch.put(o, op("|", op("<<", reg(1), k(16, 1), 4), op(">>", reg(2), k(16, 1), 4), 4))
    if n == "precrq.ph.w":
        return arch.put(o, op("|", op("&", reg(1), k(0xFFFF0000, 4), 4), op(">>", reg(2), k(16, 1), 4), 4))
    if m := re.fullmatch(r"precr_sra(_r)?\.ph\.w", n):
        by = k(ops[2].value, 4)
        a, b = (fn("dsp_shra" + (m[1] or "") + "_w", x, by, size=4) if m[1] else op(">>s", x, cut(by, 1), 4) for x in (reg(0), reg(1)))
        return arch.put(o, op("|", op("<<", a, k(16, 1), 4), op("&", b, k(0xFFFF, 4), 4), 4))
    if n in ("preceq.w.phl", "preceq.w.phr"):
        return arch.put(o, op("&", reg(1), k(0xFFFF0000, 4), 4) if n[-1] == "l" else op("<<", reg(1), k(16, 1), 4))
    if m := re.fullmatch(r"prece(q?)u\.ph\.qb([lr]a?)", n):
        top, low = {"l": (3, 2), "r": (1, 0), "la": (3, 1), "ra": (2, 0)}[m[2]]
        by = 7 if m[1] else 0
        return arch.put(o, op("|", op("<<", _byte(reg(1), top, 4), k(16 + by, 1), 4), op("<<", _byte(reg(1), low, 4), k(by, 1), 4) if by else _byte(reg(1), low, 4), 4))
    if n == "raddu.w.qb":
        return arch.put(o, fn("bytes_added", reg(1), size=4))
    if n == "bitrev":
        return arch.put(o, fn("bits_turned16", reg(1), size=4))
    if n == "modsub":
        return arch.put(o, fn("dsp_modsub", reg(1), reg(2), size=4))
    if m := re.fullmatch(r"muleu_s\.ph\.qb([lr])", n):
        a, b = reg(1), reg(2)
        row = op("|", op("<<", _byte(a, 3 if m[1] == "l" else 1, 4), k(16, 1), 4), _byte(a, 2 if m[1] == "l" else 0, 4), 4)
        return arch.put(o, fn("dsp_mulu_s_ph", row, b, size=4)) + note(fn("dsp_note_mulu_s_ph", ctrl, row, b, size=4))
    # ---- the same work on every glass
    key = "dsp_" + re.sub(r"^(shll|shra|shrl)v", r"\1", n).replace(".", "_")
    if key in TEXT and len(ops) in (2, 3):
        a, b = (reg(1), value(2)) if len(ops) == 3 else (k(0, 4), reg(1))
        other = key.replace("dsp_", "dsp_note_")
        return arch.put(o, fn(key, a, b, size=4)) + (note(fn(other, ctrl, a, b, size=4)) if other in TEXT else [])
    return None


_dsp("mulu_s.ph", 16, "u16", "a * b", (0, 65535), True, 21)

# ================================================================================================ MSA: 128 bits
_E: dict = {}                                                             # {name: (signed?, expression)}; a: ws, b: wt or the number, c: wd before; M and N: largest and smallest, U: largest without sign, w: bits
for _n, _signed, _e in (
        ("addv", 0, "a + b"), ("subv", 0, "a - b"), ("mulv", 0, "(u64)a * b"), ("maddv", 0, "c + (u64)a * b"), ("msubv", 0, "c - (u64)a * b"),
        ("max_s", 1, "a > b ? a : b"), ("max_u", 0, "a > b ? a : b"), ("min_s", 1, "a < b ? a : b"), ("min_u", 0, "a < b ? a : b"), ("max_a", 1, "ABS(a) > ABS(b) ? a : b"), ("min_a", 1, "ABS(a) < ABS(b) ? a : b"),
        ("ceq", 1, "a == b ? -1 : 0"), ("clt_s", 1, "a < b ? -1 : 0"), ("clt_u", 0, "a < b ? -1 : 0"), ("cle_s", 1, "a <= b ? -1 : 0"), ("cle_u", 0, "a <= b ? -1 : 0"),
        ("add_a", 1, "ABS(a) + ABS(b)"), ("adds_a", 1, "ABS(a) >= (T)M - (ABS(b) > (T)M ? (T)M : ABS(b)) ? (T)M : ABS(a) + ABS(b)"),
        ("adds_s", 1, "b > 0 ? a > M - b ? M : a + b : a < N - b ? N : a + b"), ("adds_u", 0, "a > U - b ? U : a + b"),
        ("ave_s", 1, "(a & b) + ((a ^ b) >> 1)"), ("ave_u", 0, "(a & b) + ((a ^ b) >> 1)"), ("aver_s", 1, "(a | b) - ((a ^ b) >> 1)"), ("aver_u", 0, "(a | b) - ((a ^ b) >> 1)"),
        ("subs_s", 1, "b > 0 ? a < N + b ? N : a - b : a > M + b ? M : a - b"), ("subs_u", 0, "a > b ? a - b : 0"),
        ("subsus_u", 0, "b >> w - 1 ? a > U - (T)-b ? U : a - b : a > b ? a - b : 0"), ("subsuu_s", 0, "a > b ? (T)(a - b) > (T)M ? (T)M : a - b : (T)(b - a) > (T)M ? (T)N : a - b"),
        ("asub_s", 1, "a > b ? (T)a - (T)b : (T)b - (T)a"), ("asub_u", 0, "a > b ? a - b : b - a"),
        ("div_s", 1, "b == 0 ? a < 0 ? 1 : -1 : b == -1 ? -(T)a : a / b"), ("div_u", 0, "b ? a / b : U"), ("mod_s", 1, "b == 0 ? a : b == -1 ? 0 : a % b"), ("mod_u", 0, "b ? a % b : a"),
        ("sll", 0, "a << (b & w - 1)"), ("sra", 1, "a >> (b & w - 1)"), ("srl", 0, "a >> (b & w - 1)"),
        ("srar", 1, "b & w - 1 ? (a >> (b & w - 1)) + (a >> (b & w - 1) - 1 & 1) : a"), ("srlr", 0, "b & w - 1 ? (a >> (b & w - 1)) + (a >> (b & w - 1) - 1 & 1) : a"),
        ("bclr", 0, "a & ~((T)1 << (b & w - 1))"), ("bset", 0, "a | (T)1 << (b & w - 1)"), ("bneg", 0, "a ^ (T)1 << (b & w - 1)"),
        ("binsl", 0, "(a & (T)(U << w - 1 - (b & w - 1))) | (c & ~(T)(U << w - 1 - (b & w - 1)))"), ("binsr", 0, "(a & U >> w - 1 - (b & w - 1)) | (c & ~(U >> w - 1 - (b & w - 1)))"),
        ("sat_s", 1, "a > M >> w - 1 - b ? M >> w - 1 - b : a < N >> w - 1 - b ? N >> w - 1 - b : a"), ("sat_u", 0, "a > U >> w - 1 - b ? U >> w - 1 - b : a"),
        ("mul_q", 1, "a == N && b == N ? M : (i64)a * b >> w - 1"), ("mulr_q", 1, "a == N && b == N ? M : (i64)a * b + (1ll << w - 2) >> w - 1"),
        ("madd_q", 1, "STOP((i64)c * (1ll << w - 1) + (i64)a * b >> w - 1)"), ("msub_q", 1, "STOP((i64)c * (1ll << w - 1) - (i64)a * b >> w - 1)"),
        ("maddr_q", 1, "STOP((i64)c * (1ll << w - 1) + (i64)a * b + (1ll << w - 2) >> w - 1)"), ("msubr_q", 1, "STOP((i64)c * (1ll << w - 1) - (i64)a * b + (1ll << w - 2) >> w - 1)")):
    _E[_n] = _signed, _e
_WIDER = {"dotp": "a1 * b1 + a0 * b0", "dpadd": "c + a1 * b1 + a0 * b0", "dpsub": "c - (a1 * b1 + a0 * b0)", "hadd": "a1 + b0", "hsub": "a1 - b0"}
_COUNT = {"pcnt": "__builtin_popcountll(a)", "nlzc": "a ? __builtin_clzll(a) - (64 - w) : w", "nloc": "(T)~a ? __builtin_clzll((T)~a) - (64 - w) : w"}
_LESS = {"fcaf": "0", "fcun": "a != a || b != b", "fceq": "a == b", "fcueq": "!(a < b || a > b)", "fclt": "a < b", "fcult": "!(a >= b)", "fcle": "a <= b", "fcule": "!(a > b)", "fcor": "a == a && b == b", "fcune": "a != b", "fcne": "a < b || a > b"}
_REAL = {"fmax": "b != b || a > b || a == b && !SIGN(a) ? a : a != a || b == b ? b : a", "fmin": "b != b || a < b || a == b && SIGN(a) ? a : a != a || b == b ? b : a", "frsqrt": "1 / __builtin_sqrtF(a)", "frcp": "1 / a", "frint": "__builtin_rintF(a)",
         "fsqrt": "__builtin_sqrtF(a)", "flog2": "a < 0 ? __builtin_sqrtF(a) : __builtin_logbF(a)", "fmax_a": "b != b ? a : a != a ? b : __builtin_fabsF(a) > __builtin_fabsF(b) || __builtin_fabsF(a) == __builtin_fabsF(b) && !SIGN(a) ? a : b",
         "fmin_a": "b != b ? a : a != a ? b : __builtin_fabsF(a) < __builtin_fabsF(b) || __builtin_fabsF(a) == __builtin_fabsF(b) && SIGN(a) ? a : b"}


def _msa_text(name: str) -> tuple | None:
    m = re.fullmatch(r"msa_(\w+?)(8|16|32|64)", name)
    if not m:
        return None
    n, w = m[1], int(m[2])
    head, tail = f"static inline u64 {name}(u64 p, u64 q, u64 o) {{ u64 r = 0; ", " return r; }"
    loop, big = f"for (int i = 0; i < 64; i += {w}) {{ ", (1 << w) - 1
    values = {"M": f"((i{w}){big >> 1:#x}{'ll' if w == 64 else ''})", "N": f"((i{w})(1ull << {w - 1}))", "U": f"((u{w}){big:#x}{'ull' if w == 64 else ''})", "T": f"u{w}", "w": str(w)}

    def fill(e: str) -> str:
        e = re.sub(r"ABS\((\w)\)", r"(T)(\1 < 0 ? -(T)\1 : (T)\1)", e)
        e = re.sub(r"STOP\((.*)\)$", r"STOPPED(\1)", e)
        return re.sub(r"\b[MNUTw]\b", lambda x: values[x[0]], e)
    if n in _E:
        sign, e = _E[n]
        t = f"{'i' if sign else 'u'}{w}"
        if e.startswith("STOP"):
            e = f"x > {values['M']} ? {values['M']} : x < {values['N']} ? {values['N']} : x"
            return head + loop + f"{t} a = p >> i, b = q >> i, c = o >> i; i64 x = {fill(_E[n][1][5:-1])}; r |= (u64)(u{w})({e}) << i; }}" + tail, ()
        c = ", c = o >> i" if re.search(r"\bc\b", e) else ""
        return head + loop + f"{t} a = p >> i, b = q >> i{c}; r |= (u64)(u{w})({fill(e)}) << i; }}" + tail, ()
    if (x := n[:-2]) in _WIDER and n[-2:] in ("_s", "_u"):
        h, t = w // 2, f"i{w}" if n[-1] == "s" else f"u{w}"
        s = f"{t[0]}{h}"
        return head + loop + f"u{w} a0 = ({t})({s})(p >> i), a1 = ({t})({s})(p >> i + {h}), b0 = ({t})({s})(q >> i), b1 = ({t})({s})(q >> i + {h}), c = o >> i; r |= (u64)(u{w})({_WIDER[x]}) << i; }}" + tail, ()
    if n in _COUNT:
        return head + loop + f"u{w} a = p >> i; r |= (u64)(u{w})({fill(_COUNT[n])}) << i; }}" + tail, ()
    f, cast, back = f"f{w}", f"f{w}_", f"b{w}"
    both = f"{f} a = {cast}(p >> i), b = {cast}(q >> i); "
    end = "f" if w == 32 else ""
    if n in _LESS:
        return head + loop + both + f"r |= (u64)(u{w})({_LESS[n]} ? -1 : 0) << i; }}" + tail, ()
    if n in _REAL:
        if n[:4] in ("fmin", "fmax"):                                     # a no-number counts only when the other one is one, too, or when it is of the kind that asks for attention
            both += "".join(f"if ({x} != {x} && !({back}({x}) >> {22 if w == 32 else 51} & 1)) {{ r |= (u64){back}({x} + {x}) << i; continue; }} " for x in "ab")
        e = re.sub(r"SIGN\((\w)\)", rf"({back}(\1) >> {w - 1})", _REAL[n].replace("F(", f"{end}("))
        return head + loop + both + f"r |= (u64){back}({e}) << i; }}" + tail, ()
    if n == "fclass":
        e = f"x << 1 == 0 ? 2 : (x & {(255 if w == 32 else 2047) << (23 if w == 32 else 52):#x}ull) == 0 ? 1 : a != a ? 0 : a - a != 0 ? 3 : 4"
        nan = 1 << (22 if w == 32 else 51)
        return head + loop + f"u{w} x = p >> i; {f} a = {cast}(x); int top = x >> {w - 1}; int kind = a != a ? x & {nan:#x}ull ? 1 : 0 : a - a != 0 ? 0 : x << 1 == 0 ? 3 : x << 1 >> {24 if w == 32 else 53} == 0 ? 2 : 1; " \
            f"r |= (u64)(a != a ? 1 << kind : 4 << (kind + 4 * !top)) << i; }}" + tail, ()
    if n == "fexp2":
        return head + loop + f"i{w} b = q >> i; r |= (u64){back}(__builtin_ldexp{end}({cast}(p >> i), b > 5000 ? 5000 : b < -5000 ? -5000 : b)) << i; }}" + tail, ()
    if m := re.fullmatch(r"(ftrunc|ftint)_([su])", n):
        lo, hi = (-(1 << w - 1), (1 << w - 1)) if m[2] == "s" else (0, 1 << w)
        top = f"{(hi - 1):#x}ull"
        x = f"__builtin_{'trunc' if m[1] == 'ftrunc' else 'rint'}{end}({cast}(p >> i))"
        return head + loop + f"{f} a = {x}; r |= (u64)(u{w})(a != a ? 0 : a >= {hi}.0{end} ? {top} : a <= {lo}.0{end} ? {abs(lo):#x}ull : (u64)({'i' if m[2] == 's' else 'u'}64)a) << i; }}" + tail, ()
    if m := re.fullmatch(r"ffint_([su])", n):
        return head + loop + f"r |= (u64){back}(({f})({'i' if m[1] == 's' else 'u'}{w})(p >> i)) << i; }}" + tail, ()
    return None


TEXT.update({
    "msa_shf8": ("static inline u64 msa_shf8(u64 p, u32 how) { u64 r = 0; for (int i = 0; i < 8; i++) r |= (p >> 8 * ((i & 4) + (how >> 2 * (i & 3) & 3)) & 255) << 8 * i; return r; }", ()),
    "msa_shf16": ("static inline u64 msa_shf16(u64 p, u32 how) { u64 r = 0; for (int i = 0; i < 4; i++) r |= (p >> 16 * (how >> 2 * i & 3) & 0xffff) << 16 * i; return r; }", ()),
    "msa_slide": ("static inline u64 msa_slide(u64 d0, u64 d1, u64 s0, u64 s1, u32 by, u32 group, int part) { u64 d[2] = {d0, d1}, s[2] = {s0, s1}, r = 0; by &= group - 1; for (u32 i = 8 * part; i < 8 * part + 8; i++) { "
                  "u32 from = i % group + by; u64 *x = from < group ? s : d; from = i / group * group + from % group; r |= (x[from / 8] >> 8 * (from % 8) & 255) << 8 * (i % 8); } return r; }", ()),
    "msa_f16": ("static inline u64 msa_f16(u64 p) { u64 r = 0; for (int i = 0; i < 2; i++) r |= (u64)half_to32(p >> 16 * i & 0xffff) << 32 * i; return r; }", ("half_to32",)),
    "msa_to_f16": ("static inline u64 msa_to_f16(u64 p, u64 q) { return (half_of32(p) & 0xffff) | (u64)(half_of32(p >> 32) & 0xffff) << 16 | (u64)(half_of32(q) & 0xffff) << 32 | (u64)half_of32(q >> 32) << 48; }", ("half_of32",)),
    "msa_f_of_q16": ("static inline u64 msa_f_of_q16(u32 p) { return b32((i16)p / 32768.0f) | (u64)b32((i16)(p >> 16) / 32768.0f) << 32; }", ()),
    "q16_of_f": ("static inline u32 q16_of_f(f32 a) { a = __builtin_rintf(a * 32768.0f); return (u16)(a != a ? 0 : a >= 32767 ? 32767 : a <= -32768 ? -32768 : (i32)a); }", ()),
    "msa_q16": ("static inline u64 msa_q16(u64 p, u64 q) { return q16_of_f(f32_(p)) | q16_of_f(f32_(p >> 32)) << 16 | (u64)q16_of_f(f32_(q)) << 32 | (u64)q16_of_f(f32_(q >> 32)) << 48; }", ("q16_of_f",)),
    "msa_q32_of_f64": ("static inline u32 msa_q32_of_f64(u64 p) { f64 a = __builtin_rint(f64_(p) * 2147483648.0); return a != a ? 0 : a >= 2147483647.0 ? 0x7fffffff : a <= -2147483648.0 ? 0x80000000 : (u32)(i32)a; }", ()),
    "f64_of_q32": ("static inline u64 f64_of_q32(u32 p) { return b64((i32)p / 2147483648.0); }", ()),
})
for _w in (8, 16, 32, 64):
    TEXT[f"msa_turn{_w}"] = (f"static inline u64 msa_turn{_w}(u64 p) {{ u64 r = 0; for (int i = 0; i < 64; i += {_w}) r |= (p >> i & {(1 << _w) - 1:#x}ull) << {64 - _w} - i; return r; }}    /* the first one in memory is the lowest one */", ())
    TEXT[f"msa_none_zero{_w}"] = (f"static inline u32 msa_none_zero{_w}(u64 p, u64 q) {{ for (int i = 0; i < 64; i += {_w}) if (!(u{_w})(p >> i) || !(u{_w})(q >> i)) return 0; return 1; }}", ())
    TEXT[f"msa_vshf{_w}"] = (f"static inline u64 msa_vshf{_w}(u64 how, u64 s0, u64 s1, u64 t0, u64 t1) {{ u64 x[4] = {{t0, t1, s0, s1}}, r = 0; for (int i = 0; i < 64; i += {_w}) {{ u64 n = how >> i; "
                             f"if (!(n & 192)) {{ n &= {256 // _w - 1}; r |= (x[n / {64 // _w}] >> n % {64 // _w} * {_w} & {(1 << _w) - 1:#x}ull) << i; }} }} return r; }}", ())
for _w in (8, 16):
    for _n, _p, _q in (("mixlo", "i / 2", "i / 2"), ("mixhi", f"i / 2 + {32 // _w}", f"i / 2 + {32 // _w}")):
        TEXT[f"msa_{_n}{_w}"] = f"static inline u64 msa_{_n}{_w}(u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < {64 // _w}; i++) r |= ((i & 1 ? q : p) >> {_w} * ({_p}) & {(1 << _w) - 1}) << {_w} * i; return r; }}", ()
    for _n, _p in (("even", "2 * i"), ("odd", "2 * i + 1")):
        TEXT[f"msa_{_n}{_w}"] = f"static inline u64 msa_{_n}{_w}(u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < {64 // _w}; i++) r |= ((i < {32 // _w} ? p : q) >> {_w} * (({_p}) % {64 // _w}) & {(1 << _w) - 1}) << {_w} * i; return r; }}", ()
SIZES = {"b": 8, "h": 16, "w": 32, "d": 64}
IMM = {"addvi": "addv", "subvi": "subv", "maxi_s": "max_s", "maxi_u": "max_u", "mini_s": "min_s", "mini_u": "min_u", "ceqi": "ceq", "clti_s": "clt_s", "clti_u": "clt_u", "clei_s": "cle_s", "clei_u": "cle_u", "slli": "sll", "srai": "sra",
       "srli": "srl", "bclri": "bclr", "bseti": "bset", "bnegi": "bneg", "binsli": "binsl", "binsri": "binsr", "sat_s": "sat_s", "sat_u": "sat_u", "srari": "srar", "srlri": "srlr"}


def helper(name: str) -> tuple | None:
    return TEXT.get(name) or _msa_text(name)


def _own(e):
    """The helpers that mix bytes exist here in a form that is right for both byte orders."""
    if type(e) is not tuple:
        return e
    if e[0] == "fn" and re.fullmatch(r"(mixlo|mixhi|even|odd)(8|16)", e[1]):
        e = "fn", "msa_" + e[1], *e[2:]
    return tuple(_own(x) for x in e)


def halves(n: int) -> list:
    return [("v", f"F{n}", 8), ("v", f"W{n}h", 8)]


def _spot(text: str) -> tuple:
    m = re.fullmatch(r"\$w(\d+)(?:\[(\w+)\])?", text)
    if not m:
        raise Wrong
    return int(m[1]), m[2]


def branch(arch, step) -> tuple | None:
    """bz.v, bnz.w and their kind: (condition, goal)"""
    if step.name == "bposge32":
        return rel(">=", op("&", ("v", NOTES, 4), k(63, 4), 4), k(32, 4)), step.operands[0].value
    m = re.fullmatch(r"b(n?)z\.([vbhwd])", step.name)
    if not m or arch.float_size != 8:
        return None
    lo, hi = halves(_spot(str(step.operands[0]))[0])
    if m[2] == "v":
        return rel("!=" if m[1] else "==", op("|", lo, hi, 8), k(0, 8)), step.operands[1].value
    return rel("!=" if m[1] else "==", fn(f"msa_none_zero{SIZES[m[2]]}", lo, hi, size=4), k(0, 4)), step.operands[1].value


def msa(arch, step) -> list | None:
    """The effects of one MSA instruction; None: not one of these."""
    from .risc_lift import load
    name, ops = step.name, step.operands
    if not any(str(o).startswith("$w") for o in ops) or "." not in name:
        return None
    if arch.float_size != 8:
        raise Wrong                                                       # a program whose floating point registers have 32 bits
    n, _, df = name.rpartition(".")
    w = SIZES.get(df, 64)

    def put(r: int, row) -> list:
        return [("set", f"F{r}", row[0]), ("set", f"W{r}h", row[1])]

    def two(f) -> list:
        return [f(i) for i in (0, 1)]

    def turn(e):
        return e if not arch.big or w == 64 else fn(f"msa_turn{w}", e)
    if n in ("copy_s", "copy_u"):
        r, at = _spot(str(ops[1]))
        e = lane(halves(r)[int(at) * w // 64], int(at) % (64 // w), w)
        return arch.put(ops[0], (sx if n[-1] == "s" else zx)(e, arch.w)) if arch.w * 8 >= w else None
    d, at = _spot(str(ops[0]))
    old = halves(d)
    if n in ("ld", "st"):
        a = arch.place(ops[1])
        b = op("+", a, k(8, arch.w), arch.w)
        if n == "ld":
            return put(d, [turn(load(a, 8)), turn(load(b, 8))])
        return [("store", a, turn(old[0])), ("store", b, turn(old[1]))]
    if n == "insert" or n == "insve":
        i, spot = int(at) * w // 64, int(at) % (64 // w) * w
        e = arch.reg(ops[1]) if n == "insert" else halves(_spot(str(ops[1]))[0])[0]
        e = zx(cut(e, w // 8), 8)
        mask = ((1 << w) - 1) << spot
        e = e if w == 64 else op("|", op("&", old[i], k(~mask, 8), 8), op("<<", e, k(spot, 1), 8), 8)
        return [("set", f"F{d}" if not i else f"W{d}h", e)]
    if n == "fill":
        return put(d, [spread(cut(arch.reg(ops[1]), w // 8), w)] * 2)
    if n == "ldi":
        return put(d, [each(ops[1].value, w)] * 2)
    s, inside = _spot(str(ops[1]))
    a = halves(s)
    if n == "move":
        return put(d, a)
    if n in ("splat", "splati"):
        if n == "splati":
            return put(d, [spread(lane(a[int(inside) * w // 64], int(inside) % (64 // w), w), w)] * 2)
        by = op("&", arch.reg(inside.upper() if re.fullmatch(r"t\d", inside) else inside), k(128 // w - 1, arch.w), arch.w)
        return put(d, [fn(f"msa_vshf{w}", spread(cut(by, w // 8) if w < 64 or arch.w == 8 else zx(by, 8), w), *a, *a)] * 2)
    if n in ("sld", "sldi"):
        by = k(int(inside), 4) if n == "sldi" else cut(arch.reg(inside.upper() if re.fullmatch(r"t\d", inside) else inside), 4)
        return put(d, two(lambda i: fn("msa_slide", *old, *a, by, k({8: 16, 16: 8, 32: 4, 64: 2}[w], 4), k(i, 4))))
    number = ops[2].value if len(ops) > 2 and hasattr(ops[2], "value") else None
    if number is not None:
        if n in IMM:
            b = each(number, w)
            return put(d, two(lambda i: fn(f"msa_{IMM[n]}{w}", a[i], b, old[i])))
        b = each(number, 8)
        if n in ("andi", "ori", "xori"):
            return put(d, two(lambda i: op({"a": "&", "o": "|", "x": "^"}[n[0]], a[i], b, 8)))
        if n == "nori":
            return put(d, two(lambda i: inverse(op("|", a[i], b, 8))))
        if n == "shf":
            if w == 32:
                r = [lane(a[number >> 2 * i >> 1 & 1], number >> 2 * i & 1, 32) for i in range(4)]
                return put(d, [pack(r[:2], 32), pack(r[2:], 32)])
            return put(d, two(lambda i: fn(f"msa_shf{w}", a[i], k(number, 4))))
        t = [b, b]
        n = {"bmnzi": "bmnz", "bmzi": "bmz", "bseli": "bsel"}.get(n)
    elif len(ops) > 2:
        t = halves(_spot(str(ops[2]))[0])
    else:
        t = None
    if t is None:
        if n in _COUNT or n in ("frsqrt", "frcp", "frint", "fsqrt", "flog2", "fclass") or re.fullmatch(r"ftrunc_[su]|ftint_[su]|ffint_[su]", n):
            return put(d, two(lambda i: fn(f"msa_{n}{w}", a[i], k(0, 8), k(0, 8))))
        x = a[int(n in ("fexupl", "ffql"))]
        if n in ("fexupl", "fexupr"):
            return put(d, two(lambda i: ("flt>", lane(x, i, 32), 8) if w == 64 else fn("msa_f16", cut(op(">>", x, k(32 * i, 1), 8), 4))))
        if n in ("ffql", "ffqr"):
            return put(d, two(lambda i: fn("f64_of_q32" if w == 64 else "msa_f_of_q16", cut(op(">>", x, k(32 * i, 1), 8), 4))))
        return None
    if n in ("and", "or", "xor", "nor"):
        r = two(lambda i: op({"and": "&", "xor": "^"}.get(n, "|"), a[i], t[i], 8))
        return put(d, [inverse(x) for x in r] if n == "nor" else r)
    if n in ("bmnz", "bmz", "bsel"):
        yes, no, mask = {"bmnz": (a, old, t), "bmz": (old, a, t), "bsel": (t, a, old)}[n]
        return put(d, two(lambda i: op("|", op("&", yes[i], mask[i], 8), op("&", no[i], inverse(mask[i]), 8), 8)))
    if n in ("ilvr", "ilvl", "ilvev", "ilvod", "pckev", "pckod"):
        same = {"ilvr": "zip1", "ilvl": "zip2", "ilvev": "trn1", "ilvod": "trn2", "pckev": "uzp1", "pckod": "uzp2"}[n]
        return put(d, [_own(x) for x in common(same, w, 2, old, t, [a], w)])
    if n == "vshf":
        return put(d, two(lambda i: fn(f"msa_vshf{w}", old[i], *a, *t)))
    if n in ("fadd", "fsub", "fmul", "fdiv"):
        return put(d, common(n, w, 2, old, a, [t], w))
    if n in ("fmadd", "fmsub"):
        return put(d, common("fmla" if n[2] == "a" else "fmls", w, 2, old, a, [t], w))
    if n == "fexdo":
        if w == 16:
            return put(d, [fn("msa_to_f16", *t), fn("msa_to_f16", *a)])
        return put(d, [pack([("narrow", x, 4) for x in v], 32) for v in (t, a)])
    if n == "ftq":
        if w == 16:
            return put(d, [fn("msa_q16", *t), fn("msa_q16", *a)])
        return put(d, [pack([fn("msa_q32_of_f64", x, size=4) for x in v], 32) for v in (t, a)])
    n = {**{"fs" + x[2:]: x for x in _LESS}}.get(n, n)
    if _msa_text(f"msa_{n}{w}"):
        return put(d, two(lambda i: fn(f"msa_{n}{w}", a[i], t[i], old[i])))
    return None
