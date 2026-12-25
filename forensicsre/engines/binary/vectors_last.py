"""The last vector instructions of x86 code for the pseudo-C (reva-final-08, gap G68). Nothing is run.

Analogy: the back of the drawer, with tools that few cooks ever used. AMD's 3DNow! (1998: two floats in one of the older registers mm0 to mm7), the rest of
AMD's XOP (vpperm, vfrcz, multiply and add into wider parts) and three late ones of Intel (vfixupimm, vp2intersect, vdbpsadbw).

3DNow! gives rough answers on purpose (pfrcp, pfrsqrt and the steps that make them finer) and real processors differ in the last bits: the text here is the
rule they follow, not every last bit. What it does with "not a number" and infinity is not defined by AMD and not followed.
"""
from __future__ import annotations

import re

_U = "static inline u64"
_TWO = "f32 a = f32_(p), b = f32_(p >> 32), c = f32_(q), d = f32_(q >> 32); "
_BOTH = f"static inline u64 floats2(f32 a, f32 b) {{ return b32(a) | (u64)b32(b) << 32; }}"


def _now(low: str, high: str) -> tuple:
    return "{ " + _TWO + f"return floats2({low}, {high}); }}", ("floats2",)


def _fix(w: int) -> str:
    f, m = ("", 52) if w == 64 else ("f", 23)
    most, e = ("0x1.fffffffffffffp1023", 2047) if w == 64 else ("0x1.fffffep127f", 255)
    return (f"static u{w} fixed{w}(u{w} old, u{w} p, u32 table) {{ f{w} x = f{w}_(p), inf = 1 / 0.0; u{w} quiet = (u{w})1 << {m - 1}, minus = (u{w})1 << {w - 1}; "
            f"int kind = x != x ? p & quiet ? 0 : 1 : x == 0 ? 2 : x == 1 ? 3 : x == -inf ? 4 : x == inf ? 5 : x < 0 ? 6 : 7; switch (table >> 4 * kind & 15) {{ "
            f"case 0: return old; case 1: return p; case 2: return p | (u{w}){e} << {m} | quiet; case 3: return minus | (u{w}){e} << {m} | quiet; case 4: return b{w}(-inf); case 5: return b{w}(inf); "
            f"case 6: return b{w}(p & minus ? -inf : inf); case 7: return minus; case 8: return 0; case 9: return b{w}(-1); case 10: return b{w}(1); case 11: return b{w}(0.5{f}); case 12: return b{w}(90); "
            f"case 13: return b{w}(0x1.921fb54442d18p0); case 14: return b{w}({most}); }} return b{w}(-{most}); }}")


TEXT = {
    "floats2": (_BOTH, ()),
    "now_acc": _now("a + b", "c + d"), "now_nacc": _now("a - b", "c - d"), "now_pnacc": _now("a - b", "c + d"),
    "now_min": _now("a < c ? a : c", "b < d ? b : d"), "now_max": _now("a > c ? a : c", "b > d ? b : d"),
    "now_gt": ("{ " + _TWO + "return (a > c ? 0xffffffffull : 0) | (b > d ? 0xffffffffull << 32 : 0); }", ()),
    "now_ge": ("{ " + _TWO + "return (a >= c ? 0xffffffffull : 0) | (b >= d ? 0xffffffffull << 32 : 0); }", ()),
    "now_eq": ("{ " + _TWO + "return (a == c ? 0xffffffffull : 0) | (b == d ? 0xffffffffull << 32 : 0); }", ()),
    "now_float": ("{ return b32((i32)q) | (u64)b32((i32)(q >> 32)) << 32; }", ()),
    "now_floatw": ("{ return b32((i16)q) | (u64)b32((i16)(q >> 32)) << 32; }", ()),
    "now_rcp": ("{ f32 c = 1 / f32_(q); return floats2(c, c); }", ("floats2",)),
    "now_rsqrt": ("{ f32 x = f32_(q), c = 1 / __builtin_sqrtf(__builtin_fabsf(x)); c = __builtin_copysignf(c, x); return floats2(c, c); }", ("floats2",)),
    "now_finer": _now("2 - a * c", "2 - b * d"), "now_finer_root": _now("(3 - __builtin_fabsf(a * c)) / 2", "(3 - __builtin_fabsf(b * d)) / 2"),
    "now_mulh": ("{ u64 r = 0; for (int i = 0; i < 64; i += 16) r |= (u64)(u16)((i16)(p >> i) * (i16)(q >> i) + 0x8000 >> 16) << i; return r; }", ()),
    "now_swap": ("{ return q >> 32 | q << 32; }", ()),
    "near_sums": ("{ u64 r = 0; for (int i = 0; i < 4; i++) { u32 s = 0; for (int j = 0; j < 4; j++) { int d = (u8)(p >> 8 * ((i & 2) * 2 + j)) - (u8)(q >> 8 * (i + j)); s += d < 0 ? -d : d; } r |= (u64)s << 16 * i; } return r; }", ()),
    "fixed64": (_fix(64), ()), "fixed32": (_fix(32), ()),
    "xop_perm": (f"{_U} xop_perm(u64 order, u64 x0, u64 x1, u64 y0, u64 y1) {{ u64 s[4] = {{x0, x1, y0, y1}}, r = 0; for (int i = 0; i < 64; i += 8) {{ int n = order >> i & 31, how = order >> i + 5 & 7; "
                 "u8 b = s[n / 8] >> n % 8 * 8, t = 0; if (how & 2) for (int j = 0; j < 8; j++) t |= (b >> j & 1) << 7 - j; else t = b; "
                 "t = how == 4 ? 0 : how == 5 ? 255 : how >= 6 ? -(b >> 7) : t; if (how == 1 || how == 3 || how == 7) t = ~t; r |= (u64)t << i; } return r; }", ()),
}
for _w in (32, 64):
    _i = f"for (int i = 0; i < 64; i += {_w})"
    _clip = "x < -2147483648ll ? -2147483648ll : x > 2147483647 ? 2147483647 : x"
    TEXT[f"now_int{'w' if _w == 64 else ''}"] = (
        "{ u64 r = 0; for (int i = 0; i < 64; i += 32) { f32 x = f32_(q >> i); r |= (u64)(u32)("
        + ("x >= 32767 ? 32767 : x <= -32768 ? -32768 : (i32)x" if _w == 64 else "x >= 0x1p31f ? 2147483647 : x <= -0x1p31f ? -2147483647 - 1 : (i32)x") + ") << i; } return r; }", ())
for _s in ("", "s"):                                                       # s: stopped at the limits instead of cut off
    _clip = "x < -2147483648ll ? -2147483648ll : x > 2147483647 ? 2147483647 : x" if _s else "x"
    TEXT[f"xop_mac{_s}16to32"] = (f"{_U} xop_mac{_s}16to32(u64 p, u64 q, u64 c) {{ u64 r = 0; for (int i = 0; i < 64; i += 32) {{ i64 x = (i64)(i16)(p >> i + 16) * (i16)(q >> i + 16) + (i32)(c >> i); r |= (u64)(u32)({_clip}) << i; }} return r; }}", ())
    TEXT[f"xop_madc{_s}16to32"] = (f"{_U} xop_madc{_s}16to32(u64 p, u64 q, u64 c) {{ u64 r = 0; for (int i = 0; i < 64; i += 32) {{ i64 x = (i64)(i16)(p >> i) * (i16)(q >> i) + (i64)(i16)(p >> i + 16) * (i16)(q >> i + 16) + (i32)(c >> i); "
                                   f"r |= (u64)(u32)({_clip}) << i; }} return r; }}", ())
    TEXT[f"xop_mac{_s}32to64"] = (f"{_U} xop_mac{_s}32to64(u32 p, u32 q, u64 c) {{ i64 x = (i64)(i32)p * (i32)q; " + (
        "i64 r; return __builtin_add_overflow(x, (i64)c, &r) ? x < 0 ? 1ull << 63 : ~0ull >> 1 : r; }" if _s else "return x + c; }"), ())
TEXT = {n: (t if t.startswith("static") else f"{_U} {n}(u64 p, u64 q) {t}", need) for n, (t, need) in TEXT.items()}
NOW = {"pfacc": "acc", "pfnacc": "nacc", "pfpnacc": "pnacc", "pfmin": "min", "pfmax": "max", "pfcmpgt": "gt", "pfcmpge": "ge", "pfcmpeq": "eq", "pi2fd": "float", "pi2fw": "floatw",
       "pf2id": "int", "pf2iw": "intw", "pfrcp": "rcp", "pfrsqrt": "rsqrt", "pfrcpit1": "finer", "pfrsqit1": "finer_root", "pmulhrw": "mulh", "pswapd": "swap"}
ALONE = {"float", "floatw", "int", "intw", "rcp", "rsqrt", "swap"}                     # these do not look at the place they write to
_PAIR = re.compile(r"(common)(32|64)of(\d)$")


def helper(name: str) -> tuple | None:
    if name in TEXT:
        return TEXT[name]
    if m := _PAIR.match(name):                                             # which parts of the one register are somewhere in the other
        w, n = int(m[2]), int(m[3])
        row = ", ".join(f"u64 {x}{i}" for x in "ab" for i in range(n))
        return (f"static u64 {name}({row}) {{ u64 a[] = {{{', '.join(f'a{i}' for i in range(n))}}}, b[] = {{{', '.join(f'b{i}' for i in range(n))}}}, r = 0; "
                f"for (int i = 0; i < {n * 64 // w}; i++) for (int j = 0; j < {n * 64 // w}; j++) r |= (u64)((u{w})(a[i / {64 // w}] >> i % {64 // w} * {w % 64}) == (u{w})(b[j / {64 // w}] >> j % {64 // w} * {w % 64})) << i; return r; }}"), ()
    return None


class Last:
    """A part of vectors.Vectors."""

    def _last(self, name, ops, args, a, b, imm, count, rows, vex) -> bool:
        fn, first, k = self.fn, ops[0], self.k
        if name in NOW and count == 1:
            self.fill(first, [fn(f"now_{NOW[name]}", k(0, 8) if NOW[name] in ALONE else self.half(args[0], 0), self.halves(args[1], 1)[0])], False)
        elif name in ("pfadd", "pfsub", "pfsubr", "pfmul", "pfrcpit2") and count == 1:
            x, y = self.halves(args[0], 1), self.halves(args[1], 1)
            self.fill(first, [fn({"add": "addf", "sub": "subf"}.get(name[2:5], "mulf"), *(y + x if name[-1] == "r" else x + y))], False)
        elif name == "pavgusb" and count == 1:
            self.fill(first, [fn("avg8", self.half(args[0], 0), self.halves(args[1], 1)[0])], False)
        elif name == "pperm" and len(args) == 4:
            x, y, order = ([self.small(e) for e in self.halves(o, 2)] for o in args[1:])
            self.fill(first, [fn("xop_perm", e, *x, *y) for e in order], vex)
        elif m := re.fullmatch(r"frcz([ps])([sd])", name):
            size = 8 if m[2] == "d" else 4

            def rest(p):
                p = self.temp(p)
                return "fl", "-", p, ("fl", "trunc", p, k(0, size), size), size
            if m[1] == "s":
                self.fill(first, [self.zx(rest(self.low(args[1], size)), 8), k(0, 8)], True)
            else:
                self.by_pieces(first, rest, args[1:], count, size, vex)
        elif (m := re.fullmatch(r"pm(acs|adcs)(s?)(wd|dql|dqh)", name)) and len(args) == 4:
            rows_ = [self.halves(o, 2) for o in args[1:]]
            if m[3] == "wd":
                made = [fn(f"xop_ma{m[1][1:-1]}{m[2]}16to32", *t) for t in zip(*rows_)]
            else:
                x, y = (self.pieces(r, 4)[m[3] == "dqh"::2] for r in rows_[:2])
                made = [fn(f"xop_mac{m[2]}32to64", *t) for t in zip(x, y, rows_[2])]
            self.fill(first, made, vex)
        elif name == "dbpsadbw":
            row, out = self.pieces(self.halves(args[2], count), 4), []
            for i, p in enumerate(self.halves(args[1], count)):
                at = 4 * (i // 2)
                out.append(fn("near_sums", p, self.join(*(row[at + (imm >> 2 * j & 3)] for j in ((0, 1) if i % 2 == 0 else (2, 3))))))
            self.fill(first, out, vex)
        elif m := re.fullmatch(r"fixupimm([ps])([sd])", name):
            size = 8 if m[2] == "d" else 4
            if m[1] == "s":
                self.put_low(first, fn(f"fixed{8 * size}", self.low(first, size), self.low(args[1], size), self.cut(self.low(args[2], size), 4), size=size), args[1], vex)
            else:
                self.by_pieces(first, lambda o, p, t: fn(f"fixed{8 * size}", o, p, self.cut(t, 4), size=size), (first, args[1], args[2]), count, size, vex)
        else:
            return False
        return True

    def pair_of_masks(self, name: str, ops) -> bool:
        """vp2intersect fills two masks: the one named and the one after it."""
        w, count = 32 if name[-1] == "d" else 64, self.COUNT[ops[1][0]]
        x, y = ([self.small(e) for e in self.halves(o, count)] for o in ops[1:3])
        n = int(ops[0][1]) & 6
        for i, row in enumerate((x + y, y + x)):
            self.set_mask(f"k{n + i}", ("fn", f"common{w}of{count}", *row, 8))
        return True
