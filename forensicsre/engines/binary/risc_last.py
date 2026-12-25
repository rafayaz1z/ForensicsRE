"""The last vector instructions of ARM processors for the pseudo-C (reva-final-08, gap G68): half-size numbers (16 bits), complex numbers, matrix products,
sums that stop at the limit (sqrdmlah), and the ciphers SHA-512, SHA-3, SM3 and SM4. Nothing is run. The words themselves are read in neon_last.py.

Analogy: the last page of the recipe book. A helper gets halves of a vector register (64 bits) and explains in plain C what the instruction does with them.

Memory tags, bfloat16 and half-size numbers of 32-bit ARM: risc_new.py. Not done (they stay ASM lines): whole SVE and SME vectors.
"""
from __future__ import annotations

import re

from .pseudo import cut, k, op, zx

_U = "static inline u64"
_OPS = {"add": "a + b", "sub": "a - b", "mul": "a * b", "div": "a / b", "abd": "__builtin_fabsf(a - b)", "sqrt": "__builtin_sqrtf(a)",
        "max": "a != a || b != b ? a + b : a == b ? f32_(b32(a) & b32(b)) : a > b ? a : b", "min": "a != a || b != b ? a + b : a == b ? f32_(b32(a) | b32(b)) : a < b ? a : b",
        "roundn": "__builtin_roundevenf(a)", "roundx": "__builtin_rintf(a)", "roundi": "__builtin_rintf(a)", "roundm": "__builtin_floorf(a)", "roundp": "__builtin_ceilf(a)", "roundz": "__builtin_truncf(a)", "rounda": "__builtin_roundf(a)",
        "recps": "(a == 0 && b - b != 0 && b == b || b == 0 && a - a != 0 && a == a) ? 2 : 2 - a * b",
        "mulx": "(a == 0 && b - b != 0 && b == b || b == 0 && a - a != 0 && a == a) ? __builtin_copysignf(2, a) * __builtin_copysignf(1, b) : a * b"}
_COMPARE = {"eq": "a == b", "gt": "a > b", "ge": "a >= b", "le": "a <= b", "lt": "a < b", "absge": "__builtin_fabsf(a) >= __builtin_fabsf(b)", "absgt": "__builtin_fabsf(a) > __builtin_fabsf(b)"}
_EACH = "u64 r = 0; for (int i = 0; i < 64; i += 16) { "
_AB = "f32 a = f32_(half_to32(p >> i & 0xffff)), b = f32_(half_to32(q >> i & 0xffff)); "
_ONE = {**{f"half_{n}": (f"{_U} half_{n}(u64 p, u64 q) {{ {_EACH}{_AB}r |= (u64)(u16)half_of32(b32({e})) << i; }} return r; }}", ("half_to32", "half_of32")) for n, e in _OPS.items()},
        **{f"half_{n}": (f"{_U} half_{n}(u64 p, u64 q) {{ {_EACH}{_AB}r |= (u64)({e} ? 0xffff : 0) << i; }} return r; }}", ("half_to32",)) for n, e in _COMPARE.items()},
        **{f"half_{n}nm": (f"{_U} half_{n}nm(u64 p, u64 q) {{ {_EACH}{_AB}int x = p >> i, y = q >> i, odd = a != a && !(x & 512) || b != b && !(y & 512); "
                           f"r |= (u64)(u16)half_of32(b32(odd || a != a && b != b ? a + b : a != a ? b : b != b ? a : {_OPS[n].split(' : ', 1)[1]})) << i; }} return r; }}", ("half_to32", "half_of32")) for n in ("max", "min")},
        "half_to_i16": (f"{_U} half_to_i16(u64 p, u64 q) {{ {_EACH}f32 a = f32_(half_to32(p >> i & 0xffff)); r |= (u64)(u16)(a != a ? 0 : a <= -32768 ? -32768 : a >= 32767 ? 32767 : (i32)a) << i; }} return r; }}", ("half_to32",)),
        "half_to_u16": (f"{_U} half_to_u16(u64 p, u64 q) {{ {_EACH}f32 a = f32_(half_to32(p >> i & 0xffff)); r |= (u64)(u16)(a != a || a <= 0 ? 0 : a >= 65535 ? 65535 : (i32)a) << i; }} return r; }}", ("half_to32",)),
        "half_from_i16": (f"{_U} half_from_i16(u64 p, u64 q) {{ {_EACH}r |= (u64)(u16)half_of32(b32((i16)(p >> i))) << i; }} return r; }}", ("half_of32",)),
        "half_from_u16": (f"{_U} half_from_u16(u64 p, u64 q) {{ {_EACH}r |= (u64)(u16)half_of32(b32((u16)(p >> i))) << i; }} return r; }}", ("half_of32",))}
_SM = ("static u32 sm4_part(u32 x, int key) { static const u8 box[256] = {%s}; u32 t = 0; for (int i = 0; i < 32; i += 8) t |= (u32)box[x >> i & 255] << i; "
       "return key ? t ^ rol32(t, 13) ^ rol32(t, 23) : t ^ rol32(t, 2) ^ rol32(t, 10) ^ rol32(t, 18) ^ rol32(t, 24); }")


def _box() -> str:
    """The table of SM4, made from its rule: turn the bits with a fixed pattern, take the inverse in the field of 256 numbers, turn again."""
    def mul(a, b):
        r = 0
        while b:
            r, a, b = r ^ a * (b & 1), a << 1 ^ 0x1F5 * (a >> 7), b >> 1
        return r

    def turn(x):
        return sum((((0xA7 << i | 0xA7 >> 8 - i) & 255 & x).bit_count() & 1) << i for i in range(8)) ^ 0xD3
    out = []
    for x in range(256):
        y, z = turn(x), 1
        for _ in range(254):
            z = mul(z, y)
        out.append(turn(z))
    return ", ".join(map(str, out))


_SIG = {"S0": "(ror64(x, 28) ^ ror64(x, 34) ^ ror64(x, 39))", "S1": "(ror64(x, 14) ^ ror64(x, 18) ^ ror64(x, 41))", "s0": "(ror64(x, 1) ^ ror64(x, 8) ^ x >> 7)", "s1": "(ror64(x, 19) ^ ror64(x, 61) ^ x >> 6)"}
_P1 = "{0} ^ rol32({0}, 15) ^ rol32({0}, 23)"
_IN3 = "u32 d[4] = {{d0, d0 >> 32, d1, d1 >> 32}}, n[4] = {{n0, n0 >> 32, n1, n1 >> 32}}, m[4] = {{m0, m0 >> 32, m1, m1 >> 32}}; "
_OUT = "return d[2 * part] | (u64)d[2 * part + 1] << 32; }}"
_SIX = "u64 d0, u64 d1, u64 n0, u64 n1, u64 m0, u64 m1"


def _sm3() -> dict:
    out = {"sm3_words1": f"static u64 sm3_words1({_SIX}, int part) {{{{ {_IN3}for (int i = 0; i < 4; i++) d[i] ^= n[i]; for (int i = 0; i < 4; i++) {{{{ u32 x = d[i] ^ rol32(i < 3 ? m[i + 1] : d[0], 15); d[i] = {_P1.format('x')}; }}}} {_OUT}",
           "sm3_words2": f"static u64 sm3_words2({_SIX}, int part) {{{{ {_IN3}u32 x = 0; for (int i = 0; i < 4; i++) {{{{ u32 t = n[i] ^ rol32(m[i], 7); if (!i) x = rol32(t, 15); d[i] ^= t; }}}} d[3] ^= {_P1.format('x')}; {_OUT}"}
    for one, (f, by, last) in {"1a": ("d[3] ^ d[1] ^ d[2]", 9, 0), "1b": ("(d[3] & d[1]) ^ (d[3] & d[2]) ^ (d[1] & d[2])", 9, 0), "2a": ("d[3] ^ d[2] ^ d[1]", 19, 1), "2b": ("(d[3] & d[2]) | (~d[3] & d[1])", 19, 1)}.items():
        end = "x ^ rol32(x, 9) ^ rol32(x, 17)" if last else "x"
        more = "n[3]" if last else "(n[3] ^ rol32(d[3], 12))"
        out[f"sm3_turn{one}"] = (f"static u64 sm3_turn{one}(u64 d0, u64 d1, u64 n0, u64 n1, u32 w, int part) {{{{ u32 d[4] = {{{{d0, d0 >> 32, d1, d1 >> 32}}}}, n[4] = {{{{n0, n0 >> 32, n1, n1 >> 32}}}}; "
                                 f"u32 x = ({f}) + d[0] + {more} + w; d[0] = d[1]; d[1] = rol32(d[2], {by}); d[2] = d[3]; d[3] = {end}; {_OUT}")
    return {n: (t.format(), ()) for n, t in out.items()}


def _complex(turn: int, f: str) -> str:
    """One pair (a + bi): old + n * m, seen from one of four sides."""
    a, x, y, s = {0: ("n0", "m0", "m1", ("", "")), 90: ("n1", "m1", "m0", ("-", "")), 180: ("n0", "m0", "m1", ("-", "-")), 270: ("n1", "m1", "m0", ("", "-"))}[turn]
    return f"{f}({s[0]}{a}, {x}, o0), {f}({s[1]}{a}, {y}, o1)"


TEXT = {
    **_ONE, **_sm3(),
    "sm4_part": (_SM, ()),
    "sm4_round": ("static u64 sm4_round(u64 d0, u64 d1, u64 k0, u64 k1, int key, int part) { u32 x[4] = {d0, d0 >> 32, d1, d1 >> 32}, w[4] = {k0, k0 >> 32, k1, k1 >> 32}; for (int i = 0; i < 4; i++) { "
                  "u32 t = x[0] ^ sm4_part(x[1] ^ x[2] ^ x[3] ^ w[i], key); x[0] = x[1]; x[1] = x[2]; x[2] = x[3]; x[3] = t; } return x[2 * part] | (u64)x[2 * part + 1] << 32; }", ("sm4_part",)),
    **{f"sha512_{n}": (f"{_U} sha512_{n}(u64 x) {{ return {e}; }}", ()) for n, e in _SIG.items()},
    "sha512_h": (f"static u64 sha512_h({_SIX}, int part) {{ u64 hi = ((m1 & n0) ^ (~m1 & n1)) + sha512_S1(m1) + d1, t = hi + m0; return part ? hi : ((t & m1) ^ (~t & n0)) + sha512_S1(t) + d0; }}", ("sha512_S1",)),
    "sha512_h2": (f"static u64 sha512_h2({_SIX}, int part) {{ u64 hi = ((n0 & m1) ^ (n0 & m0) ^ (m1 & m0)) + sha512_S0(m0) + d1; return part ? hi : ((hi & m0) ^ (hi & m1) ^ (m1 & m0)) + sha512_S0(hi) + d0; }}", ("sha512_S0",)),
    "half_of64": ("static u32 half_of64(f64 x) { int e = x != 0 && x - x == 0 ? __builtin_ilogb(x) : 0; if (e < -14) e = -14; if (e < 17 && x - x == 0) x = __builtin_ldexp(__builtin_rint(__builtin_ldexp(x, 10 - e)), e - 10); "
                  "return half_of32(b32((f32)x)); }", ("half_of32",)),
    "half_fma1": ("static u32 half_fma1(u32 p, u32 q, u32 o) { f64 x = (f64)f32_(half_to32(p & 0xffff)) * f32_(half_to32(q & 0xffff)), y = f32_(half_to32(o & 0xffff)), s = x + y, t = s - x, rest = (x - (s - t)) + (y - t); "
                  "u64 u = b64(s); if (rest == rest && rest != 0 && !(u & 1)) s = f64_((rest > 0) == (s > 0) ? u + 1 : u - 1); return half_of64(s); }    /* rounded once */", ("half_of64", "half_to32")),
    "half_fma": (f"{_U} half_fma(u64 p, u64 q, u64 o) {{ {_EACH}r |= (u64)(u16)half_fma1(p >> i, q >> i, o >> i) << i; }} return r; }}", ("half_fma1",)),
    "dotus8": (f"{_U} dotus8(u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < 64; i += 32) {{ u32 x = 0; for (int j = i; j < i + 32; j += 8) x += (u8)(p >> j) * (i8)(q >> j); r |= (u64)x << i; }} return r; }}", ()),
}
for _n, _a, _b in (("ss", "i8", "i8"), ("uu", "u8", "u8"), ("us", "u8", "i8")):      # two rows of eight times two columns of eight
    TEXT[f"grid_{_n}"] = (f"{_U} grid_{_n}(u64 row, u64 c0, u64 c1) {{ u32 x = 0, y = 0; for (int i = 0; i < 64; i += 8) {{ x += ({_a})(row >> i) * ({_b})(c0 >> i); y += ({_a})(row >> i) * ({_b})(c1 >> i); }} return x | (u64)y << 32; }}", ())
for _w in (16, 32):
    for _n, _s in (("sqrdmlah", ""), ("sqrdmlsh", "-")):
        _hi = (1 << _w - 1) - 1
        TEXT[f"{_n}{_w}"] = (f"{_U} {_n}{_w}(u64 o, u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < 64; i += {_w}) {{ i64 x = {_s}(i64)(i{_w})(p >> i) * (i{_w})(q >> i) + (i64)(i{_w})(o >> i) * (1ll << {_w - 1}) + (1ll << {_w - 2}); x >>= {_w - 1}; "
                             f"r |= (u64)(u{_w})(x > {_hi} ? {_hi} : x < -{_hi}ll - 1 ? -{_hi}ll - 1 : x) << i; }} return r; }}", ())
_TWICE = re.compile(r"(asx|sax|ge_asx|ge_sax)_(s|u|q|uq|sh|uh)$")


def _crossed(what: str, how: str, name: str) -> str:
    """Two numbers of 16 bits, the second pair turned round: one sum and one difference."""
    t = "u16" if how in ("u", "uq", "uh") else "i16"
    low, top = ("-", "+") if what[-3:] == "asx" else ("+", "-")
    head = f"static inline u32 {name}(u32 a, u32 b) {{ i32 x = ({t})a {low} ({t})(b >> 16), y = ({t})(a >> 16) {top} ({t})b; "
    if what[:2] == "ge":
        yes = [f"{v} {'> 65535' if how == 'u' and s == '+' else '>= 0'}" for v, s in (("x", low), ("y", top))]
        return head + f"return ({yes[0]} ? 3 : 0) | ({yes[1]} ? 12 : 0); }}"
    lim = (0, 65535) if how == "uq" else (-32768, 32767)
    x, y = ((f"({v} < {lim[0]} ? {lim[0]} : {v} > {lim[1]} ? {lim[1]} : {v})" if "q" in how else f"({v} >> 1)" if "h" in how else v) for v in "xy")
    return head + f"return (u16){x} | (u32)(u16){y} << 16; }}"


def helper(name: str) -> tuple | None:
    if name == "sm4_part":
        return _SM % _box(), ()
    if name in TEXT:
        return TEXT[name]
    if m := _TWICE.match(name):
        return _crossed(m[1], m[2], name), ()
    return None


def fn(name: str, *values, size: int = 8) -> tuple:
    return "fn", name, *values, size


HALF_TWO = {"fadd": "add", "fsub": "sub", "fmul": "mul", "fdiv": "div", "fabd": "abd", "fmax": "max", "fmin": "min", "fmaxnm": "maxnm", "fminnm": "minnm", "frecps": "recps", "fmulx": "mulx",
            "fcmeq": "eq", "fcmgt": "gt", "fcmge": "ge", "fcmlt": "lt", "fcmle": "le", "facge": "absge", "facgt": "absgt"}
SIGNS = k(0x8000800080008000, 8)


def half_two(name: str, a, b, old):
    """64 bits of half-size numbers from two inputs (and the old content); None: not one of these."""
    if name in HALF_TWO:
        return fn(f"half_{HALF_TWO[name]}", a, b)
    if name in ("fmla", "fmls"):
        return fn("half_fma", op("^", a, SIGNS, 8) if name == "fmls" else a, b, old)
    return None


def half_one(name: str, a):
    if name in ("fneg", "fabs"):
        return op("^", a, SIGNS, 8) if name == "fneg" else op("&", a, k(0x7FFF7FFF7FFF7FFF, 8), 8)
    if name == "fsqrt":
        return fn("half_sqrt", a, k(0, 8))
    if m := re.fullmatch(r"frint([nximpza])", name):
        return fn(f"half_round{m[1]}", a, k(0, 8))
    if name in ("scvtf", "ucvtf"):
        return fn(f"half_from_{'i' if name[0] == 's' else 'u'}16", a, k(0, 8))
    if m := re.fullmatch(r"fcvt([nmpaz])([su])", name):
        a = a if m[1] == "z" else fn(f"half_round{m[1]}", a, k(0, 8))
        return fn(f"half_to_{'i' if m[2] == 's' else 'u'}16", a, k(0, 8))
    return None


def _glass(a, i: int, w: int):
    return cut(op(">>", a, k(i * w, 1), 8), w // 8) if w < 64 else a


def _turned(n: str, w: int, row: list, turn: int, calm=lambda e: e) -> list | None:
    """fcadd and fcmla: every two neighbours are one complex number. row: old, n, m as lists of halves."""
    from .risc_vectors import pack
    size, old, x, y = w // 8, *row
    per, out = 64 // w, []
    flat = [[calm(_glass(p, i, w)) for p in r for i in range(per)] for r in (old, x, y)]

    def minus(e):
        return op("^", e, k(1 << w - 1, size), size)
    for i in range(0, len(flat[1]), 2):
        o, a, b = (f[i:i + 2] for f in flat)
        if n == "fcadd":
            out += [("fl", "+", a[0], minus(b[1]) if turn == 90 else b[1], size), ("fl", "+", a[1], b[0] if turn == 90 else minus(b[0]), size)]
        else:
            one, s = a[turn in (90, 270)], {0: (0, 0), 90: (1, 0), 180: (1, 1), 270: (0, 1)}[turn]
            two = b if turn in (0, 180) else b[::-1]
            out += [("fma", minus(one) if s[j] else one, two[j], o[j], size) for j in (0, 1)]
    return [pack([calm(e) for e in out[i:i + per]], w) for i in range(0, len(out), per)]


GRID = {"smmla": "ss", "ummla": "uu", "usmmla": "us"}
LONG = {"fmlal": (0, 0), "fmlal2": (1, 0), "fmlsl": (0, 1), "fmlsl2": (1, 1)}


def vectors(n: str, w: int, old: list, rows: list, last=None, calm=lambda e: e) -> list | None:
    """The halves of the result. rows: the inputs as lists of halves; last: a number written in the instruction."""
    count = range(len(rows[0]))
    if n in ("sqrdmlah", "sqrdmlsh"):
        return [fn(f"{n}{w}", old[i], rows[0][i], rows[1][i]) for i in count]
    if n in GRID:
        return [fn("add32", old[i], fn(f"grid_{GRID[n]}", rows[0][i], *rows[1])) for i in count]
    if n in ("usdot", "sudot"):
        return [fn("add32", old[i], fn("dotus8", *(rows[j][i] for j in ((0, 1) if n[0] == "u" else (1, 0))))) for i in count]
    if n == "eor3":
        return [op("^", op("^", rows[0][i], rows[1][i], 8), rows[2][i], 8) for i in count]
    if n == "bcax":
        return [op("^", rows[0][i], op("&", rows[1][i], ("un", "~", rows[2][i], 8), 8), 8) for i in count]
    if n == "rax1":
        return [op("^", rows[0][i], op("ror", rows[1][i], k(63, 1), 8), 8) for i in count]
    if n == "xar":
        x = [op("^", rows[0][i], rows[1][i], 8) for i in count]
        return [op("ror", e, k(last, 1), 8) if last else e for e in x]
    if n in ("fcadd", "fcmla") and w > 16:
        return _turned(n, w, [old, *rows], last, calm)
    part = (k(0, 4), k(1, 4))
    if n in ("sha512h", "sha512h2"):
        return [fn("sha512_" + n[6:], *old, *rows[0], *rows[1], p) for p in part]
    if n == "sha512su0":
        return [op("+", x, fn("sha512_s0", y), 8) for x, y in ((old[0], old[1]), (old[1], rows[0][0]))]
    if n == "sha512su1":
        return [op("+", op("+", old[i], fn("sha512_s1", rows[0][i]), 8), rows[1][i], 8) for i in count]
    if n == "sm4e":
        return [fn("sm4_round", *old, *rows[0], k(0, 4), p) for p in part]
    if n == "sm4ekey":
        return [fn("sm4_round", *rows[0], *rows[1], k(1, 4), p) for p in part]
    if n in ("sm3partw1", "sm3partw2"):
        return [fn(f"sm3_words{n[-1]}", *old, *rows[0], *rows[1], p) for p in part]
    if n == "sm3ss1":
        a, b, c = (_glass(r[1], 1, 32) for r in rows)
        x = op("+", op("+", op("ror", a, k(20, 1), 4), b, 4), c, 4)
        return [k(0, 8), op("<<", zx(op("ror", x, k(25, 1), 4), 8), k(32, 1), 8)]
    if n in ("sm3tt1a", "sm3tt1b", "sm3tt2a", "sm3tt2b"):
        return [fn(f"sm3_turn{n[-2:]}", *old, *rows[0], cut(rows[1][0], 4), p) for p in part]
    return None


NEW = {"sqrdmlah", "sqrdmlsh", *GRID, "usdot", "sudot", "eor3", "bcax", "rax1", "xar", "fcadd", "fcmla", "sha512h", "sha512h2", "sha512su0", "sha512su1", "sm4e", "sm4ekey", "sm3partw1", "sm3partw2", "sm3ss1",
       "sm3tt1a", "sm3tt1b", "sm3tt2a", "sm3tt2b"}


def arm64(arch, step) -> list | None:
    """The effects of one instruction; None: not one of these."""
    from .risc_more import ask, high, number, row_of
    from .risc_vectors import half, shape, spread
    n, ops = step.name, step.operands
    if not ops:
        return None
    first = str(ops[0])
    if re.fullmatch(r"casp(a|l|al)?", n):
        regs, address = [str(o) for o in ops[:4]], arch.place(ops[-1])[0]
        a, b = ([arch.reg(r) for r in regs[i:i + 2]] for i in (0, 2))
        out = [[] if "zr" in r else [f"x{r[1:]}"] for r in regs[:2]]
        if regs[0][0] == "w":
            from .risc_lift import joined
            parts = [(r[0], f) for r, f in zip(out, (lambda v: zx(cut(v, 4), 8), high)) if r]
            return [ask([r for r, _ in parts], "atomic_cas64", [address, joined(*a), joined(*b)], 8, [f for _, f in parts])]
        return [ask([], "cas_pair", [address, *a, *b]), ask(out[0], "linked_first", []), ask(out[1], "linked_second", [])]
    if n in NEW:
        m = re.match(r"[vqhs](\d+)", first)
        d, scalar = int(m[1]), first[0] in "hs"
        w = 64 if first[0] == "q" else shape(first)[1]
        last = number(ops[-1]) if not isinstance(ops[-1], str) or str(ops[-1])[0] == "#" else None
        rows = []
        for o in ops[1:len(ops) - (last is not None)]:
            if m := re.fullmatch(r"v(\d+)\.4b\[(\d)\]", str(o)):
                x = _glass(half(int(m[1]), int(m[2]) > 1), int(m[2]) % 2, 32)
                rows.append([spread(x, 32)] * 2)
            elif (m := re.fullmatch(r"v(\d+)\.s\[(\d)\]", str(o))) and n == "fcmla":          # the index counts pairs
                rows.append([half(int(m[1]), int(m[2]) > 0)] * 2)
            elif m := re.fullmatch(r"q(\d+)", str(o)):
                rows.append([half(int(m[1])), half(int(m[1]), True)])
            else:
                rows.append(row_of(str(o)) if "[" in str(o) or str(o)[0] == "v" else [half(shape(str(o))[0]), half(shape(str(o))[0], True)])
        halves = 1 if scalar or first[0] == "v" and shape(first)[2] == 1 else 2
        got = vectors(n, w, [half(d), half(d, True)][:halves], [r[:halves] if n not in GRID else r for r in rows], last)
        if got is None:
            return None
        if scalar:
            got = [zx(cut(got[0], w // 8), 8)]
        return [("set", f"V{d}", got[0]), ("set", f"V{d}h", got[1] if len(got) > 1 else k(0, 8))]
    return _half_scalar(arch, n, ops, first, half, number)


def _half_scalar(arch, n, ops, first, half, number) -> list | None:
    """One number of 16 bits in a register h0 to h31."""
    names = [str(o) for o in ops]
    if not any(re.fullmatch(r"h\d+", o) for o in names) or n in ("fcvt", "ldr", "str", "ldur", "stur"):
        return None

    def h(o: str):
        return half(int(o[1:]))

    def wide(o: str):
        return fn("half_to32", zx(cut(h(o), 2), 4), size=4)

    def put(e) -> list:
        return [("set", f"V{first[1:]}", zx(cut(e, 2), 8)), ("set", f"V{first[1:]}h", k(0, 8))]
    if n in ("fcmp", "fcmpe"):
        return [("flags", "float", 4, wide(names[0]), k(0, 4) if names[1] == "#0.0" else wide(names[1]))]
    if n in ("fmadd", "fmsub", "fnmadd", "fnmsub"):
        a, b, c = (h(o) for o in names[1:4])
        return put(fn("half_fma", op("^", a, SIGNS, 8) if n in ("fmsub", "fnmadd") else a, b, op("^", c, SIGNS, 8) if n in ("fnmadd", "fnmsub") else c))
    if n == "fcsel":
        return put(("if", ("cond", names[3]), h(names[1]), h(names[2]), 8))
    if n == "fmov":
        if first[0] in "wx":
            return arch.put(first, zx(cut(h(names[1]), 2), 4 if first[0] == "w" else 8))
        if names[1][0] == "#":
            import struct
            return put(k(int.from_bytes(struct.pack("<e", float(names[1][1:])), "little"), 8))
        return put(h(names[1]) if names[1][0] == "h" else zx(arch.reg(names[1]), 8))
    if len(names) > 2 and (type(ops[2]) is not str or names[2][0] == "#"):
        return None                                                        # with a fixed point
    if n in ("scvtf", "ucvtf") and names[1][0] in "wx":
        from .risc_lift import from_int
        return put(fn("half_of64", ("un", "f64_", from_int(arch.reg(names[1]), 8, n[0] == "s"), 8), size=4))
    if first[0] in "wx" and (m := re.fullmatch(r"fcvt([nmpaz])([su])", n)):
        a = h(names[1]) if m[1] == "z" else fn(f"half_round{m[1]}", h(names[1]), k(0, 8))
        size = 4 if first[0] == "w" else 8
        return arch.put(first, ("un", f"{m[2]}{8 * size}_of32", fn("half_to32", zx(cut(a, 2), 4), size=4), size))
    if n == "fnmul":
        return put(op("^", fn("half_mul", h(names[1]), h(names[2])), SIGNS, 8))
    r = half_one(n, h(names[1])) if len(names) == 2 else half_two(n, h(names[1]), h(names[2]) if names[2][0] == "h" else k(0, 8), h(first))
    return None if r is None else put(r)


def arm32(arch, step) -> list | None:
    """sasx, usax and their kind, and the vector forms with the same meaning as on ARM64."""
    n, ops = step.name, step.operands
    if m := re.fullmatch(r"(s|u|q|uq|sh|uh)(asx|sax)", n):
        a, b = arch.reg(ops[1]), arch.reg(ops[2])
        kept = [("set", "GE", fn(f"ge_{m[2]}_{m[1]}", a, b, size=4))] if m[1] in "su" else []
        return kept + arch.put(ops[0], fn(f"{m[2]}_{m[1]}", a, b, size=4))
    name, _, kind = n.partition(".")
    plain = {"vqrdmlah": "sqrdmlah", "vqrdmlsh": "sqrdmlsh", "vusdot": "usdot", "vsudot": "sudot", "vsmmla": "smmla", "vummla": "ummla", "vusmmla": "usmmla", "vcadd": "fcadd", "vcmla": "fcmla"}.get(name)
    if not plain or kind == "f16":
        return None
    from .risc_vectors import number, spread
    w, rows, last, first = int(kind[1:]) if plain[0] == "f" or "dml" in plain else 32, [], None, str(ops[0])
    for o in ops:
        if not isinstance(o, str):
            last = number(o)
            continue
        m = re.fullmatch(r"([dq])(\d+)(?:\[(\d+)\])?", o)
        if o[0] == "#":
            last = int(o[1:])
        elif m[3] is not None:
            x = arch.real_reg(f"d{m[2]}")
            rows.append([x if plain == "fcmla" else spread(_glass(x, int(m[3]), w), w)] * 2)
        else:
            rows.append([arch.real_reg(f"d{i}") for i in ([int(m[2])] if m[1] == "d" else [2 * int(m[2]), 2 * int(m[2]) + 1])])
    got = vectors(plain, w, rows[0], [r[:len(rows[0])] if plain not in GRID else r for r in rows[1:]], last, lambda e: fn("calm32", e, size=4))        # numbers very close to 0 count as 0
    at = int(first[1:])
    return [x for i, e in enumerate(got) for x in arch.put(f"d{2 * at + i if first[0] == 'q' else at}", e)]
