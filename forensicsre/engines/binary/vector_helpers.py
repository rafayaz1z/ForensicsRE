"""C text of the small helper functions for rarer vector instructions in the pseudo-C (rx-09, gap G68). Nothing is run.

Analogy: a recipe says "make a roux" and the last page of the book explains how. The pseudo-C says aes_enc(...), and the text here explains it in plain C.

A helper works on parts of 64 bits. helper(name) gives its text; many names are made from a pattern (pick16of8: choose parts of 16 bits from 8 parts of 64).
rcp, rsqrt and their kind give a rough value that differs between makers of processors: those helpers call the instruction itself.
"""
from __future__ import annotations

import re
from functools import cache

from . import vectors_last

LANE = {  # name: (kind of a lane, what becomes of it), like vectors.LANES
    "mulhu16": ("u16", "(u32)a[i] * b[i] >> 16"), "mulhs16": ("i16", "a[i] * b[i] >> 16"), "mulhr16": ("i16", "((a[i] * b[i] >> 14) + 1) >> 1"),
    "avg8": ("u8", "(a[i] + b[i] + 1) >> 1"), "avg16": ("u16", "(a[i] + b[i] + 1) >> 1"),
    **{f"{n}sat{w}": (f"i{w}", f"a[i] {s} b[i] < {-(1 << w - 1)} ? {-(1 << w - 1)} : a[i] {s} b[i] > {(1 << w - 1) - 1} ? {(1 << w - 1) - 1} : a[i] {s} b[i]")
       for n, s in (("add", "+"), ("sub", "-")) for w in (8, 16)},
    **{f"adduat{w}": (f"u{w}", f"a[i] + b[i] > {(1 << w) - 1} ? {(1 << w) - 1} : a[i] + b[i]") for w in (8, 16)},
    **{f"sign{w}": (f"i{w}", "b[i] < 0 ? -a[i] : b[i] ? a[i] : 0") for w in (8, 16, 32)},
    **{f"abs{w}": (f"i{w}", "a[i] < 0 ? -a[i] : a[i]") for w in (8, 16, 32, 64)},
    **{f"ones{w}": (f"u{w}", "__builtin_popcountll(a[i])") for w in (8, 16, 32, 64)},
    **{f"zeros{w}": (f"u{w}", f"a[i] ? __builtin_clzll(a[i]) - {64 - w} : {w}") for w in (32, 64)},
    **{f"shlv{w}": (f"u{w}", f"b[i] < {w} ? a[i] << b[i] : 0") for w in (16, 32, 64)},
    **{f"shrv{w}": (f"u{w}", f"b[i] < {w} ? a[i] >> b[i] : 0") for w in (16, 32, 64)},
    **{f"sarv{w}": (f"i{w}", f"a[i] >> ((u{w})b[i] < {w} ? b[i] : {w - 1})") for w in (16, 32, 64)},
    **{f"shlall{w}": (f"u{w}", f"q < {w} ? a[i] << q : 0") for w in (16, 32, 64)},
    **{f"shrall{w}": (f"u{w}", f"q < {w} ? a[i] >> q : 0") for w in (16, 32, 64)},
    **{f"sarall{w}": (f"i{w}", f"a[i] >> (q < {w} ? q : {w - 1})") for w in (16, 32, 64)},
    **{f"rolv{w}": (f"u{w}", f"a[i] << (b[i] & {w - 1}) | a[i] >> (-b[i] & {w - 1})") for w in (32, 64)},
    **{f"rorv{w}": (f"u{w}", f"a[i] >> (b[i] & {w - 1}) | a[i] << (-b[i] & {w - 1})") for w in (32, 64)}}
_U = "static inline u64"
_U32 = "static inline u32"
_COPY = "__builtin_memcpy"
_GF = ("static u8 gf_mul(u8 a, u8 b) { u8 r = 0; for (; b; b >>= 1) { if (b & 1) r ^= a; a = a << 1 ^ (a >> 7) * 0x1b; } return r; }  "
       "static u8 gf_inverse(u8 a) { u8 r = 1; for (int i = 0; i < 254; i++) r = gf_mul(r, a); return r; }")
_BOX = ("static u8 aes_box(u8 a, int back) { if (back) return gf_inverse((u8)(a << 1 | a >> 7) ^ (u8)(a << 3 | a >> 5) ^ (u8)(a << 6 | a >> 2) ^ 5); "
        "a = gf_inverse(a); return a ^ (u8)(a << 1 | a >> 7) ^ (u8)(a << 2 | a >> 6) ^ (u8)(a << 3 | a >> 5) ^ (u8)(a << 4 | a >> 4) ^ 0x63; }")
_STEP = (f"static u64 aes_step(u64 x, u64 y, int part, int back, int box, int mix) {{ u8 s[16], t[16]; {_COPY}(s, &x, 8); {_COPY}(s + 8, &y, 8); "
         "for (int i = 0; i < 16; i++) t[i] = box ? aes_box(s[(back ? i * 13 : i * 5) % 16], back) : s[i]; "
         "for (int c = 0; c < 16; c += 4) for (int i = 0; i < 4; i++) { u8 a = t[c + i], b = t[c + (i + 1) % 4], d = t[c + (i + 2) % 4], e = t[c + (i + 3) % 4]; "
         "s[c + i] = !mix ? a : back ? gf_mul(a, 14) ^ gf_mul(b, 11) ^ gf_mul(d, 13) ^ gf_mul(e, 9) : gf_mul(a, 2) ^ gf_mul(b, 3) ^ d ^ e; } "
         f"{_COPY}(&x, s + 8 * part, 8); return x; }}")
_LOAD4 = f"{_COPY}(a, &x, 8); {_COPY}(a + 2, &y, 8); {_COPY}(b, &p, 8); {_COPY}(b + 2, &q, 8); "
_CLIP = "r |= (u64)(u32)(x < -2147483648ll ? -2147483648ll : x > 2147483647 ? 2147483647 : x) << i; } return r; }"


def _rough(name: str, word: str, w: int, three: bool) -> str:
    return f'static inline u{w} {name}(u{w} p) {{ f{w} r, a = f{w}_(p); __asm__("{word} %1, {"%1, " if three else ""}%0" : "={"v" if three else "x"}"(r) : "{"v" if three else "x"}"(a)); return b{w}(r); }}'


TEXT = {  # name: (text, names of the helpers it needs)
    "gf_mul": (_GF, ()), "aes_box": (_BOX, ("gf_mul",)), "aes_step": (_STEP, ("aes_box",)),
    **{f"aes_{n}": (f"static u64 aes_{n}(u64 x, u64 y, int part) {{ return aes_step(x, y, part, {a}); }}", ("aes_step",)) for n, a in (
        ("enc", "0, 1, 1"), ("enclast", "0, 1, 0"), ("dec", "1, 1, 1"), ("declast", "1, 1, 0"), ("imc", "1, 0, 1"))},
    "aes_key": ("static u64 aes_key(u64 x, u64 step) { u32 a = x >> 32, r = 0; for (int i = 0; i < 4; i++) r |= (u32)aes_box(a >> 8 * i, 0) << 8 * i; return r | (u64)(ror32(r, 8) ^ (u32)step) << 32; }", ("aes_box",)),
    "gf_mul8": (f"{_U} gf_mul8(u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < 64; i += 8) r |= (u64)gf_mul(p >> i, q >> i) << i; return r; }}", ("gf_mul",)),
    "gf_inverse8": (f"{_U} gf_inverse8(u64 p) {{ u64 r = 0; for (int i = 0; i < 64; i += 8) r |= (u64)gf_inverse(p >> i) << i; return r; }}", ("gf_mul",)),
    "gf_affine8": (f"{_U} gf_affine8(u64 p, u64 rule, u64 c) {{ u64 r = 0; for (int i = 0; i < 64; i++) r |= (u64)(__builtin_parity((u8)(rule >> (56 - i % 8 * 8)) & (u8)(p >> i / 8 * 8)) ^ (c >> i % 8 & 1)) << i; return r; }}", ()),
    "clmul_lo": (f"{_U} clmul_lo(u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < 64; i++) r ^= (q >> i & 1) * (p << i); return r; }}", ()),
    "clmul_hi": (f"{_U} clmul_hi(u64 p, u64 q) {{ u64 r = 0; for (int i = 1; i < 64; i++) r ^= (q >> i & 1) * (p >> (64 - i)); return r; }}", ()),
    "madd16": (f"{_U} madd16(u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < 64; i += 32) r |= (u64)((u32)((i16)(p >> i) * (i16)(q >> i)) + (u32)((i16)(p >> (i + 16)) * (i16)(q >> (i + 16)))) << i; return r; }}", ()),
    "madd8": (f"{_U} madd8(u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < 64; i += 16) {{ i32 x = (u8)(p >> i) * (i8)(q >> i) + (u8)(p >> (i + 8)) * (i8)(q >> (i + 8)); "
              "r |= (u64)(u16)(x < -32768 ? -32768 : x > 32767 ? 32767 : x) << i; } return r; }", ()),
    "dot8": (f"{_U} dot8(u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < 64; i += 32) {{ i32 x = 0; for (int j = i; j < i + 32; j += 8) x += (u8)(p >> j) * (i8)(q >> j); r |= (u64)(u32)x << i; }} return r; }}", ()),
    "dotsat8": (f"{_U} dotsat8(u64 a, u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < 64; i += 32) {{ i64 x = (i32)(a >> i); for (int j = i; j < i + 32; j += 8) x += (u8)(p >> j) * (i8)(q >> j); {_CLIP}", ()),
    "dotsat16": (f"{_U} dotsat16(u64 a, u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < 64; i += 32) {{ i64 x = (i32)(a >> i); for (int j = i; j < i + 32; j += 16) x += (i16)(p >> j) * (i16)(q >> j); {_CLIP}", ()),
    "mul52lo": (f"{_U} mul52lo(u64 p, u64 q) {{ return (p << 12 >> 12) * (q << 12 >> 12) << 12 >> 12; }}", ()),
    "mul52hi": (f"{_U} mul52hi(u64 p, u64 q) {{ return (unsigned __int128)(p << 12 >> 12) * (q << 12 >> 12) >> 52; }}", ()),
    "sad8": (f"{_U} sad8(u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < 64; i += 8) {{ int x = (u8)(p >> i) - (u8)(q >> i); r += x < 0 ? -x : x; }} return r; }}", ()),
    "mpsad8": (f"{_U} mpsad8(u64 x, u64 y, u64 p, u64 q, u64 how, int part) {{ u8 a[16], b[16]; u16 r[8]; {_COPY}(a, &x, 8); {_COPY}(a + 8, &y, 8); {_COPY}(b, &p, 8); {_COPY}(b + 8, &q, 8); "
               f"for (int i = 0; i < 8; i++) {{ r[i] = 0; for (int j = 0; j < 4; j++) {{ int d = a[(how >> 2 & 1) * 4 + i + j] - b[(how & 3) * 4 + j]; r[i] += d < 0 ? -d : d; }} }} {_COPY}(&x, r + 4 * part, 8); return x; }}", ()),
    "minpos16": (f"{_U} minpos16(u64 x, u64 y) {{ u64 best = 0xffff, at = 0; for (int i = 7; i >= 0; i--) {{ u64 v = (u16)((i < 4 ? x : y) >> 16 * (i & 3)); if (v <= best) {{ best = v; at = i; }} }} return best | at << 16; }}", ()),
    "multishift8": (f"{_U} multishift8(u64 c, u64 x) {{ u64 r = 0; for (int i = 0; i < 64; i += 8) {{ int n = c >> i & 63; r |= ((x >> n | x << (-n & 63)) & 255) << i; }} return r; }}", ()),
    "shuffle8": (f"{_U} shuffle8(u64 order, u64 x, u64 y) {{ u64 r = 0; for (int i = 0; i < 64; i += 8) {{ int n = order >> i & 255; if (n < 128) r |= ((n & 8 ? y : x) >> (n & 7) * 8 & 255) << i; }} return r; }}", ()),
    "order16": (f"{_U} order16(u64 x, u64 order) {{ u64 r = 0; for (int i = 0; i < 4; i++) r |= (x >> (order >> 2 * i & 3) * 16 & 0xffff) << 16 * i; return r; }}", ()),
    "bits8at": (f"{_U} bits8at(u64 x, u64 at) {{ u64 r = 0; for (int i = 0; i < 8; i++) r |= (x >> (at >> 8 * i & 63) & 1) << i; return r; }}", ()),
    "dot32f": (f"{_U32} dot32f(u64 x, u64 y, u64 p, u64 q, u64 which) {{ f32 a[4], b[4]; {_LOAD4}for (int i = 0; i < 4; i++) a[i] = which >> i & 1 ? a[i] * b[i] : 0; return b32((a[0] + a[1]) + (a[2] + a[3])); }}", ()),
    "int32near": (f"{_U32} int32near(u32 p) {{ return int32(__builtin_rintf(f32_(p))); }}", ()),
    "fromu64_32": (f"{_U32} fromu64_32(u64 p) {{ return b32((f32)p); }}", ()), "fromu64_64": (f"{_U} fromu64_64(u64 p) {{ return b64((f64)p); }}", ()),
    "tou64": (f"{_U} tou64(u64 p) {{ f64 x = f64_(p); return x > -1 && x < 0x1p64 ? (u64)x : -1ull; }}", ()), "tou32": (f"{_U32} tou32(u64 p) {{ f64 x = f64_(p); return x > -1 && x < 0x1p32 ? (u32)x : -1u; }}", ()),
    "half_to32": (f"{_U32} half_to32(u32 p) {{ u32 e = p >> 10 & 31, m = p & 1023, s = (p & 0x8000) << 16; if (e == 31) return s | 0x7f800000 | m << 13 | (m ? 0x400000 : 0); "
                  "return s | (e ? (e + 112) << 23 | m << 13 : b32(m * 0x1p-24f)); }", ()),
    "half_of32": (f"{_U32} half_of32(u32 p) {{ u32 s = p >> 16 & 0x8000; p &= 0x7fffffff; if (p > 0x7f800000) return s | 0x7e00 | (p >> 13 & 1023); if (p >= 0x477ff000) return s | 0x7c00; "
                  "if (p < 0x38800000) return s | (u32)__builtin_rintf(f32_(p) * 0x1p24f); u32 r = p - 0x38000000, n = r >> 13, rest = r & 8191; return s | (n + (rest > 4096 || rest == 4096 && n & 1)); }", ()),
    **{f"{n}_about32": (_rough(f"{n}_about32", f"{n}ss", 32, False), ()) for n in ("rcp", "rsqrt")},
    **{f"{n}14_about{w}": (_rough(f"{n}14_about{w}", f"v{n}14s{'s' if w == 32 else 'd'}", w, True), ()) for n in ("rcp", "rsqrt") for w in (32, 64)},
    "sha256_turns": ("static u64 sha256_turns(u64 d0, u64 d1, u64 s0, u64 s1, u64 w, int part) { u32 a = s1 >> 32, b = s1, e = s0 >> 32, f = s0, c = d1 >> 32, d = d1, g = d0 >> 32, h = d0; for (int i = 0; i < 2; i++) { "
                     "u32 t = h + (ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25)) + ((e & f) ^ (~e & g)) + (u32)(w >> 32 * i), v = t + (ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c)); "
                     "h = g; g = f; f = e; e = d + t; d = c; c = b; b = a; a = v; } return part ? (u64)a << 32 | b : (u64)e << 32 | f; }", ()),
    "sha256_msg1": (f"{_U} sha256_msg1(u64 p, u64 next) {{ u64 r = 0; for (int i = 0; i < 2; i++) {{ u32 x = i ? next : p >> 32; r |= (u64)((u32)(p >> 32 * i) + (ror32(x, 7) ^ ror32(x, 18) ^ x >> 3)) << 32 * i; }} return r; }}", ()),
    "sha256_msg2": (f"{_U} sha256_msg2(u64 p, u64 from) {{ u64 r = 0; for (int i = 0; i < 2; i++) {{ u32 x = from >> 32 * i; r |= (u64)((u32)(p >> 32 * i) + (ror32(x, 17) ^ ror32(x, 19) ^ x >> 10)) << 32 * i; }} return r; }}", ()),
    "sha1_turns": ("static u64 sha1_turns(u64 d0, u64 d1, u64 w0, u64 w1, int how, int part) { u32 a = d1 >> 32, b = d1, c = d0 >> 32, d = d0, e = 0, w[4] = {w1 >> 32, w1, w0 >> 32, w0}; "
                   "static const u32 K[4] = {0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6}; for (int i = 0; i < 4; i++) { u32 f = how == 0 ? (b & c) ^ (~b & d) : how == 2 ? (b & c) ^ (b & d) ^ (c & d) : b ^ c ^ d, "
                   "t = f + rol32(a, 5) + w[i] + e + K[how]; e = d; d = c; c = rol32(b, 30); b = a; a = t; } return part ? (u64)a << 32 | b : (u64)c << 32 | d; }", ()),
    "sha1_msg2": ("static u64 sha1_msg2(u64 d0, u64 d1, u64 s0, u64 s1, int part) { u32 a = rol32((u32)(d1 >> 32) ^ (u32)s1, 1), b = rol32((u32)d1 ^ (u32)(s0 >> 32), 1), c = rol32((u32)(d0 >> 32) ^ (u32)s0, 1), "
                  "d = rol32((u32)d0 ^ a, 1); return part ? (u64)a << 32 | b : (u64)c << 32 | d; }", ()),
    "string_match": ("static u64 string_match(u64 x, u64 y, u64 p, u64 q, int la, int lb, int how) { u8 s[2][16]; int v[2][16], n = how & 1 ? 8 : 16, len[2] = {la, lb}, r = 0; "
                     f"{_COPY}(s[0], &x, 8); {_COPY}(s[0] + 8, &y, 8); {_COPY}(s[1], &p, 8); {_COPY}(s[1] + 8, &q, 8); "
                     "for (int k = 0; k < 2; k++) { int end = 0; for (int i = 0; i < n; i++) { int c = n == 16 ? s[k][i] : s[k][2 * i] | s[k][2 * i + 1] << 8; v[k][i] = how & 2 ? n == 16 ? (i8)c : (i16)c : c; if (c && end == i) end++; } "
                     "if (how & 0x100) len[k] = end; else len[k] = len[k] <= -n || len[k] >= n ? n : len[k] < 0 ? -len[k] : len[k]; } "
                     "for (int j = 0; j < n; j++) { int yes = (how >> 2 & 3) > 1, in = j < len[1]; "
                     "if ((how & 12) == 0) for (int i = 0; i < len[0]; i++) yes |= in && v[0][i] == v[1][j]; else if ((how & 12) == 4) for (int i = 0; i + 1 < len[0]; i += 2) yes |= in && v[0][i] <= v[1][j] && v[1][j] <= v[0][i + 1]; "
                     "else if ((how & 12) == 8) yes = j < len[0] && in ? v[0][j] == v[1][j] : j >= len[0] && !in; else for (int i = 0; i < len[0] && i + j < n; i++) yes &= i + j < len[1] && v[0][i] == v[1][i + j]; "
                     "if ((how & 0x30) == 0x10 || (how & 0x30) == 0x30 && in) yes = !yes; r |= yes << j; } "
                     "return r | (u64)(!!r | (len[1] < n) << 6 | (len[0] < n) << 7 | (r & 1) << 11) << 32; }", ()),
    "match_at": ("static u32 match_at(u64 found, int how) { u32 r = found; return !r ? how & 1 ? 8 : 16 : how & 0x40 ? 31 - __builtin_clz(r) : __builtin_ctz(r); }", ()),
    "match_mask": (f"static u64 match_mask(u64 found, int how, int part) {{ u64 r = 0; if (!(how & 0x40)) return part ? 0 : (u32)found; int w = how & 1 ? 16 : 8; for (int i = 0; i < 64 / w; i++) r |= (found >> (i + part * 64 / w) & 1) * ((1ull << w) - 1) << i * w; return r; }}", ()),
    "exponent64": (f"{_U} exponent64(u64 p) {{ f64 x = __builtin_fabs(f64_(p)); return b64(x != x ? f64_(p) : x > 0x1.fffffffffffffp1023 ? x : x == 0 ? -1 / 0.0 : (f64)__builtin_ilogb(x)); }}", ()),
    "exponent32": (f"{_U32} exponent32(u32 p) {{ f32 x = __builtin_fabsf(f32_(p)); return b32(x != x ? f32_(p) : x > 0x1.fffffep127f ? x : x == 0 ? -1 / 0.0f : (f32)__builtin_ilogbf(x)); }}", ()),
    "scaled64": (f"{_U} scaled64(u64 p, u64 q) {{ f64 a = f64_(p), b = __builtin_floor(f64_(q)); return b64(a != a || b != b ? a + b : b - b != 0 ? a * (b > 0 ? b : 0) : __builtin_ldexp(a, b > 9999 ? 9999 : b < -9999 ? -9999 : (int)b)); }}", ()),
    "scaled32": (f"{_U32} scaled32(u32 p, u32 q) {{ f32 a = f32_(p), b = __builtin_floorf(f32_(q)); return b32(a != a || b != b ? a + b : b - b != 0 ? a * (b > 0 ? b : 0) : __builtin_ldexpf(a, b > 9999 ? 9999 : b < -9999 ? -9999 : (int)b)); }}", ()),
}
_N = re.compile(r"(pick|conflict|squeeze|unsqueeze|squeeze_to|unsqueeze_from)(8|16|32|64)of(\d+)$|(wide)([us])(8|16|32)to(16|32|64)$|(low|lows|lowu)(16|32|64)to(8|16|32)$|(h)(add|sub)(sat)?(16|32|f)$|(put)(8|32|64)if$"
                r"|(add|sub|mul|div|sqrt|fma)(32|64)_(down|up|zero)$|(funnel)_([lr])(16|32|64)$|(mantissa|rounded|reduced|ranged|classed)(32|64)$")
SIGNS = {"add": "+", "sub": "-", "mul": "*", "div": "/"}


def _of_many(kind: str, name: str, w: int, n: int) -> str:
    """Helpers that look at a whole register of n parts of 64 bits."""
    per, full, row = 64 // w, "~0ull" if w == 64 else hex((1 << w) - 1) + "ull", ", ".join(f"u64 s{i}" for i in range(n))
    start = f"u64 s[{n}] = {{{', '.join(f's{i}' for i in range(n))}}}, r = 0; "

    def get(at: str) -> str:
        return f"(s[({at}) / {per}] >> ({at}) % {per} * {w} & {full})"
    if kind == "pick":
        return f"{_U} {name}(u64 order, {row}) {{ {start}for (int i = 0; i < {per}; i++) {{ u32 at = order >> {w} * i & {n * per - 1}; r |= {get('at')} << {w} * i; }} return r; }}"
    if kind == "conflict":
        return (f"{_U} {name}(int part, {row}) {{ {start}for (int i = 0; i < {per}; i++) for (int j = 0; j < part * {per} + i; j++) if ({get('j')} == {get(f'part * {per} + i')}) r |= 1ull << j + {w} * i; return r; }}")
    if kind == "squeeze":                                                  # the chosen ones move together to the front
        return (f"{_U} {name}(u64 mask, int part, u64 old, {row}) {{ {start}int at = 0; for (int i = 0; i < {n * per}; i++) if (mask >> i & 1) {{ if (at / {per} == part) r |= {get('i')} << at % {per} * {w}; at++; }} "
                f"for (; at < {n * per}; at++) if (at / {per} == part) r |= old & {full} << at % {per} * {w}; return r; }}")
    if kind == "unsqueeze":                                                # the first ones go to the chosen places
        return (f"{_U} {name}(u64 mask, int part, u64 old, {row}) {{ {start}int at = 0; for (int i = 0; i < {n * per}; i++) {{ if (i / {per} == part) "
                f"r |= mask >> i & 1 ? {get('at')} << i % {per} * {w} : old & {full} << i % {per} * {w}; at += mask >> i & 1; }} return r; }}")
    if kind == "squeeze_to":
        return f"static inline void {name}(u64 to, u64 mask, {row}) {{ {start}u{w} *p = (void *)to; for (int i = 0; i < {n * per}; i++) if (mask >> i & 1) *p++ = {get('i')}; }}"
    return (f"{_U} {name}(u64 from, u64 mask, int part, u64 old) {{ u{w} *p = (void *)from, r[{per}]; {_COPY}(r, &old, 8); for (int i = 0; i < {n * per}; i++) if (mask >> i & 1) {{ "
            f"if (i / {per} == part) r[i % {per}] = *p; p++; }} {_COPY}(&old, r, 8); return old; }}")


def _of_number(kind: str, name: str, w: int) -> str:
    f, big, most = ("", "0x1p52", "0x1.fffffffffffffp1023") if w == 64 else ("f", "0x1p23f", "0x1.fffffep127f")
    if kind == "reduced":
        return f"static inline u{w} {name}(u{w} p, int how) {{ f{w} a = f{w}_(p); return a - a != 0 && a == a ? 0 : b{w}(a - f{w}_(rounded{w}(p, how))); }}"
    if kind == "classed":
        e, m = (2047, 52) if w == 64 else (255, 23)
        return (f"static inline u64 {name}(u{w} p, int how) {{ u{w} e = p >> {m} & {e}, m = p << {w - m} >> {w - m}; int minus = p >> {w - 1}, c = e == {e} ? m ? m >> {m - 1} ? 1 : 0x80 : minus ? 0x10 : 8 : e || m ? (minus ? 0x40 : 0) | (e ? 0 : 0x20) : minus ? 4 : 2; "
                f"return (c & how) != 0; }}")
    if kind == "ranged":
        return (f"static inline u{w} {name}(u{w} p, u{w} q, int how) {{ f{w} a = f{w}_(p), b = f{w}_(q), x = how & 2 ? __builtin_fabs{f}(a) : a, y = how & 2 ? __builtin_fabs{f}(b) : b; u{w} r, top = 1ull << {w - 1}; "
                f"if (a != a && b != b) return b{w}(a + b); r = a != a ? q : b != b ? p : x == y ? how & 2 ? (how & 1 ? p & q : p | q) : how & 1 ? p & q : p | q : (how & 1 ? x > y : x < y) ? p : q; "
                f"return (how & 12) == 0 ? r & ~top | p & top : (how & 12) == 4 ? r : (how & 12) == 8 ? r & ~top : r | top; }}")
    if kind == "rounded":                                                  # to a multiple of 2 to the power of -(how >> 4)
        return (f"static inline u{w} {name}(u{w} p, int how) {{ f{w} a = f{w}_(p), s = __builtin_ldexp{f}(1, how >> 4), x = a * s, y; if (a != a || __builtin_fabs{f}(x) >= {big}) return p; "
                f"y = how & 4 ? __builtin_rint{f}(x) : (how & 3) == 0 ? __builtin_roundeven{f}(x) : (how & 3) == 1 ? __builtin_floor{f}(x) : (how & 3) == 2 ? __builtin_ceil{f}(x) : __builtin_trunc{f}(x); "
                f"return b{w}(__builtin_copysign{f}(y, x) / s); }}")
    return (f"static inline u{w} {name}(u{w} p, int how) {{ f{w} a = __builtin_fabs{f}(f{w}_(p)), s = how & 4 ? 1 : __builtin_copysign{f}(1, f{w}_(p)); int e = 0; if (a != a) return p; if (how & 8 && s < 0 && a != 0) return b{w}(-(0 / 0.0)); "
            f"if (a == 0 || a > {most}) return b{w}(s); a = 2 * __builtin_frexp{f}(a, &e); e--; if ((how & 3) == 1 && e & 1 || (how & 3) == 2 || (how & 3) == 3 && a >= 1.5) a /= 2; return b{w}(s * a); }}")


_XOP = re.compile(r"xop_(?:(rot|shl|sha)(8|16|32|64)|com(lt|le|gt|ge|eq|neq|false|true)([iu])(8|16|32|64)|h(add|sub)([iu])(8|16|32)_(16|32|64)|macs(s?)(16|32))$")
_XOP_COMPARE = {"lt": "-(a[i] < b[i])", "le": "-(a[i] <= b[i])", "gt": "-(a[i] > b[i])", "ge": "-(a[i] >= b[i])", "eq": "-(a[i] == b[i])", "neq": "-(a[i] != b[i])",
                "false": "0", "true": "-1"}


def _xop(name: str) -> tuple | None:
    """AMD's XOP (rx-18), written from AMD64 APM volume 6; checked against plain C of the same description (no lab computer has XOP)."""
    m = _XOP.match(name)
    if not m:
        return None
    if m[1]:
        w, c = int(m[2]), "(i8)b[i]"
        kind, what = {"rot": (f"u{w}", f"a[i] << (b[i] & {w - 1}) | a[i] >> (-b[i] & {w - 1})"),
                      "shl": (f"u{w}", f"{c} >= 0 ? ({c} < {w} ? (u64)a[i] << {c} : 0) : (-{c} < {w} ? a[i] >> -{c} : 0)"),
                      "sha": (f"i{w}", f"{c} >= 0 ? ({c} < {w} ? (i{w})((u64)a[i] << {c}) : 0) : a[i] >> (-{c} < {w} ? -{c} : {w - 1})")}[m[1]]
        return f"EACH({name}, {kind}, {what})", ()
    if m[3]:
        return f"EACH({name}, {m[4]}{m[5]}, {_XOP_COMPARE[m[3]]})", ()
    if m[6]:
        t, f, to = m[7], int(m[8]), int(m[9])
        group = 2 if m[6] == "sub" else to // f
        step = "s += x" if m[6] == "add" else "s = j ? s - x : x"
        return (f"{_U} {name}(u64 p, u64 q) {{ u64 r = 0; (void)q; for (int i = 0; i < {64 // to}; i++) {{ i64 s = 0; for (int j = 0; j < {group}; j++) "
                f"{{ i64 x = ({t}{f})(p >> {f} * (i * {group} + j)); {step}; }} r |= (u64)(u{to})s << {to} * i % 64; }} return r; }}"), ()
    w = int(m[11])
    hi = (1 << w - 1) - 1
    what = f"x > {hi}ll ? {hi}ll : x < {-hi - 1}ll ? {-hi - 1}ll : x" if m[10] else "x"
    return (f"{_U} {name}(u64 p, u64 q, u64 c) {{ u64 r = 0; for (int i = 0; i < {64 // w}; i++) {{ i64 x = (i64)(i{w})(p >> {w} * i) * (i{w})(q >> {w} * i) + (i{w})(c >> {w} * i); "
            f"r |= (u64)(u{w})({what}) << {w} * i; }} return r; }}"), ()


@cache
def helper(name: str) -> tuple | None:
    """(C text, names of the helpers it needs); None: not one of these helpers."""
    if name in LANE:
        return f"EACH({name}, {LANE[name][0]}, {LANE[name][1]})", ()
    if found := vectors_last.helper(name):
        return found
    if name.startswith("xop_"):
        return _xop(name)
    if name in TEXT:
        return TEXT[name]
    m = _N.match(name)
    if not m:
        return None
    g = [x for x in m.groups() if x is not None]
    kind = g[0]
    if kind in ("pick", "conflict", "squeeze", "unsqueeze", "squeeze_to", "unsqueeze_from"):
        return _of_many(kind, name, int(g[1]), int(g[2])), ()
    if kind in ("mantissa", "rounded", "reduced", "ranged", "classed"):
        return _of_number(kind, name, int(g[1])), (f"rounded{g[1]}",) if kind == "reduced" else ()
    if kind == "wide":
        t, a, b = "i" if g[1] == "s" else "u", int(g[2]), int(g[3])
        return f"{_U} {name}(u64 p) {{ u64 r = 0; for (int i = 0; i < {64 // b}; i++) r |= (u64)(u{b})({t}{a})(p >> {a} * i) << {b} * i; return r; }}", ()
    if kind in ("low", "lows", "lowu"):
        a, b = int(g[1]), int(g[2])
        low, high = -(1 << b - 1), (1 << b - 1) - 1
        what = {"low": "x", "lowu": f"x > {(1 << b) - 1}u ? {(1 << b) - 1}u : x", "lows": f"x < {low}ll ? {low}ll : x > {high} ? {high} : x"}[kind]
        return f"{_U} {name}(u64 p) {{ u64 r = 0; for (int i = 0; i < {64 // a}; i++) {{ {'i' if kind == 'lows' else 'u'}{a} x = p >> {a} * i; r |= (u64)(u{b})({what}) << {b} * i; }} return r; }}", ()
    if kind == "h":
        w, sign = g[-1], SIGNS[g[1]]
        if w == "f":
            return f"{_U} {name}(u64 p, u64 q) {{ return b32(f32_(p) {sign} f32_(p >> 32)) | (u64)b32(f32_(q) {sign} f32_(q >> 32)) << 32; }}", ()
        w, what = int(w), "x < -32768 ? -32768 : x > 32767 ? 32767 : x" if "sat" in g else "x"
        return (f"{_U} {name}(u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < {64 // w}; i++) {{ u64 s = i < {32 // w} ? p : q; int j = i * 2 % {64 // w}; i32 x = (u32)(i{w})(s >> {w} * j) {sign} (u32)(i{w})(s >> {w} * (j + 1)); "
                f"r |= (u64)(u{w})({what}) << {w} * i; }} return r; }}", ())
    if kind == "put":
        return f"static inline void {name}(int yes, u64 to, u64 a) {{ if (yes) *(u{g[1]} *)to = a; }}", ()
    if kind == "funnel":
        w, a, b = int(g[2]), *(("<<", ">>") if g[1] == "l" else (">>", "<<"))
        return f"{_U} {name}(u64 p, u64 q, u64 c) {{ u64 r = 0; for (int i = 0; i < 64; i += {w}) {{ u{w} a = p >> i, b = q >> i; int n = c >> i & {w - 1}; r |= (u64)(u{w})(n ? a {a} n | b {b} ({w} - n) : a) << i; }} return r; }}", ()
    w, mode, args = g[1], {"down": "0x2000", "up": "0x4000", "zero": "0x6000"}[g[2]], {"sqrt": "a", "fma": "abc"}.get(kind, "ab")
    f = "f" if w == "32" else ""
    what = f"x_a {SIGNS[kind]} x_b" if kind in SIGNS else f"__builtin_sqrt{f}(x_a)" if kind == "sqrt" else f"__builtin_fma{f}(x_a, x_b, x_c)"
    return (f"static u{w} {name}({', '.join(f'u{w} {a}' for a in args)}) {{ volatile f{w} {', '.join(f'x_{a} = f{w}_({a})' for a in args)}, r; u32 old = __builtin_ia32_stmxcsr(); "
            f"__builtin_ia32_ldmxcsr((old & ~0x6000u) | {mode}); r = {what}; __builtin_ia32_ldmxcsr(old); return b{w}(r); }}", ())


def helpers(words) -> list:
    """The C text of all helpers among these words, those that others need first."""
    out, done = [], set()

    def add(name):
        if name in done:
            return
        done.add(name)
        found = helper(name)
        if found:
            for other in found[1]:
                add(other)
            out.append(found[0])
    for name in sorted(words):
        add(name)
    return out
