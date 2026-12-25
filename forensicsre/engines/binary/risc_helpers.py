"""C text of small helper functions for rarer ARM instructions in the pseudo-C (rx-09, gap G68). Nothing is run.

Like vector_helpers.py for x86: the pseudo-C says sqadd16(a, b), and the text made here explains it in plain C: add, but stop at the largest number.
u64 is one half of a vector register; "lanes" are the small numbers next to each other inside it.
"""
from __future__ import annotations

import re
from functools import cache

from . import mips_vectors, risc_last, risc_new

_COPY, _U = "__builtin_memcpy", "static inline u64"
SHA1 = {"c": "(b & c) ^ (~b & d)", "p": "b ^ c ^ d", "m": "(b & c) ^ (b & d) ^ (c & d)"}
_FOUR = f"{_COPY}(x, &x0, 8); {_COPY}(x + 2, &x1, 8); "
TEXT = {  # name: (text, other helpers it needs)
    "limit": ("static inline i64 limit(i64 x, i64 low, i64 high) { return x < low ? low : x > high ? high : x; }", ()),
    "calm32": ("static inline u32 calm32(u32 p) { return p & 0x7f800000 ? (p & 0x7fffffff) > 0x7f800000 ? 0x7fc00000 : p : p & 0x80000000; }    /* tiny numbers count as 0 */", ()),
    "bits_in_bytes": (f"{_U} bits_in_bytes(u64 p) {{ u64 r = 0; for (int i = 0; i < 64; i++) r |= (p >> i & 1) << (i ^ 7); return r; }}", ()),
    "poly_wide8": (f"{_U} poly_wide8(u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < 4; i++) for (int j = 0; j < 8; j++) if (q >> (8 * i + j) & 1) r ^= (p >> 8 * i & 255) << (16 * i + j); return r; }}", ()),
    "clmul_lo": (f"{_U} clmul_lo(u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < 64; i++) r ^= (q >> i & 1) * (p << i); return r; }}", ()),
    "clmul_hi": (f"{_U} clmul_hi(u64 p, u64 q) {{ u64 r = 0; for (int i = 1; i < 64; i++) r ^= (q >> i & 1) * (p >> (64 - i)); return r; }}", ()),
    "sha256_four": ("static u64 sha256_four(u64 x0, u64 x1, u64 y0, u64 y1, u64 w0, u64 w1, int part) { u32 x[4], y[4], w[4]; " + _FOUR + f"{_COPY}(y, &y0, 8); {_COPY}(y + 2, &y1, 8); {_COPY}(w, &w0, 8); {_COPY}(w + 2, &w1, 8); "
                    "for (int i = 0; i < 4; i++) { u32 t = y[3] + (ror32(y[0], 6) ^ ror32(y[0], 11) ^ ror32(y[0], 25)) + ((y[0] & y[1]) ^ (~y[0] & y[2])) + w[i], "
                    "v = t + (ror32(x[0], 2) ^ ror32(x[0], 13) ^ ror32(x[0], 22)) + ((x[0] & x[1]) ^ (x[0] & x[2]) ^ (x[1] & x[2])); t += x[3]; "
                    "for (int j = 3; j; j--) { x[j] = x[j - 1]; y[j] = y[j - 1]; } x[0] = v; y[0] = t; } "
                    "u32 *r = part & 2 ? y : x; return r[part % 2 * 2] | (u64)r[part % 2 * 2 + 1] << 32; }", ()),
    "sha256_words0": (f"{_U} sha256_words0(u64 p, u64 next) {{ u64 r = 0; for (int i = 0; i < 2; i++) {{ u32 x = i ? next : p >> 32; r |= (u64)((u32)(p >> 32 * i) + (ror32(x, 7) ^ ror32(x, 18) ^ x >> 3)) << 32 * i; }} return r; }}", ()),
    "sha256_words1": (f"{_U} sha256_words1(u64 p, u64 from, u64 plus) {{ u64 r = 0; for (int i = 0; i < 64; i += 32) {{ u32 x = from >> i; r |= (u64)((u32)(p >> i) + (u32)(plus >> i) + (ror32(x, 17) ^ ror32(x, 19) ^ x >> 10)) << i; }} return r; }}", ()),
    "sha1_words1": (f"static u64 sha1_words1(u64 x0, u64 x1, u64 n0, u64 n1, int part) {{ u32 x[4], t[4]; {_FOUR}t[0] = x[0] ^ (u32)(n0 >> 32); t[1] = x[1] ^ (u32)n1; t[2] = x[2] ^ (u32)(n1 >> 32); t[3] = x[3]; "
                    "for (int i = 0; i < 4; i++) x[i] = rol32(t[i], 1); x[3] ^= rol32(t[0], 2); return x[2 * part] | (u64)x[2 * part + 1] << 32; }", ()),
    **{f"sha1_{n}": (f"static u64 sha1_{n}(u64 x0, u64 x1, u32 e, u64 w0, u64 w1, int part) {{ u32 x[4], w[4]; {_FOUR}{_COPY}(w, &w0, 8); {_COPY}(w + 2, &w1, 8); for (int i = 0; i < 4; i++) {{ "
                     f"u32 b = x[1], c = x[2], d = x[3], t = e + rol32(x[0], 5) + ({f}) + w[i]; e = d; x[3] = c; x[2] = rol32(b, 30); x[1] = x[0]; x[0] = t; }} return x[2 * part] | (u64)x[2 * part + 1] << 32; }}", ())
       for n, f in SHA1.items()},
    "read_fpcr": (f'{_U} read_fpcr(void) {{ u64 a; __asm__("mrs %0, fpcr" : "=r"(a)); return a; }}', ()),
    "set_fpcr": ('static inline void set_fpcr(u64 a) { __asm__("msr fpcr, %0" : : "r"(a)); }', ()),
    "read_fpsr": (f'{_U} read_fpsr(void) {{ u64 a; __asm__("mrs %0, fpsr" : "=r"(a)); return a; }}', ()),
    "set_fpsr": ('static inline void set_fpsr(u64 a) { __asm__("msr fpsr, %0" : : "r"(a)); }', ()),
    "read_fpscr": ('static inline u32 read_fpscr(void) { u32 a; __asm__("vmrs %0, fpscr" : "=r"(a)); return a; }', ()),
    "set_fpscr": ('static inline void set_fpscr(u32 a) { __asm__("vmsr fpscr, %0" : : "r"(a)); }', ()),
    "linux_call_arm64": ('static inline u64 linux_call_arm64(u64 number, u64 a, u64 b, u64 c, u64 d, u64 e, u64 f) { register u64 x8 __asm__("x8") = number, x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, '
                         'x3 __asm__("x3") = d, x4 __asm__("x4") = e, x5 __asm__("x5") = f; __asm__("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory"); return x0; }', ()),
    "linux_call_arm": ('static u32 linux_call_arm(u32 number, u32 a, u32 b, u32 c, u32 d, u32 e, u32 f) { u32 all[7] = {a, b, c, d, e, f, number}; register u32 r0 __asm__("r0") = (u32)all; '
                       '__asm__("push {r7}\\n mov ip, r0\\n ldm ip, {r0, r1, r2, r3, r4, r5, r7}\\n svc #0\\n pop {r7}" : "+r"(r0) : : "r1", "r2", "r3", "r4", "r5", "ip", "memory"); return r0; }', ()),
    "linked": ("static __thread u64 linked;    /* what load_linked saw; store_linked only writes when the place still holds it */", ()),
    "linked_more": ("static __thread u64 linked_more;    /* the second half of what load_linked_pair saw */", ()),
    "load_linked_pair": ('static inline u64 load_linked_pair(u64 from) { __asm__("ldaxp %0, %1, [%2]" : "=&r"(linked), "=&r"(linked_more) : "r"(from) : "memory"); return linked; }', ("linked", "linked_more")),
    "store_linked_pair": ('static inline u32 store_linked_pair(u64 to, u64 a, u64 b) { u64 x, y; u32 no; do { __asm__("ldaxp %0, %1, [%2]" : "=&r"(x), "=&r"(y) : "r"(to) : "memory"); if (x != linked || y != linked_more) return 1; '
                          '__asm__("stlxp %w0, %2, %3, [%1]" : "=&r"(no) : "r"(to), "r"(a), "r"(b) : "memory"); } while (no); return 0; }    /* 0: written */', ("linked", "linked_more")),
    "linked_first": (f"{_U} linked_first(void) {{ return linked; }}", ("linked",)),
    "cas_pair": ('static inline u64 cas_pair(u64 at, u64 a, u64 b, u64 c, u64 d) { u32 no; do { __asm__("ldaxp %0, %1, [%2]" : "=&r"(linked), "=&r"(linked_more) : "r"(at) : "memory"); u64 yes = linked == a && linked_more == b; '
                 '__asm__("stlxp %w0, %2, %3, [%1]" : "=&r"(no) : "r"(at), "r"(yes ? c : linked), "r"(yes ? d : linked_more) : "memory"); } while (no); return 0; }    /* linked, linked_more: what was there */', ("linked", "linked_more")),
    "linked_second": (f"{_U} linked_second(void) {{ return linked_more; }}", ("linked_more",)),
    "half_word": ("static inline i32 half_word(u32 a, int top) { return (i16)(a >> 16 * top); }", ()),
    "choose_bytes": ("static inline u32 choose_bytes(u32 ge, u32 a, u32 b) { u32 r = 0; for (int i = 0; i < 4; i++) r |= ((ge >> i & 1 ? a : b) >> 8 * i & 255) << 8 * i; return r; }", ()),
    "apart_s8": ("static inline u32 apart_s8(u32 a) { return (u16)(i8)a | (u32)(i8)(a >> 16) << 16; }", ()),
    "add_halves": ("static inline u32 add_halves(u32 a, u32 b) { return ((a + b) & 0xffff) | ((a & 0xffff0000) + (b & 0xffff0000)); }", ()),
    "byte_steps": ("static inline u32 byte_steps(u32 a, u32 b) { u32 r = 0; for (int i = 0; i < 32; i += 8) { int x = (u8)(a >> i) - (u8)(b >> i); r += x < 0 ? -x : x; } return r; }", ()),
    "about_urecpe32": ('#ifdef __aarch64__\nstatic inline u32 about_urecpe32(u32 p) { u32 r; __asm__("fmov s31, %w1\\n urecpe v31.2s, v31.2s\\n fmov %w0, s31" : "=r"(r) : "r"(p) : "v31"); return r; }\n#else\n'
                       'static inline u32 about_urecpe32(u32 p) { u32 r; __asm__("vmov s0, %1\\n vrecpe.u32 d0, d0\\n vmov %0, s0" : "=r"(r) : "r"(p) : "d0"); return r; }\n#endif', ()),
    "about_ursqrte32": ('#ifdef __aarch64__\nstatic inline u32 about_ursqrte32(u32 p) { u32 r; __asm__("fmov s31, %w1\\n ursqrte v31.2s, v31.2s\\n fmov %w0, s31" : "=r"(r) : "r"(p) : "v31"); return r; }\n#else\n'
                        'static inline u32 about_ursqrte32(u32 p) { u32 r; __asm__("vmov s0, %1\\n vrsqrte.u32 d0, d0\\n vmov %0, s0" : "=r"(r) : "r"(p) : "d0"); return r; }\n#endif', ()),
}
_B, _T = "half_word(b, 0)", "half_word(b, 1)"
_AA = "half_word(a, 0)", "half_word(a, 1)"
WHOLE = {  # name: value of a 32-bit ARM instruction from a, b, c
    "qadd": "limit((i64)(i32)a + (i32)b, -2147483648ll, 2147483647)", "qsub": "limit((i64)(i32)a - (i32)b, -2147483648ll, 2147483647)",
    "qdadd": "limit((i32)a + limit(2 * (i64)(i32)b, -2147483648ll, 2147483647), -2147483648ll, 2147483647)", "qdsub": "limit((i32)a - limit(2 * (i64)(i32)b, -2147483648ll, 2147483647), -2147483648ll, 2147483647)",
    **{f"smulw{t}": f"(i64)(i32)a * {h} >> 16" for t, h in (("b", _B), ("t", _T))}, **{f"smlaw{t}": f"((i64)(i32)a * {h} >> 16) + c" for t, h in (("b", _B), ("t", _T))},
    **{f"sm{n}{x}": f"(u32)({_AA[0]} * {p}) {s} (u32)({_AA[1]} * {q}){' + c' if n[0] == 'l' else ''}" for n, s in (("uad", "+"), ("usd", "-"), ("lad", "+"), ("lsd", "-")) for x, p, q in (("", _B, _T), ("x", _T, _B))},
    **{f"sm{n}{r}": f"({c}(u64)((i64)(i32)a * (i32)b){' + 0x80000000u' if r else ''}) >> 32" for n, c in (("mul", ""), ("mla", "((u64)c << 32) + "), ("mls", "((u64)c << 32) - ")) for r in ("", "r")}}
_LANE = re.compile(r"(sqadd|uqadd|sqsub|uqsub|shadd|uhadd|shsub|uhsub|srhadd|urhadd|sqdmulh|sqrdmulh|pmul|suqadd|usqadd|srshl|urshl|sqshl|uqshl|sqrshl|uqrshl|srshr|urshr|sqshlu|lead|signs|sqabs|sqneg)(8|16|32|64)$")
_OTHER = re.compile(r"(shrinks|shrinku|shrinksu|shrink)(16|32|64)$|(doubled)(16|32)$|(dots|dotu)(8)$|(unmix|mix_to)([234])_(8|16|32|64)$|((?:neon_)?(?:fabd|fmax|fmin|frecps_twice|frsqrts_twice|frecps|frsqrts|fmulx)|about_recpe|about_rsqrte)(32|64)$"
                    r"|(load_linked|store_linked)(8|16|32|64)$|(crc32c?)_(8|16|32|64)$|(atomic_\w+?)(8|16|32|64)$|(whole)_(\w+)$|(each|ge)_(s|u|q|uq|sh|uh)(add|sub)(8|16)$|(sat_[su])(16)?$")


def _bounds(sign: str, w: int) -> tuple:
    if sign == "u":
        return "0", f"(u{w})-1"
    return f"(i{w})((u{w})1 << {w - 1})", f"(i{w})(((u{w})1 << {w - 1}) - 1)"


def _lanes(what: str, w: int) -> str:
    full, s = f"{what}{w}", "u" if what[0] in "up" else "s"
    t = f"{'u' if s == 'u' else 'i'}{w}"
    low, high = _bounds(s, w)
    n = what[1:] if what[0] in "su" else what

    def each(kind: str, text: str) -> str:
        return f"EACH({full}, {kind}, {text})"
    if what in ("suqadd", "usqadd"):                                      # a signed, b without a sign; and the other way round
        x, y = ("i", "u") if what == "suqadd" else ("u", "i")
        over = high if what == "suqadd" else f"b[i] < 0 ? 0 : {high}"
        return (f"{_U} {full}(u64 p, u64 q) {{ {x}{w} a[{64 // w}]; {y}{w} b[{64 // w}]; {_COPY}(a, &p, 8); {_COPY}(b, &q, 8); for (int i = 0; i < {64 // w}; i++) {{ {x}{w} r; "
                f"a[i] = __builtin_add_overflow(a[i], b[i], &r) ? ({over}) : r; }} {_COPY}(&p, a, 8); return p; }}")
    if n in ("qadd", "qsub"):
        over = (high if n == "qadd" else low) if s == "u" else f"(b[i] < 0 ? {low if n == 'qadd' else high} : {high if n == 'qadd' else low})"
        return each(t, f"({{ {t} r; __builtin_{n[1:]}_overflow(a[i], b[i], &r) ? {over} : r; }})")
    if n in ("hadd", "hsub", "rhadd"):
        wide = "i64" if s == "s" else "u64"
        return each(t, f"(({wide})a[i] {'-' if n == 'hsub' else '+'} b[i]{' + 1' if n[0] == 'r' else ''}) >> 1")
    if n in ("qdmulh", "qrdmulh"):
        return each(t, f"a[i] == {low} && b[i] == {low} ? {high} : ((i64)a[i] * b[i]{f' + (1ll << {w - 2})' if 'r' in n else ''}) >> {w - 1}")
    if what == "pmul":
        return each("u8", "({ u8 r = 0; for (int j = 0; j < 8; j++) if (b[i] >> j & 1) r ^= a[i] << j; r; })")
    if n == "rshr":                                                       # q is the same number for all
        if w == 64:
            return each(t, f"q > 63 ? {'a[i] >> 63' if s == 'u' else '0'} : (a[i] >> q) + (a[i] >> (q - 1) & 1)")
        return each(t, f"(({'i64' if s == 's' else 'u64'})a[i] + (1ll << (q - 1))) >> q")
    if what == "sqshlu":
        return each(f"i{w}", f"a[i] < 0 ? 0 : (u{w})a[i] > (u{w})((u{w})-1 >> q) ? (u{w})-1 : (u{w})a[i] << q")
    if what == "lead":
        return each(f"u{w}", f"a[i] ? __builtin_clzll(a[i]) - {64 - w} : {w}")
    if what == "signs":
        return each(f"i{w}", f"__builtin_clrsbll(a[i]) - {64 - w}")
    if n in ("qabs", "qneg"):
        return each(t, f"a[i] == {low} ? {high} : {'a[i] < 0 ? -a[i] : a[i]' if n == 'qabs' else '-a[i]'}")
    # a shift by the lowest byte of b, to the right when it is negative
    big = "i64" if s == "s" else "u64"
    if "r" in n:
        right = f"n < -64 ? 0 : n == -64 ? {'x >> 63' if s == 'u' else '0'} : (x >> -n) + (x >> (-n - 1) & 1)"
    else:
        right = f"n < -63 ? {'0' if s == 'u' else '(x < 0 ? -1 : 0)'} : x >> -n"
    if "q" in n:
        limit = f"(x < 0 ? {low} : {high})" if s == "s" else high
        left = f"!x ? 0 : n >= {w} || ({big})({t})((u64)x << n) >> n != x ? {limit} : ({t})((u64)x << n)"
    else:
        left = f"n >= {w} ? 0 : ({t})((u64)x << n)"
    return each(t, f"({{ {big} x = a[i]; int n = (i8)b[i]; ({t})(n < 0 ? {right} : {left}); }})")


def _real(kind: str, w: int, name: str) -> str:
    f, u, s = f"f{w}", f"u{w}", "" if w == 64 else "f"
    if kind.startswith("about"):                                          # a rough value: the instruction itself knows it
        q = "d" if w == 64 else "s"
        text = f'static inline {u} {name}({u} p) {{ {f} r; __asm__("f{kind[6:]} %{q}0, %{q}1" : "=w"(r) : "w"({f}_(p))); return b{w}(r); }}'
        if w == 64:
            return text
        return f'#ifdef __aarch64__\n{text}\n#else\nstatic inline u32 {name}(u32 p) {{ u32 r; __asm__("vmov s0, %1\\n v{kind[6:]}.f32 d0, d0\\n vmov %0, s0" : "=r"(r) : "r"(p) : "d0"); return r; }}\n#endif'
    odd = "(a == 0 && b - b != 0 && b == b || b == 0 && a - a != 0 && a == a)"        # zero and infinity
    what = {"fabd": f"__builtin_fabs{s}(a - b)", "fmax": f"a != a || b != b ? a + b : a == b ? {f}_(p & q) : a > b ? a : b", "fmin": f"a != a || b != b ? a + b : a == b ? {f}_(p | q) : a < b ? a : b",
            "fmulx": f"{odd} ? __builtin_copysign{s}(2, a) * __builtin_copysign{s}(1, b) : a * b", "frecps": f"{odd} ? 2 : __builtin_fma{s}(-a, b, 2)", "frsqrts": f"{odd} ? 1.5 : __builtin_fabs{s}(a) > __builtin_fabs{s}(b) ? __builtin_fma{s}(-a / 2, b, 1.5) : __builtin_fma{s}(-b / 2, a, 1.5)",
            "frecps_twice": f"{odd} ? 2 : 2 - a * b", "frsqrts_twice": f"{odd} ? 1.5 : (3 - a * b) / 2"}[kind]
    if name.startswith("neon_"):
        return f"static inline u32 {name}(u32 p, u32 q) {{ p = calm32(p); q = calm32(q); f32 a = f32_(p), b = f32_(q); return calm32(b32({what})); }}"
    return f"static inline {u} {name}({u} p, {u} q) {{ {f} a = {f}_(p), b = {f}_(q); return b{w}({what}); }}"


def _atomic(how: str, w: int, name: str) -> str:
    u, order = f"u{w}", "__ATOMIC_SEQ_CST"
    if how == "swap":
        return f"static inline {u} {name}(u64 to, {u} a) {{ return __atomic_exchange_n(({u} *)to, a, {order}); }}"
    if how == "cas":
        return f"static inline {u} {name}(u64 to, {u} old, {u} new) {{ __atomic_compare_exchange_n(({u} *)to, &old, new, 0, {order}, {order}); return old; }}"
    if how in ("add", "or", "xor", "and"):
        return f"static inline {u} {name}(u64 to, {u} a) {{ return __atomic_fetch_{how}(({u} *)to, a, {order}); }}"
    t, sign = ("i" if how[0] == "s" else "u") + str(w), ">" if how[1:] == "max" else "<"
    return f"static inline {u} {name}(u64 to, {u} a) {{ {u} old = __atomic_load_n(({u} *)to, {order}); while (!__atomic_compare_exchange_n(({u} *)to, &old, ({t})a {sign} ({t})old ? a : old, 0, {order}, {order})); return old; }}"


def _more(name: str, g: list) -> tuple:
    kind, w = g[0], int(g[1]) if len(g) > 1 and g[1].isdigit() else 0
    if kind.startswith("shrink"):                                            # two halves of wide numbers become one half of small ones
        s, small = "i" if kind in ("shrinks", "shrinksu") else "u", w // 2
        low, high = _bounds("s" if kind == "shrinks" else "u", small)
        take = f"(u{small})x" if kind == "shrink" else f"(u{small})(x < {low} ? {low} : x > {high} ? {high} : x)" if s == "i" else f"(u{small})(x > {high} ? {high} : x)"
        return (f"{_U} {name}(u64 p, u64 q, int n, int round) {{ u64 r = 0; for (int i = 0; i < {128 // w}; i++) {{ {s}64 x = ({s}{w})((i < {64 // w} ? p : q) >> i % {64 // w} * {w % 64}); "
                f"if (n) x = (x >> n) + (round ? x >> (n - 1) & 1 : 0); r |= (u64){take} << {small} * i; }} return r; }}"), ()
    if kind == "doubled":
        return f"{_U} {name}(u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < {32 // w}; i++) {{ i64 x = (i64)(i{w})(p >> {w} * i) * (i{w})(q >> {w} * i); i{2 * w} y; r |= (u64)(u{2 * w})(__builtin_add_overflow(x, x, &y) ? {_bounds('s', 2 * w)[1]} : y) << {2 * w} * i; }} return r; }}", ()
    if kind in ("dots", "dotu"):
        t = "i8" if kind == "dots" else "u8"
        return f"{_U} {name}(u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < 64; i += 32) {{ u32 x = 0; for (int j = i; j < i + 32; j += 8) x += ({t})(p >> j) * ({t})(q >> j); r |= (u64)x << i; }} return r; }}", ()
    if kind in ("unmix", "mix_to"):
        n, w = int(g[1]), int(g[2])
        step = f"{w} * i" if w < 64 else "0"
        if kind == "unmix":
            return f"{_U} {name}(u64 from, int which, int part) {{ u64 r = 0; for (int i = 0; i < {64 // w}; i++) r |= (u64)((u{w} *)from)[(i + part * {64 // w}) * {n} + which] << {step}; return r; }}", ()
        return f"static inline void {name}(u64 to, u64 a, int which, int part) {{ for (int i = 0; i < {64 // w}; i++) ((u{w} *)to)[(i + part * {64 // w}) * {n} + which] = a >> {step}; }}", ()
    if kind.startswith("neon_"):
        return _real(kind[5:], w, name), ("calm32",)
    if kind in ("fabd", "fmax", "fmin", "frecps", "frsqrts", "fmulx", "about_recpe", "about_rsqrte"):
        return _real(kind, w, name), ()
    if kind == "load_linked":
        return f"static inline u{w} {name}(u64 from) {{ return linked = __atomic_load_n((u{w} *)from, __ATOMIC_SEQ_CST); }}", ("linked",)
    if kind == "store_linked":
        return f"static inline u32 {name}(u64 to, u{w} a) {{ u{w} old = linked; return !__atomic_compare_exchange_n((u{w} *)to, &old, a, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); }}    /* 0: written */", ("linked",)
    if kind.startswith("crc32"):
        rule = "0x82f63b78" if kind[-1] == "c" else "0xedb88320"
        return f"static inline u32 {name}(u32 crc, u64 a) {{ for (int i = 0; i < {w}; i++) {{ crc = crc >> 1 ^ ({rule} & -((crc ^ a) & 1)); a >>= 1; }} return crc; }}", ()
    if kind.startswith("atomic_"):
        return _atomic(kind[7:], w, name), ()
    if kind == "whole":
        return f"static inline u32 {name}(u32 a, u32 b, u32 c) {{ return {WHOLE[g[1]]}; }}", tuple(x for x in ("limit", "half_word") if x in WHOLE[g[1]])
    if kind in ("sat_s", "sat_u"):
        low, high = ("-(1ll << (n - 1))", "(1ll << (n - 1)) - 1") if kind == "sat_s" else ("0", "(1ll << n) - 1")
        if len(g) > 1:
            return f"static inline u32 {name}(u32 a, int n) {{ return (u16)limit((i16)a, {low}, {high}) | (u32)limit((i16)(a >> 16), {low}, {high}) << 16; }}", ("limit",)
        return f"static inline u32 {name}(u32 a, int n) {{ return limit((i32)a, {low}, {high}); }}", ("limit",)
    how, sign, w = g[1], "+" if g[2] == "add" else "-", int(g[3])          # four bytes or two halves at once
    t = ("u" if how in ("u", "uq", "uh") else "i") + str(w)
    if kind == "ge":                                                      # one bit for each byte, for the instruction sel
        yes = f"x > {(1 << w) - 1}" if how == "u" and sign == "+" else "x >= 0"
        return f"static inline u32 {name}(u32 a, u32 b) {{ u32 r = 0; for (int i = 0; i < {32 // w}; i++) {{ i32 x = ({t})(a >> {w} * i) {sign} ({t})(b >> {w} * i); if ({yes}) r |= {(1 << w // 8) - 1} << {w // 8} * i; }} return r; }}", ()
    lim = (0, (1 << w) - 1) if how == "uq" else (-(1 << w - 1), (1 << w - 1) - 1)
    what = f"x < {lim[0]} ? {lim[0]} : x > {lim[1]} ? {lim[1]} : x" if "q" in how else "x >> 1" if "h" in how else "x"
    return f"static inline u32 {name}(u32 a, u32 b) {{ u32 r = 0; for (int i = 0; i < 32; i += {w}) {{ i32 x = ({t})(a >> i) {sign} ({t})(b >> i); r |= (u32)(u{w})({what}) << i; }} return r; }}", ()


@cache
def helper(name: str) -> tuple | None:
    """(C text, names of the helpers it needs); None: not one of these."""
    if name in TEXT:
        return TEXT[name]
    if found := risc_new.helper(name) or risc_last.helper(name) or mips_vectors.helper(name):
        return found
    if m := _LANE.match(name):
        return _lanes(m[1], int(m[2])), ()
    if m := _OTHER.match(name):
        g = [x for x in m.groups() if x is not None]
        return None if g[0] == "whole" and g[1] not in WHOLE else _more(name, g)
    return None


def helpers(words, done=()) -> list:
    """The C text of all helpers among these words that are not there yet, those that others need first."""
    out, done = [], set(done)

    def add(name):
        if name not in done:
            done.add(name)
            if found := helper(name):
                for other in found[1]:
                    add(other)
                out.append(found[0])
    for name in sorted(words):
        add(name)
    return out
