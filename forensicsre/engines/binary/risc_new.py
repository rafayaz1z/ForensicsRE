"""Newer instructions of ARM processors for the pseudo-C (reva-more-04, gap G68): bfloat16, products of half-size numbers kept long, memory tags, the new whole-number words (smax, ctz ...), counters of
SVE vectors, and half-size numbers of 32-bit ARM. Nothing is run. The words are read in arm64_words.py and neon_half.py.

Analogy: bfloat16 is the first half of a normal number: the same scale, with a coarser ruler. So most helpers just put the missing half (zeros) back and calculate as usual.

Not done (they stay ASM lines): whole SVE and SME vectors, 8-bit floating point, table look-ups (luti), flags made by rmif, setf and cfinv.
"""
from __future__ import annotations

import re

from .pseudo import cut, k, op, rel, sx, zx
from .risc_last import SIGNS, fn, half_one, half_two

_U = "static inline u64"
_FOR = "u64 r = 0; for (int i = 0; i < 64; i += 32) "
_TAG = '__asm__(".arch_extension memtag\\n '

TEXT = {
    # one sum of the dot product: numbers too small count as 0, the last bit says whether something was cut off ("rounded to odd")
    "bf_odd": ("static u32 bf_odd(f64 x, f64 rest) { u64 u = b64(x); if (x != x) return 0x7fc00000; if (rest == rest && rest != 0 && !(u & 1)) u = (rest > 0) == (x > 0) ? u + 1 : u - 1; "
               "u32 sign = u >> 32 & 0x80000000; i32 e = (i32)(u >> 52 & 2047) - 896; if (e <= 0) return sign; if (e > 254) return sign | 0x7f800000; "
               "return sign | (u32)e << 23 | (u32)(u >> 29 & 0x7fffff) | ((u & 0x1fffffff) != 0); }", ()),
    "bf_calm": (f"static inline f64 bf_calm(u32 x) {{ return f32_(x & 0x7f800000 ? x : x & 0x80000000); }}", ()),
    "bf_add": ("static inline u32 bf_add(u32 p, u32 q) { f64 a = bf_calm(p), b = bf_calm(q), s = a + b, t = s - a; return bf_odd(s, (a - (s - t)) + (b - t)); }", ("bf_odd", "bf_calm")),
    "bf_two": ("static inline u32 bf_two(u32 o, u32 p, u32 q) { return bf_add(o, bf_add(bf_odd(bf_calm(p << 16) * bf_calm(q << 16), 0), bf_odd(bf_calm(p & 0xffff0000) * bf_calm(q & 0xffff0000), 0))); }", ("bf_odd", "bf_calm", "bf_add")),
    "bf_dot": (f"{_U} bf_dot(u64 o, u64 p, u64 q) {{ {_FOR}r |= (u64)bf_two(o >> i, p >> i, q >> i) << i; return r; }}    /* bfloat16: o + a * b + c * d */", ("bf_two",)),
    "bf_grid": (f"{_U} bf_grid(u64 o, u64 row, u64 c0, u64 c1) {{ return (u64)bf_two(bf_two(o, row, c0), row >> 32, c0 >> 32) | (u64)bf_two(bf_two(o >> 32, row, c1), row >> 32, c1 >> 32) << 32; }}", ("bf_two",)),
    "bf_fma": (f"{_U} bf_fma(u64 o, u64 p, u64 q, int top) {{ {_FOR}r |= (u64)b32(__builtin_fmaf(f32_((u32)(p >> i + 16 * top) << 16), f32_((u32)(q >> i + 16 * top) << 16), f32_(o >> i))) << i; return r; }}", ()),
    **{f"{n}_calm": (f"{_U} {n}_calm(u64 o, {t} p, {t} q{e}) {{ {_FOR}r |= (u64)calm32(b32(__builtin_fmaf({x}, {y}, f32_(calm32(o >> i))))) << i; return r; }}    /* 32-bit ARM: numbers very close to 0 count as 0 */", ("calm32", *more))
       for n, t, e, x, y, more in (("bf_fma", "u64", ", int top", "f32_(calm32((u32)(p >> i + 16 * top) << 16))", "f32_(calm32((u32)(q >> i + 16 * top) << 16))", ()),
                                   ("half_fma_long", "u32", "", "f32_(half_to32(p >> i / 2 & 0xffff))", "f32_(half_to32(q >> i / 2 & 0xffff))", ("half_to32",)))},
    "bf_of32": ("static inline u32 bf_of32(u32 x) { return (x & 0x7fffffff) > 0x7f800000 ? x >> 16 | 64 : x + 0x7fff + (x >> 16 & 1) >> 16; }    /* the upper half, rounded */", ()),
    "half_fma_long": (f"{_U} half_fma_long(u64 o, u32 p, u32 q) {{ {_FOR}r |= (u64)b32(__builtin_fmaf(f32_(half_to32(p >> i / 2 & 0xffff)), f32_(half_to32(q >> i / 2 & 0xffff)), f32_(o >> i))) << i; return r; }}", ("half_to32",)),
    "half_to_i16n": (f"{_U} half_to_i16n(u64 p, int n) {{ u64 r = 0; for (int i = 0; i < 64; i += 16) {{ f32 a = f32_(half_to32(p >> i & 0xffff)) * (f32)(1u << n); r |= (u64)(u16)(a != a ? 0 : a <= -32768 ? -32768 : a >= 32767 ? 32767 : (i32)a) << i; }} return r; }}", ("half_to32",)),
    "half_to_u16n": (f"{_U} half_to_u16n(u64 p, int n) {{ u64 r = 0; for (int i = 0; i < 64; i += 16) {{ f32 a = f32_(half_to32(p >> i & 0xffff)) * (f32)(1u << n); r |= (u64)(u16)(a != a || a <= 0 ? 0 : a >= 65535 ? 65535 : (i32)a) << i; }} return r; }}", ("half_to32",)),
    "half_from_i16n": (f"{_U} half_from_i16n(u64 p, int n) {{ u64 r = 0; for (int i = 0; i < 64; i += 16) r |= (u64)(u16)half_of32(b32((i16)(p >> i) / (f32)(1u << n))) << i; return r; }}", ("half_of32",)),
    "half_from_u16n": (f"{_U} half_from_u16n(u64 p, int n) {{ u64 r = 0; for (int i = 0; i < 64; i += 16) r |= (u64)(u16)half_of32(b32((u16)(p >> i) / (f32)(1u << n))) << i; return r; }}", ("half_of32",)),
    "sve_bytes": (f'{_U} sve_bytes(void) {{ u64 a; __asm__(".arch_extension sve\\n rdvl %0, #1" : "=r"(a)); return a; }}    /* bytes in one SVE vector: 16 to 256, the processor decides */', ()),
    "sve_count": (f"{_U} sve_count(u32 size, u32 pattern) {{ u64 n = sve_bytes() / size, want = pattern < 9 ? pattern : pattern < 14 ? 16 << pattern - 9 : 0; "
                  "return pattern == 31 ? n : pattern == 30 ? n - n % 3 : pattern == 29 ? n & ~3ull : !pattern ? 1ull << 63 - __builtin_clzll(n) : want <= n ? want : 0; }", ("sve_bytes",)),
    # memory tags: every 16 bytes have a number from 0 to 15, and a pointer must carry the same number in its bits 56 to 59
    "tag_random": (f'{_U} tag_random(u64 at, u64 without) {{ {_TAG}irg %0, %0, %1" : "+r"(at) : "r"(without)); return at; }}    /* a new tag, by chance */', ()),
    "tag_next": (f'{_U} tag_next(u64 at, u64 more, u32 steps) {{ u64 t = at; if (!steps) {_TAG}addg %0, %0, #0, #0" : "+r"(t)); while (steps--) {_TAG}addg %0, %0, #0, #1" : "+r"(t)); '
                 "return (t & 0xfull << 56) | (at + more & ~(0xfull << 56)); }    /* the pointer moved, its tag some steps further */", ()),
    "tag_load": (f'{_U} tag_load(u64 at, u64 pointer) {{ {_TAG}ldg %0, [%1]" : "+r"(pointer) : "r"(at) : "memory"); return pointer; }}', ()),
}
for _n, _what in (("stg", "tag_store"), ("st2g", "tag_store2"), ("stzg", "tag_store_clear"), ("stz2g", "tag_store2_clear")):
    TEXT[_what] = (f'{_U} {_what}(u64 at, u64 pointer) {{ {_TAG}{_n} %0, [%1]" : : "r"(pointer), "r"(at) : "memory"); return 0; }}', ())
for _w in (32, 64):
    for _s in (32, 64):
        for _n, _f in (("z", "trunc"), ("x", "rint")):
            _end = "f" if _w == 32 else ""
            TEXT[f"round_fit{_s}{_n}_{_w}"] = (f"static inline u{_w} round_fit{_s}{_n}_{_w}(u{_w} p) {{ f{_w} x = __builtin_{_f}{_end}(f{_w}_(p)), top = {1 << _s - 1}.0{_end}; return b{_w}(x >= -top && x < top ? x : -top); }}", ())


def helper(name: str) -> tuple | None:
    return TEXT.get(name)


LOW = 0x0000FFFF0000FFFF


def _swapped(a):
    """The two half-size numbers of every pair change places."""
    return op("|", op("&", op(">>", a, k(16, 1), 8), k(LOW, 8), 8), op("<<", op("&", a, k(LOW, 8), 8), k(16, 1), 8), 8)


def complex_half(n: str, old, a, b, turn: int):
    """fcadd and fcmla on four half-size numbers: two complex numbers."""
    if n == "fcadd":
        return fn("half_add", a, op("^", _swapped(b), k(0x0000800000008000 if turn == 90 else 0x8000000080000000, 8), 8))
    one = op("&", op(">>", a, k(16, 1), 8) if turn in (90, 270) else a, k(LOW, 8), 8)
    one = op("|", one, op("<<", one, k(16, 1), 8), 8)
    sign = {0: 0, 90: 0x0000800000008000, 180: 0x8000800080008000, 270: 0x8000000080000000}[turn]
    return fn("half_fma", op("^", one, k(sign, 8), 8) if sign else one, _swapped(b) if turn in (90, 270) else b, old)


def _split(text: str) -> list:
    return [x.strip() for x in re.split(r",(?![^\[{]*[\]}])", text)]


# ------------------------------------------------------------------------------------------------ ARM64
PATTERNS = {"pow2": 0, **{f"vl{n}": n for n in range(1, 9)}, "vl16": 9, "vl32": 10, "vl64": 11, "vl128": 12, "vl256": 13, "mul4": 29, "mul3": 30, "all": 31}
STORE_TAG = {"stg": "tag_store", "st2g": "tag_store2", "stzg": "tag_store_clear", "stz2g": "tag_store2_clear"}


def _number(o) -> int:
    from .risc_vectors import number
    return number(o)


def arm64(arch, step) -> list | None:
    from .arm64 import Place
    from .risc_more import ask
    from .risc_vectors import glass, half, lane, pack, shape, spread
    n, ops = step.name, step.operands
    first = str(ops[0]) if ops else ""
    if n in ("smax", "smin", "umax", "umin") and first[:1] in ("w", "x"):
        a, size = arch.reg(ops[1]), 8 if first[0] == "x" else 4
        b = arch.reg(ops[2]) if str(ops[2])[0] in "wx" else k(_number(ops[2]), size)
        return arch.put(first, ("if", rel(">" if n[1:] == "max" else "<", a, b, n[0] == "s"), a, b, size))
    if n in ("ctz", "cnt", "abs") and first[:1] in ("w", "x"):
        a, size = arch.reg(ops[1]), 8 if first[0] == "x" else 4
        tail = "ll" if size == 8 else ""
        if n == "abs":
            return arch.put(first, ("if", rel("<", a, k(0, size), True), op("-", k(0, size), a, size), a, size))
        if n == "cnt":
            return arch.put(first, zx(("un", f"__builtin_popcount{tail}", a, 4), size))
        return arch.put(first, ("if", rel("==", a, k(0, size)), k(8 * size, size), zx(("un", f"__builtin_ctz{tail}", a, 4), size), size))
    # ---- counters of SVE
    if n in ("rdvl", "addvl", "addpl") and first[:1] in ("x", "s"):
        by = _number(ops[-1])
        step_ = op(">>", fn("sve_bytes"), k(3, 1), 8) if n == "addpl" else fn("sve_bytes")
        r = op("*", step_, k(by, 8), 8)
        return arch.put(first, r if n == "rdvl" else op("+", arch.reg(ops[1]), r, 8))
    if (m := re.fullmatch(r"(cnt|inc|dec)([bhwd])", n)) and first[:1] == "x":
        size, rest = {"b": 1, "h": 2, "w": 4, "d": 8}[m[2]], [str(o) for o in ops[1:]]
        times = int(rest.pop()[5:]) if rest and rest[-1].startswith("mul #") else 1
        which = PATTERNS[rest[0]] if rest and rest[0] in PATTERNS else int(rest[0][1:], 0) if rest else 31
        r = fn("sve_count", k(size, 4), k(which, 4))
        r = op("*", r, k(times, 8), 8) if times > 1 else r
        return arch.put(first, r if m[1] == "cnt" else op("+" if m[1] == "inc" else "-", arch.reg(first), r, 8))
    # ---- memory tags
    if n == "irg":
        return [ask([first] if first != "sp" else ["sp"], "tag_random", [arch.reg(ops[1]), arch.reg(ops[2]) if len(ops) > 2 else k(0, 8)])]
    if n in ("addg", "subg"):
        more = _number(ops[2])
        return [ask([first], "tag_next", [arch.reg(ops[1]), k(more if n == "addg" else -more, 8), k(_number(ops[3]), 4)])]
    if n == "gmi":
        return arch.put(first, op("|", arch.reg(ops[2]), ("op", "<<", k(1, 8), op("&", op(">>", arch.reg(ops[1]), k(56, 1), 8), k(15, 8), 8), 8), 8))
    if n == "subp" and first[:1] == "x":
        a, b = (op(">>s", op("<<", arch.reg(o), k(8, 1), 8), k(8, 1), 8) for o in ops[1:3])
        return arch.put(first, op("-", a, b, 8))
    if n in STORE_TAG or n in ("ldg", "stgp"):
        p = ops[-1]
        if type(p) is not Place:
            return None
        address, moved = arch.place(p)
        if n == "ldg":
            return [ask([first], "tag_load", [address, arch.reg(first)])]
        if n == "stgp":
            return [ask([], "tag_store", [address, address]), ("store", address, arch.reg(ops[0])), ("store", op("+", address, k(8, 8), 8), arch.reg(ops[1]))] + moved
        return [ask([], STORE_TAG[n], [address, arch.reg(first)])] + moved
    # ---- between a whole number and one with a point, both in vector registers and of two sizes
    if len(ops) == 2 and first[0] in "hsd" and str(ops[1])[0] in "hsd" and first[0] != str(ops[1])[0]:
        from .risc_lift import from_int
        from .risc_more import ROUND
        size, real = ({"h": 2, "s": 4, "d": 8}[str(o)[0]] for o in ops)
        if m := re.fullmatch(r"fcvt([nmpaz])([su])", n):
            a = fn("half_to32", zx(cut(half(int(str(ops[1])[1:])), 2), 4), size=4) if real == 2 else arch.real_reg(ops[1])
            real = max(real, 4)
            a = a if m[1] == "z" else ("fl", ROUND[m[1]], a, a, real)
            return arch.put(first, ("un", f"{m[2]}{8 * size}_of{8 * real}", a, size))
        if n in ("scvtf", "ucvtf"):
            a = arch.real_reg(ops[1])
            if size > 2:
                return arch.put(first, from_int(a, size, n[0] == "s"))
            return _set64(int(first[1:]), [zx(cut(fn("half_of64", ("un", "f64_", from_int(a, 8, n[0] == "s"), 8), size=4), 2), 8)])
    # ---- vectors
    if m := re.fullmatch(r"frint(32|64)([zx])", n):
        r, w, halves, _ = shape(first)
        name = f"round_fit{m[1]}{m[2]}_{w}"
        a = shape(str(ops[1]))[0]
        if not halves:
            return arch.put(first, fn(name, arch.real_reg(ops[1]), size=w // 8))
        row = [pack([fn(name, lane(half(a, bool(h)), i, w), size=w // 8) for i in range(64 // w)], w) for h in range(halves)]
        return [("set", f"V{r}", row[0]), ("set", f"V{r}h", row[1] if halves > 1 else k(0, 8))]
    if n in ("fcadd", "fcmla") and ".8h" in first or n in ("fcadd", "fcmla") and ".4h" in first:
        r, _, halves, _ = shape(first)
        a, b, turn = shape(str(ops[1]))[0], str(ops[2]), _number(ops[3])
        if m := re.fullmatch(r"v(\d+)\.h\[(\d)\]", b):
            pair = cut(op(">>", half(int(m[1]), int(m[2]) > 1), k(32 * (int(m[2]) & 1), 1), 8), 4)
            rows = [spread(pair, 32)] * 2
        else:
            rows = [half(shape(b)[0], bool(h)) for h in (0, 1)]
        got = [complex_half(n, half(r, bool(h)), half(a, bool(h)), rows[h], turn) for h in range(halves)]
        return [("set", f"V{r}", got[0]), ("set", f"V{r}h", got[1] if halves > 1 else k(0, 8))]
    if n == "bfcvt" and first[0] == "h":
        return [("set", f"V{first[1:]}", zx(fn("bf_of32", arch.real_reg(ops[1]), size=4), 8)), ("set", f"V{first[1:]}h", k(0, 8))]
    if n in ("bfcvtn", "bfcvtn2") and first[0] == "v":
        r, a = shape(first)[0], shape(str(ops[1]))[0]
        e = pack([cut(fn("bf_of32", lane(half(a, h), i, 32), size=4), 2) for h in (False, True) for i in (0, 1)], 16)
        return [("set", f"V{r}h", e)] if n[-1] == "2" else [("set", f"V{r}", e), ("set", f"V{r}h", k(0, 8))]
    if n in ("bfdot", "bfmmla", "bfmlalb", "bfmlalt") and first[0] == "v" or re.fullmatch(r"fml[as]l2?", n) and first[0] == "v":
        r, _, halves, _ = shape(first)
        a, b = shape(str(ops[1]))[0], str(ops[2])
        x, y = [half(a), half(a, True)], None
        if m := re.fullmatch(r"v(\d+)\.2h\[(\d)\]", b):
            y = [spread(lane(half(int(m[1]), int(m[2]) > 1), int(m[2]) & 1, 32), 32)] * 2
        elif "[" in b:
            y = [spread(glass(b)[0], 16)] * 2
        else:
            y = [half(shape(b)[0]), half(shape(b)[0], True)]
        return _set64(r, products(n, [half(r), half(r, True)], x, y, halves))
    return None


def _set64(r: int, row: list) -> list:
    return [("set", f"V{r}", row[0]), ("set", f"V{r}h", row[1] if len(row) > 1 else k(0, 8))]


def products(n: str, old: list, x: list, y: list, halves: int, calm: str = "") -> list:
    if n == "bfdot":
        return [fn("bf_dot", old[h], x[h], y[h]) for h in range(halves)]
    if n == "bfmmla":
        return [fn("bf_grid", old[h], x[h], *y) for h in range(halves)]
    if n in ("bfmlalb", "bfmlalt"):
        return [fn("bf_fma" + calm, old[h], x[h], y[h], k(int(n[-1] == "t"), 4)) for h in range(halves)]
    row = []                                                              # fmlal and fmlsl: the lower or the upper half of the inputs
    up = n[-1] == "2"
    for h in range(halves):
        at, i = (h * 32 + (halves * 32 if up else 0)) // 64, (h * 32 + (halves * 32 if up else 0)) // 32 % 2
        p, q = (cut(op(">>", v[at], k(32 * i, 1), 8), 4) for v in (x, y))
        row.append(fn("half_fma_long" + calm, old[h], op("^", p, k(0x80008000, 4), 4) if n[3] == "s" else p, q))
    return row


# ------------------------------------------------------------------------------------------------ 32-bit ARM
HALF = {"vadd": "fadd", "vsub": "fsub", "vmul": "fmul", "vdiv": "fdiv", "vabd": "fabd", "vmax": "fmax", "vmin": "fmin", "vmaxnm": "fmaxnm", "vminnm": "fminnm", "vceq": "fcmeq", "vcgt": "fcmgt", "vcge": "fcmge", "vclt": "fcmlt",
        "vcle": "fcmle", "vacge": "facge", "vacgt": "facgt", "vabs": "fabs", "vneg": "fneg", "vsqrt": "fsqrt", "vfma": "fmla", "vfms": "fmls"}


def _minus(a):
    return op("^", a, SIGNS, 8)


def _half32(name: str, kind: str, old, a, b):
    """Four half-size numbers (or one, in the lowest place)."""
    if name in ("vmla", "vmls", "vnmla", "vnmls"):                         # rounded after the product and after the sum
        x = fn("half_mul", a, b)
        if name == "vnmls":
            return fn("half_sub", x, old)
        return fn("half_add", _minus(old) if name == "vnmla" else old, x if name == "vmla" else _minus(x))
    if name in ("vfnma", "vfnms"):
        return fn("half_fma", _minus(a) if name == "vfnma" else a, b, _minus(old))
    if name == "vnmul":
        return _minus(fn("half_mul", a, b))
    if name == "vrecps":
        return fn("half_recps_twice", a, b)
    if m := re.fullmatch(r"vrint([nmpazxr])", name):
        return half_one("frint" + m[1].replace("r", "i"), a)
    if name in HALF:
        return half_two(HALF[name], a, b, old) if b is not None else half_one(HALF[name], a)
    return None


TEXT["half_recps_twice"] = ("static inline u64 half_recps_twice(u64 p, u64 q) { u64 r = 0; for (int i = 0; i < 64; i += 16) { f32 a = f32_(half_to32(p >> i & 0xffff)), b = f32_(half_to32(q >> i & 0xffff)); "
                            "r |= (u64)(u16)half_of32(b32((a == 0 && b - b != 0 && b == b || b == 0 && a - a != 0 && a == a) ? 2 : 2 - f32_(half_to32(half_of32(b32(a * b)) & 0xffff)))) << i; } return r; }", ("half_to32", "half_of32"))


def arm32(arch, step) -> list | None:
    name, _, kind = step.name.partition(".")
    ops, names = step.operands, [str(o) for o in step.operands]
    if "f16" not in kind and not (kind == "16" and name in ("vldr", "vstr")):
        return None
    from .risc_lift import load
    from .risc_lift import from_int
    from .risc_vectors import even, lane, odd, pack, spread
    first = names[0]

    def row(o: str) -> list:
        m = re.fullmatch(r"([dqs])(\d+)(?:\[(\d+)\])?", o)
        if not m:
            raise ValueError(o)
        if m[1] == "s":
            x = arch.real_reg(f"s{m[2]}")
            return [spread(cut(op(">>", x, k(16 * int(m[3]), 1), 4), 2), 16) if m[3] else zx(x, 8)]
        got = [arch.real_reg(f"d{i}") for i in ([int(m[2])] if m[1] == "d" else [2 * int(m[2]), 2 * int(m[2]) + 1])]
        return [spread(lane(got[0], int(m[3]), 16), 16)] * 2 if m[3] else got

    def put(got: list) -> list:
        if first[0] == "s":
            return arch.put(first, zx(cut(got[0], 2), 4))
        at = int(first[1:])
        return [x for i, e in enumerate(got) for x in arch.put(f"d{2 * at + i if first[0] == 'q' else at}", e)]
    if kind == "16":
        address, moved = arch.place(ops[1], step)
        return (arch.put(first, zx(load(address, 2), 4)) if name == "vldr" else [("store", address, cut(arch.real_reg(first), 2))]) + moved
    # ---- bfloat16
    if name in ("vcvtb", "vcvtt") and kind == "bf16.f32":
        r, old = op("&", fn("bf_of32", arch.real_reg(names[1]), size=4), k(0xFFFF, 4), 4), arch.real_reg(first)
        return arch.put(first, op("|", op("<<", r, k(16, 1), 4), op("&", old, k(0xFFFF, 4), 4), 4) if name[-1] == "t" else op("|", op("&", old, k(0xFFFF0000, 4), 4), r, 4))
    if name == "vcvt" and kind == "bf16.f32":
        return put([pack([cut(fn("bf_of32", fn("calm32", lane(x, i, 32), size=4), size=4), 2) for x in row(names[1]) for i in (0, 1)], 16)])
    plain = {"vdot": "bfdot", "vmmla": "bfmmla", "vfmab": "bfmlalb", "vfmat": "bfmlalt", "vfmal": "fmlal", "vfmsl": "fmlsl"}.get(name)
    if plain:
        old, x, b = row(first), row(names[1]), names[2]
        halves = len(old)
        if plain == "bfdot" and "[" in b:
            m = re.fullmatch(r"d(\d+)\[(\d)\]", b)
            y = [spread(lane(arch.real_reg(f"d{m[1]}"), int(m[2]), 32), 32)] * 2
        else:
            y = row(b)
        return put(products(plain, old, x * 2 if len(x) == 1 else x, y * 2 if len(y) == 1 else y, halves, "_calm"))
    if "bf16" in kind:
        return None
    # ---- one number
    if name == "vmovx":
        return arch.put(first, op(">>", arch.real_reg(names[1]), k(16, 1), 4))
    if name == "vins":
        return arch.put(first, op("|", op("&", arch.real_reg(first), k(0xFFFF, 4), 4), op("<<", arch.real_reg(names[1]), k(16, 1), 4), 4))
    if first[0] not in "sdq" or first == "sp" or first == "sl":
        return arch.put(first, zx(cut(arch.real_reg(names[1]), 2), 4)) if name == "vmov" else None
    if name == "vmov" and first[0] == "s":
        if names[1][0] == "#":
            from .neon import _float
            import struct
            return arch.put(first, k(int.from_bytes(struct.pack("<e", _float(int(names[1][1:]))), "little"), 4))
        return arch.put(first, zx(cut(arch.reg(names[1]), 2), 4))

    def wide(o: str):
        return fn("half_to32", zx(cut(arch.real_reg(o), 2), 4), size=4)
    if name in ("vcmp", "vcmpe"):
        return [("fcmp", 4, wide(first), k(0, 4) if names[1] == "#0.0" else wide(names[1]))]
    if name[:4] == "vsel":
        return arch.put(first, ("if", ("cond", name[4:]), zx(cut(arch.real_reg(names[1]), 2), 4), zx(cut(arch.real_reg(names[2]), 2), 4), 4))
    if name[:4] == "vcvt" and name[4:] in ("", "a", "n", "p", "m", "r"):
        to, _, frm = kind.partition(".")
        by = _number(ops[2]) if len(ops) > 2 else 0
        if to[1:] == "16" and frm[1:] == "16":                               # four numbers of 16 bits, or one with a fixed point
            a = row(names[1])
            if to[0] == "f":
                got = [fn(f"half_from_{'i' if frm[0] == 's' else 'u'}16n", x, k(by, 4)) for x in a]
            else:
                a = [fn(f"half_round{name[4]}", x, k(0, 8)) if name[4:] else x for x in a]
                got = [fn(f"half_to_{'i' if to[0] == 's' else 'u'}16n", x, k(by, 4)) for x in a]
            if first[0] == "s" and to[0] == "s":
                return arch.put(first, sx(cut(got[0], 2), 4))
            return put(got)
        if first[0] != "s" or by:
            return None
        if to == "f16":
            return put([zx(fn("half_of64", ("un", "f64_", from_int(arch.real_reg(names[1]), 8, frm[0] == "s"), 8), size=4), 8)])
        x = row(names[1])[0]
        x = fn(f"half_round{name[4].replace('r', 'i')}", x, k(0, 8)) if name[4:] else x
        return arch.put(first, ("un", f"{to[0]}32_of32", fn("half_to32", zx(cut(x, 2), 4), size=4), 4))
    # ---- the same work on one number or on a row
    if name in ("vcadd", "vcmla"):
        a, b, turn = row(names[1]), names[2], _number(ops[3])
        if m := re.fullmatch(r"d(\d+)\[(\d)\]", b):
            y = [spread(lane(arch.real_reg(f"d{m[1]}"), int(m[2]), 32), 32)] * 2
        else:
            y = row(b)
        return put([complex_half("f" + name[1:], o, p, q, turn) for o, p, q in zip(row(first), a, y)])
    if name in ("vpadd", "vpmax", "vpmin"):
        p, q = row(names[1])[0], row(names[2])[0]
        return put([half_two({"vpadd": "fadd", "vpmax": "fmax", "vpmin": "fmin"}[name], even(p, q, 16), odd(p, q, 16), None)])
    old, a = row(first), row(names[1])
    if len(names) == 3 and names[2] in ("#0", "#0.0"):
        b = [k(0, 8)] * 2
    else:
        b = row(names[2]) if len(names) > 2 else None
    got = [_half32(name, kind, old[i], a[i], b[i] if b else None) for i in range(len(old))]
    return None if None in got else put(got)
