"""Floating point and vector instructions (SSE, common AVX) for the pseudo-C of x86-64 code (re-29, gap G68). Nothing is run.

Analogy: a vector register is a tray with several glasses. Here every tray is written as two (or four) halves of 64 bits, xmm0 and xmm0h, and each
instruction says what happens to the glasses. A number with a point is kept as its bits; b64(...) and f64_(...) change between bits and number.

Only common forms are known. Everything else stays an ASM line, and what it writes is marked as unknown (AFTER).
"""
from __future__ import annotations

import re
import struct

from . import pseudo_more, vector_helpers, vectors_more, wide
from .disasm import Imm, Mem

PARTS = ("", "h", *(f"_{i}" for i in range(2, 8)))
COUNT = {"m": 1, "x": 2, "y": 4, "z": 8}                                   # parts of 64 bits; m: the older registers mm0 to mm7
REGISTER = re.compile(r"([xyz]?)mm(\d+)$")
MATH = dict.fromkeys("sqrt fabs floor ceil sin cos tan exp log log10 log2 round trunc atan asin acos sinh cosh tanh cbrt exp2 rint nearbyint expm1 log1p".split(), 1)
MATH.update(dict.fromkeys("pow fmod atan2 hypot fmax fmin copysign remainder".split(), 2))
MATH.update({n + "f": c for n, c in list(MATH.items())})
ARITHMETIC = {"add": "+", "sub": "-", "mul": "*", "div": "/", "min": "min", "max": "max"}
COMPARE = {"eq": ("==", 0, 0), "lt": (">", 1, 0), "le": (">=", 1, 0), "unord": ("?", 0, 0), "neq": ("==", 0, 1), "nlt": (">", 1, 1), "nle": (">=", 1, 1), "ord": ("?", 0, 1),
           "gt": (">", 0, 0), "ge": (">=", 0, 0), "ngt": (">", 0, 1), "nge": (">=", 0, 1)}             # sign, operands turned round, opposite
LANES = [(f"{n}{w}", f"{t}{w}", e) for w in (8, 16, 32, 64) for n, t, e in (
    ("add", "u", "a[i] + b[i]"), ("sub", "u", "a[i] - b[i]"), ("eq", "u", "-(a[i] == b[i])"), ("gt", "i", "-(a[i] > b[i])"), ("gtu", "u", "-(a[i] > b[i])"), ("maxs", "i", "a[i] > b[i] ? a[i] : b[i]"),
    ("mins", "i", "a[i] < b[i] ? a[i] : b[i]"), ("subto0", "u", "a[i] > b[i] ? a[i] - b[i] : 0"), ("maxu", "u", "a[i] > b[i] ? a[i] : b[i]"), ("minu", "u", "a[i] < b[i] ? a[i] : b[i]"),
    ("shl", "u", "a[i] << q"), ("shr", "u", "a[i] >> q"), ("sar", "i", "a[i] >> q"))]
LANES += [("mul16", "u16", "(u32)a[i] * b[i]"), ("mul32", "u32", "a[i] * b[i]"), ("addf", "f32", "a[i] + b[i]"), ("subf", "f32", "a[i] - b[i]"), ("mulf", "f32", "a[i] * b[i]"),
          ("divf", "f32", "a[i] / b[i]"), ("maxf", "f32", "a[i] > b[i] ? a[i] : b[i]"), ("minf", "f32", "a[i] < b[i] ? a[i] : b[i]")]
HEAD = ["/* numbers with a point: f64 and f32 values are kept as their bits; a function that gives a float gives it in the lower half of an f64.",
        "   xmm0 and xmm0h: the lower and upper 64 bits of a vector register; add32(a, b) and the like work on every 32-bit part by itself */",
        "typedef double f64; typedef float f32;",
        "static inline u64 b64(f64 a) { u64 r; __builtin_memcpy(&r, &a, 8); return r; }  static inline f64 f64_(u64 a) { f64 r; __builtin_memcpy(&r, &a, 8); return r; }",
        "static inline u32 b32(f32 a) { u32 r; __builtin_memcpy(&r, &a, 4); return r; }  static inline f32 f32_(u32 a) { f32 r; __builtin_memcpy(&r, &a, 4); return r; }",
        "static inline u64 int64(f64 a) { return a >= -0x1p63 && a < 0x1p63 ? (u64)(i64)a : 1ull << 63; }  static inline u32 int32(f64 a) { return a > -2147483649.0 && a < 2147483648.0 ? (u32)(i32)a : 1u << 31; }",
        "#define SMALLER(a, b) ((a) < (b) ? (a) : (b))",
        "#define LARGER(a, b) ((a) > (b) ? (a) : (b))",
        "#define EACH(NAME, T, WHAT) static inline u64 NAME(u64 p, u64 q) { T a[8 / sizeof(T)], b[8 / sizeof(T)]; __builtin_memcpy(a, &p, 8); __builtin_memcpy(b, &q, 8); "
        "for (u32 i = 0; i < 8 / sizeof(T); i++) a[i] = WHAT; __builtin_memcpy(&p, a, 8); return p; }"]
MORE = {  # name of a helper: its text
    "floats": "static inline u64 floats(u64 p, u64 q) { return b32((f32)(i32)p) | (u64)b32((f32)(i32)(p >> 32)) << 32; }",
    "ints": "static inline u64 ints(u64 p, u64 q) { return int32(f32_(p)) | (u64)int32(f32_(p >> 32)) << 32; }",
    "tops8": "static inline u64 tops8(u64 p, u64 q) { u64 r = 0; for (int i = 0; i < 8; i++) r |= (p >> (8 * i + 7) & 1) << i; return r; }",
    **{f"mix{n}{w}": f"static inline u64 mix{n}{w}(u64 p, u64 q) {{ u{w} a[{64 // w}], b[{64 // w}], r[{64 // w}]; __builtin_memcpy(a, &p, 8); __builtin_memcpy(b, &q, 8); "
                     f"for (int i = 0; i < {32 // w}; i++) {{ r[2 * i] = a[i + {at}]; r[2 * i + 1] = b[i + {at}]; }} __builtin_memcpy(&p, r, 8); return p; }}"
       for w in (8, 16) for n, at in (("lo", 0), ("hi", 32 // w))},
    **{f"pack{s}{w}": f"static inline u64 pack{s}{w}(u64 p, u64 q) {{ i{w} a[{128 // w}]; u{w // 2} r[{128 // w}]; __builtin_memcpy(a, &p, 8); __builtin_memcpy(a + {64 // w}, &q, 8); "
                     f"for (int i = 0; i < {128 // w}; i++) r[i] = a[i] < {low} ? {low} : a[i] > {high} ? {high} : a[i]; __builtin_memcpy(&p, r, 8); return p; }}"
       for w in (16, 32) for s, low, high in (("u", 0, (1 << w // 2) - 1), ("s", -(1 << w // 2 - 1), (1 << w // 2 - 1) - 1))},
    **{f"tops{w}": f"static inline u64 tops{w}(u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < {64 // w}; i++) r |= (p >> ({w} * i + {w - 1}) & 1) << i; return r; }}" for w in (16, 32, 64)},
    **{f"spread{w}": f"static inline u64 spread{w}(u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < {64 // w}; i++) r |= (p >> i & 1) * {(1 << w) - 1:#x}ull << {w} * i; return r; }}" for w in (8, 16, 32, 64)},
    **{f"less{w}": f"static inline u64 less{w}(u64 p, u64 q) {{ u64 r = 0; for (int i = 0; i < {64 // w}; i++) r |= (p >> {w} * i & {(1 << w // 2) - 1:#x}) << {w // 2} * i | (q >> {w} * i & {(1 << w // 2) - 1:#x}) << ({w // 2} * i + 32); return r; }}" for w in (16, 32)}}


USED = {"b64", "f64_", "b32", "f32_", "int64", "int32", "f64", "f32", *MORE, *(n for n, _, _ in LANES)}


def head(body: str) -> list:
    """The helpers that this text uses."""
    words = set(re.findall(r"\w+", body))
    more = vector_helpers.helpers(words)
    whole = pseudo_more.helpers(words)
    if not words & USED and not more and "xmm" not in body:
        return whole
    words |= {"add32"} if "madd16" in words or "dot8" in words else set()
    return HEAD + [f"EACH({n}, {t}, {e})" for n, t, e in LANES if n in words] + [t for n, t in MORE.items() if n in words] + whole + more


def is_vector(o) -> bool:
    return type(o) is str and REGISTER.match(o) is not None


def part_name(reg: str, i: int) -> str:
    """The name of one part of 64 bits of a register."""
    return f"{reg[0]}mm{REGISTER.match(reg)[2]}" if reg[0] == "m" else f"xmm{REGISTER.match(reg)[2]}{PARTS[i]}"


# --- text of numbers with a point: ("fl", sign, a, b, size) ("fma", a, b, c, size) ("int>", a, size) ("flt>", a, size) are bits of a float,
# ("trunc", a, size) is a whole number, ("fn", name, a, b, size) works on the parts of 64 bits, ("frel", sign, a, b, size) is a condition
FLOATS = ("fl", "fl2", "fma", "int>", "flt>", "narrow")


def literal(value: int, size: int) -> str | None:
    x = struct.unpack("<d" if size == 8 else "<f", value.to_bytes(size, "little"))[0]
    if x - x != 0 or x and not 1e-30 < abs(x) < 1e30:
        return None
    if size == 8:
        return repr(x)
    short = next(s for s in (f"{x:.{n}g}" for n in range(1, 12)) if struct.pack("<f", float(s)) == struct.pack("<f", x))
    return short + ("f" if "." in short or "e" in short else ".0f")


def number(e, text) -> str:
    """The C text of the bits e as f64 or f32."""
    kind, size = e[0], e[-1]
    if size == 10:
        return text(e)
    if kind == "narrow":
        return f"(f{8 * size}){number(e[1], text)}"
    if kind == "fl":
        sign, a, b = e[1], number(e[2], text), number(e[3], text)
        if sign in ("min", "max"):
            return f"{'SMALLER' if sign == 'min' else 'LARGER'}({a}, {b})"
        return f"({a} {sign} {b})" if len(sign) == 1 else f"{sign}{'f' if size == 4 else ''}({a})"
    if kind == "fl2":
        return f"{e[1]}{'f' if size == 4 else ''}({number(e[2], text)}, {number(e[3], text)})"
    if kind == "fma":
        return f"fma{'f' if size == 4 else ''}({number(e[1], text)}, {number(e[2], text)}, {number(e[3], text)})"
    if kind == "int>":
        return f"(f{8 * size})(i{8 * e[1][-1]}){text(e[1])}"
    if kind == "flt>":
        return f"(f{8 * size}){number(e[1], text)}"
    if kind == "k":
        shown = literal(e[1], size)
        if shown:
            return f"({shown})" if shown[0] == "-" else shown
    if kind == "load":
        return f"*(f{8 * size} *){text(e[1])}"
    if kind == "op" and e[3][0] == "k":
        top = 1 << 8 * size - 1
        if e[1] == "^" and e[3][1] == top:
            return f"-{number(e[2], text)}"
        if e[1] == "&" and e[3][1] == top - 1:
            return f"__builtin_fabs{'f' if size == 4 else ''}({number(e[2], text)})"
    return f"f{8 * size}_({text(e)})"


def show(e, text) -> str:
    """C text of one of the kinds above, as bits or as a condition."""
    kind, size = e[0], e[-1]
    if kind in FLOATS:
        return f"b{8 * size}({number(e, text)})"
    if kind == "trunc":
        return f"int{8 * size}({number(e[1], text)})"
    if kind == "fn":
        return f"{e[1]}({', '.join(text(x) for x in e[2:-1])})"
    a, b = number(e[2], text), number(e[3], text)
    if e[1] == "<>":
        return f"({a} < {b} || {a} > {b})"
    return f"__builtin_isunordered({a}, {b})" if e[1] == "?" else f"({a} {e[1]} {b})"


class Vectors(wide.Wide, vectors_more.More):
    """The part of pseudo.Function for vector registers; uses its tables env, out, flags."""
    COUNT, is_vector, trays = COUNT, staticmethod(is_vector), 4

    def half(self, reg: str, i: int):
        name = part_name(reg, i)
        return self.env.setdefault(name, ("v", name, 8))

    def halves(self, o, count: int) -> list:
        """The 64-bit parts of a register or of a place in memory."""
        if is_vector(o):
            return [self.half(o, i) for i in range(count)]
        if type(o) is Mem and ("{1to" in o.extra or "BCST" in o.extra) and o.size in (4, 8):           # one value for all places
            e = self.low(Mem(o.size, o.base, o.index, o.scale, o.disp, o.seg, o.target, o.wide, o.shown), o.size)
            return [self.temp(self.join(e, e) if o.size == 4 else e)] * count if e[0] != "k" else [self.k(e[1] * (0x100000001 if o.size == 4 else 1), 8)] * count
        if type(o) is not Mem or o.size not in (8 * count, 0):
            raise self.Plain
        fixed = self._fixed(o, 8 * count)
        if fixed is not None:
            return [self.k(fixed >> 64 * i & (1 << 64) - 1, 8) for i in range(count)]
        at = self.address(o)
        return [self.temp(("load", self.op("+", at, self.k(8 * i, self.w), self.w), 8)) for i in range(count)]

    def _fixed(self, o, size: int) -> int | None:
        """A constant from a part of the file that the program can not change."""
        if o.base not in ("rip", "eip") or o.index or not self.program.constant:
            return None
        return self.program.constant(o.target, size)

    def low(self, o, size: int):
        """The lowest float of an operand."""
        if is_vector(o):
            return self.cut(self.half(o, 0), size)
        if type(o) is Mem:
            fixed = self._fixed(o, size)
            return self.k(fixed, size) if fixed is not None else self.read(o)
        return self.read(o)

    def fill(self, reg: str, values: list, vex: bool):
        values = values[:1] if reg[0] == "m" else values + ([self.k(0, 8)] * (self.trays - len(values)) if vex else [])
        for i, e in enumerate(values):
            name = part_name(reg, i)
            self.env[name] = self.small(e)
            self.fresh.add(name)

    def put_low(self, reg: str, e, above: str, vex: bool):
        """A single float goes to the lowest place, the rest comes from another register."""
        size = self.size_of(e)
        low = e if size == 8 else ("ins", self.half(above, 0), e, 8)
        self.fill(reg, [low, self.half(above, 1)], vex)

    def lose(self, reg: str):
        """What an unknown instruction left in a vector register."""
        for i in range(COUNT[reg[0]]):
            name = part_name(reg, i)
            self.env[name] = self.temp(("after", name, 8))
            self.fresh.add(name)

    def pieces(self, row: list, size: int) -> list:
        return [self.cut(self.op(">>", h, self.k(8 * size * j, 1), 8) if j else h, size) for h in row for j in range(8 // size)]

    def join(self, a, b):
        """Two 32-bit parts as 64 bits."""
        if a[0] == "cut" and b[0] == "cut" and b[1] == ("op", ">>", a[1], self.k(32, 1), 8):
            return a[1]
        return self.op("|", self.zx(a, 8), self.op("<<", self.zx(b, 8), self.k(32, 1), 8), 8)

    def vector(self, word: str, ops) -> bool:
        return self.wide(word, ops) if self.trays == 8 else self.tray(word, ops)

    def tray(self, word: str, ops) -> bool:
        """Rebuilds one instruction. False: it is not a vector instruction; Plain is raised when it is an unknown one."""
        word = word.removeprefix("{vex} ")
        vex = word[0] == "v" and word not in ("verr", "verw")
        if not any(map(is_vector, ops)) and not word.lstrip("v").startswith(("cvttsd2", "cvttss2", "cvtsd2si", "cvtss2si")):
            if word == "vzeroall":
                for i in range(16 if self.w == 8 else 8):
                    self.fill(f"xmm{i}", [self.k(0, 8)] * 2, True)
            return word in ("vzeroupper", "vzeroall")
        name = word[1:] if vex else word
        k, op, cut, zx = self.k, self.op, self.cut, self.zx
        first = ops[0]
        wide = [o for o in ops if is_vector(o)]
        rows = COUNT[first[0]] if is_vector(first) else 2
        count = max((COUNT[o[0]] for o in wide), default=2)
        imm = ops[-1].value & 255 if type(ops[-1]) is Imm else None
        args = [o for o in ops if type(o) is not Imm]
        a, b = (args[0], args[1]) if len(args) == 2 else (args[1], args[2]) if len(args) == 3 else (args[0], args[0])
        size = {"d": 8, "s": 4}.get(name[-1], 8)
        if count == 1 and self.narrow_tray(name, args, imm):
            return True

        # --- moves
        if name in ("movaps", "movapd", "movups", "movupd", "movdqa", "movdqu", "lddqu", "movntdq", "movntps"):
            values = self.halves(args[1], count)
            if is_vector(first):
                self.fill(first, values, vex)
            else:
                at = self.address(first)
                for i, e in enumerate(values):
                    self.out.append(["store", op("+", at, k(8 * i, self.w), self.w), e])
        elif name in ("movsd", "movss"):
            if not is_vector(first):
                self.write(first, self.low(args[1], size))
            elif len(args) == 3 or is_vector(args[1]):
                self.put_low(first, self.low(args[-1], size), args[1] if len(args) == 3 else first, vex)
            else:
                self.fill(first, [zx(self.low(args[1], size), 8), k(0, 8)], vex)
        elif name in ("movd", "movq"):
            if is_vector(first):
                e = self.half(args[1], 0) if is_vector(args[1]) else self.low(args[1], self._size(args[1]))
                self.fill(first, [zx(e, 8), k(0, 8)], vex)
            else:
                self.write(first, cut(self.half(args[1], 0), 4 if name == "movd" and self._size(first) == 4 else 8))
        elif name in ("movhps", "movhpd", "movlps", "movlpd"):
            upper = name[3] == "h"
            if not is_vector(first):
                self.write(first, self.half(args[1], upper))
            else:
                e = self.read(args[-1])
                self.fill(first, [self.half(a, 0), e] if upper else [e, self.half(a, 1)], vex)
        elif name in ("movhlps", "movlhps"):
            self.fill(first, [self.half(b, 1), self.half(a, 1)] if name == "movhlps" else [self.half(a, 0), self.half(b, 0)], vex)
        elif name == "movddup" and count == 2:
            e = self.low(args[1], 8)
            self.fill(first, [e, e], vex)
        elif name in ("pbroadcastd", "pbroadcastq", "broadcastss", "broadcastsd", "pbroadcastb", "pbroadcastw"):
            n = {"b": 1, "w": 2, "d": 8 if name == "broadcastsd" else 4, "q": 8, "s": 4}[name[-1]]
            e = cut(self.low(args[1], n), n)
            full = e if n == 8 else op("*", zx(e, 8), k({4: 0x100000001, 2: 0x1000100010001, 1: 0x101010101010101}[n], 8), 8)
            self.fill(first, [full] * rows, vex)
        elif name in ("extracti128", "extractf128") and is_vector(first):
            self.fill(first, [self.half(args[1], i + 2 * (imm & 1)) for i in (0, 1)], vex)
        elif name in ("inserti128", "insertf128"):
            row, new = self.halves(a, 4), self.halves(b, 2)
            self.fill(first, [*new, *row[2:]] if not imm & 1 else [*row[:2], *new], vex)
        # --- whole bits
        elif name in ("pxor", "xorps", "xorpd", "pand", "andps", "andpd", "por", "orps", "orpd", "pandn", "andnps", "andnpd"):
            if "xor" in name and a == b:
                self.fill(first, [k(0, 8)] * count, vex)
                return True
            x, y = self.halves(a, count), self.halves(b, count)
            sign = "^" if "xor" in name else "|" if "or" in name else "&"
            self.fill(first, [op(sign, ("un", "~", p, 8) if "andn" in name else p, q, 8) for p, q in zip(x, y)], vex)
        # --- one float
        elif re.fullmatch(r"(add|sub|mul|div|min|max)s[sd]", name):
            self.put_low(first, ("fl", ARITHMETIC[name[:3]], self.low(a, size), self.low(b, size), size), a, vex)
        elif name in ("sqrtss", "sqrtsd"):
            self.put_low(first, ("fl", "sqrt", self.low(args[-1], size), k(0, size), size), a if len(args) == 3 else first, vex)
        elif name in ("roundss", "roundsd") and imm & 7 in (1, 2, 3):
            self.put_low(first, ("fl", {1: "floor", 2: "ceil", 3: "trunc"}[imm & 7], self.low(args[-1], size), k(0, size), size), a if len(args) == 3 else first, vex)
        elif name in ("cvtsi2sd", "cvtsi2ss"):
            self.put_low(first, ("int>", self.read(args[-1]), size), a if len(args) == 3 else first, vex)
        elif name in ("cvtss2sd", "cvtsd2ss"):
            self.put_low(first, ("flt>", self.low(args[-1], 12 - size), size), a if len(args) == 3 else first, vex)
        elif name in ("cvttsd2si", "cvttss2si"):
            self.put(first, ("trunc", self.low(args[1], 8 if name == "cvttsd2si" else 4), self._size(first)))
        elif name in ("ucomisd", "comisd", "ucomiss", "comiss"):
            self.flags = "float", size, self.small(self.low(args[0], size)), self.small(self.low(args[1], size))
        elif m := re.fullmatch(r"cmp([a-z]+?(?:_[ou][qs])?)s([sd])", name):
            c = self._compared(m[1], self.low(a, size), self.low(b, size), size)
            self.put_low(first, ("if", c, k(-1, size), k(0, size), size), a, vex)
        elif m := re.fullmatch(r"f(n?)m(add|sub)(132|213|231)([sp])([sd])", name):
            rows = [args[0], args[1], args[2]]
            x, y, z = {"132": (0, 2, 1), "213": (1, 0, 2), "231": (1, 2, 0)}[m[3]]
            top = k(1 << 8 * size - 1, size)

            def fused(p, q, r):
                return "fma", op("^", p, top, size) if m[1] else p, q, op("^", r, top, size) if m[2] == "sub" else r, size
            if m[4] == "s":
                self.put_low(first, fused(*(self.low(rows[i], size) for i in (x, y, z))), first, vex)
            else:
                three = [self.halves(rows[i], count) for i in (x, y, z)]
                if size == 8:
                    self.fill(first, [fused(*t) for t in zip(*three)], vex)
                else:
                    flat = [fused(*t) for t in zip(*(self.pieces(r, 4) for r in three))]
                    self.fill(first, [self.join(flat[i], flat[i + 1]) for i in range(0, len(flat), 2)], vex)
        # --- several floats
        elif re.fullmatch(r"(add|sub|mul|div|min|max)p[sd]", name):
            x, y = self.halves(a, count), self.halves(b, count)
            self.fill(first, [("fl", ARITHMETIC[name[:3]], p, q, 8) if size == 8 else ("fn", name[:3] + "f", p, q, 8) for p, q in zip(x, y)], vex)
        elif name == "sqrtpd":
            self.fill(first, [("fl", "sqrt", p, k(0, 8), 8) for p in self.halves(args[1], count)], vex)
        elif name in ("cvtdq2ps", "cvttps2dq"):
            self.fill(first, [("fn", "floats" if name == "cvtdq2ps" else "ints", p, k(0, 8), 8) for p in self.halves(args[1], count)], vex)
        elif name in ("cvtdq2pd", "cvtps2pd"):
            n = rows
            row = self.pieces(self.halves(args[1], n // 2) if is_vector(args[1]) or n > 2 else [self.read(args[1])], 4)
            self.fill(first, [("int>" if name == "cvtdq2pd" else "flt>", p, 8) for p in row], vex)
        elif name in ("cvtpd2ps", "cvttpd2dq"):
            x = [("flt>" if name == "cvtpd2ps" else "trunc", p, 4) for p in self.halves(args[1], count if is_vector(args[1]) else args[1].size // 8)]
            x = [self.join(*pair) for pair in zip(x[::2], x[1::2])]
            self.fill(first, x if len(x) > 1 else [*x, k(0, 8)], vex)
        # --- several whole numbers
        elif m := re.fullmatch(r"p(add|sub)([bwdq])", name):
            x, y, n = self.halves(a, count), self.halves(b, count), {"b": 8, "w": 16, "d": 32, "q": 64}[m[2]]
            self.fill(first, [op("+" if m[1] == "add" else "-", p, q, 8) if n == 64 else ("fn", f"{m[1]}{n}", p, q, 8) for p, q in zip(x, y)], vex)
        elif m := re.fullmatch(r"p(cmpeq|cmpgt|maxs|mins|maxu|minu|mull)([bwd])|p(cmpeq|cmpgt)q", name):
            n, how = {"b": 8, "w": 16, "d": 32, None: 64}[m[2]], (m[1] or m[3]).replace("cmp", "").replace("mull", "mul")
            if how == "eq" and a == b:
                self.fill(first, [k(-1, 8)] * count, vex)
                return True
            self.fill(first, [("fn", f"{how}{n}", p, q, 8) for p, q in zip(self.halves(a, count), self.halves(b, count))], vex)
        elif m := re.fullmatch(r"psubus([bw])", name):
            self.fill(first, [("fn", f"subto0{8 if m[1] == 'b' else 16}", p, q, 8) for p, q in zip(self.halves(a, count), self.halves(b, count))], vex)
        elif m := re.fullmatch(r"pack([us])s(wb|dw)", name):
            x, y, how = self.halves(a, count), self.halves(b, count), f"pack{m[1]}{16 if m[2] == 'wb' else 32}"
            self.fill(first, [("fn", how, *row[i:i + 2], 8) for i in range(0, count, 2) for row in (x, y)], vex)
        elif name in ("pblendvb", "blendvps", "blendvpd") and len(args) == 4:
            n = {"b": 8, "s": 32, "d": 64}[name[-1]]
            out = []
            for p, q, c in zip(*(self.halves(o, count) for o in args[1:])):
                m = self.temp(("fn", f"sar{n}", c, k(n - 1, 8), 8))
                out.append(op("|", op("&", p, ("un", "~", m, 8), 8), op("&", q, m, 8), 8))
            self.fill(first, out, vex)
        elif name == "permilpd" and imm is not None:
            x = self.halves(args[1], count)
            self.fill(first, [x[i - i % 2 + (imm >> i & 1)] for i in range(count)], vex)
        elif name in ("pblendw", "pblendd", "blendps", "blendpd") and imm is not None:
            n, out = {"w": 2, "d": 4, "s": 4}[name[-1]] if name != "blendpd" else 8, []
            for i, (p, q) in enumerate(zip(self.halves(a, count), self.halves(b, count))):
                at = i % 2 * 4 if n == 2 else i * (8 // n)
                full = sum((1 << 8 * n) - 1 << 8 * n * j for j in range(8 // n) if imm >> at + j & 1)
                out.append(op("|", op("&", p, k(~full, 8), 8), op("&", q, k(full, 8), 8), 8) if full not in (0, (1 << 64) - 1) else q if full else p)
            self.fill(first, out, vex)
        elif name == "pmuludq":
            self.fill(first, [op("*", zx(cut(p, 4), 8), zx(cut(q, 4), 8), 8) for p, q in zip(self.halves(a, count), self.halves(b, count))], vex)
        elif (m := re.fullmatch(r"ps(ll|rl|ra)([wdq])", name)) and imm is not None:
            n, x = {"w": 16, "d": 32, "q": 64}[m[2]], self.halves(a if len(args) == 1 else args[1], count)
            if imm >= n:
                x, imm = ([k(0, 8)] * count, 0) if m[1] != "ra" else (x, n - 1)
            sign, how = {"ll": ("<<", "shl"), "rl": (">>", "shr"), "ra": ("", "sar")}[m[1]]
            self.fill(first, [op(sign, p, k(imm, 1), 8) if n == 64 and sign else ("fn", f"{how}{n}", p, k(imm, 8), 8) for p in x], vex)
        elif name in ("psrldq", "pslldq"):
            x, out, n = self.halves(a if len(args) == 1 else args[1], count), [], 8 * min(imm, 16)
            for low, high in zip(x[::2], x[1::2]):
                if name == "pslldq":
                    low, high = high, low
                into, away = (">>", "<<") if name == "psrldq" else ("<<", ">>")
                if n >= 64:
                    pair = [op(into, high, k(n - 64, 1), 8) if n < 128 else k(0, 8), k(0, 8)]
                else:
                    pair = [op("|", op(into, low, k(n, 1), 8), op(away, high, k(64 - n, 1), 8), 8) if n else low, op(into, high, k(n, 1), 8)]
                out += pair if name == "psrldq" else pair[::-1]
            self.fill(first, out, vex)
        elif name == "palignr":
            x, y, out = self.halves(b, count), self.halves(a, count), []
            for i in range(0, count, 2):
                row = [*x[i:i + 2], *y[i:i + 2], k(0, 8), k(0, 8), k(0, 8)]
                at, n = min(imm, 32) // 8, 8 * (min(imm, 32) % 8)
                out += [op("|", op(">>", row[j], k(n, 1), 8), op("<<", row[j + 1], k(64 - n, 1), 8), 8) if n else row[j] for j in (at, at + 1)]
            self.fill(first, out, vex)
        # --- the order of the parts
        elif name == "pshufd" or name == "shufps":
            x, y, out = self.halves(a if len(args) == 3 or name == "shufps" else args[1], count), None, []
            y = self.halves(b, count) if name == "shufps" else x
            for i in range(0, count, 2):
                p, q = self.pieces(x[i:i + 2], 4), self.pieces(y[i:i + 2], 4)
                out += [self.join(p[imm & 3], p[imm >> 2 & 3]), self.join(q[imm >> 4 & 3], q[imm >> 6 & 3])]
            self.fill(first, out, vex)
        elif name == "shufpd":
            x, y = self.halves(a, count), self.halves(b, count)
            self.fill(first, [(x if i % 2 == 0 else y)[i - i % 2 + (imm >> i & 1)] for i in range(count)], vex)
        elif name in ("permpd", "permq") and imm is not None:
            x = self.halves(args[1], count)
            self.fill(first, [x[i - i % 4 + (imm >> 2 * (i % 4) & 3)] for i in range(count)], vex)
        elif name in ("unpcklpd", "unpckhpd", "punpcklqdq", "punpckhqdq"):
            x, y, at = self.halves(a, count), self.halves(b, count), int(name.lstrip("p")[5] == "h")
            self.fill(first, [z for i in range(0, count, 2) for z in (x[i + at], y[i + at])], vex)
        elif name in ("unpcklps", "unpckhps", "punpckldq", "punpckhdq", "punpcklbw", "punpckhbw", "punpcklwd", "punpckhwd"):
            x, y, at = self.halves(a, count), self.halves(b, count), int(name.lstrip("p")[5] == "h")
            out = []
            for i in range(at, count, 2):
                if name[-2:] in ("ps", "dq"):
                    p, q = self.pieces([x[i]], 4), self.pieces([y[i]], 4)
                    out += [self.join(p[0], q[0]), self.join(p[1], q[1])]
                else:
                    out += [("fn", f"mix{n}{8 if name[-2:] == 'bw' else 16}", x[i], y[i], 8) for n in ("lo", "hi")]
            self.fill(first, out, vex)
        elif m := re.fullmatch(r"pmov([sz])x(bw|wd|dq)", name):
            n = rows
            out = []
            for p in self.halves(args[1], n // 2) if is_vector(args[1]) or n > 2 else [self.read(args[1])]:
                w = {"bw": 8, "wd": 16, "dq": 32}[m[2]]
                if w == 32:
                    out += [(self.zx if m[1] == "z" else self.sx)(q, 8) for q in self.pieces([p], 4)]
                else:
                    top = k(0, 8) if m[1] == "z" else ("fn", f"gt{w}", k(0, 8), p, 8)
                    out += [("fn", f"mix{x}{w}", p, top, 8) for x in ("lo", "hi")]
            self.fill(first, out, vex)
        # --- to whole numbers
        elif name == "pmovmskb" and count == 2:
            p, q = self.halves(args[1], 2)
            self.put(first, cut(op("|", ("fn", "tops8", p, k(0, 8), 8), op("<<", ("fn", "tops8", q, k(0, 8), 8), k(8, 1), 8), 8), self._size(first)))
        elif name == "movmskpd" and count == 2:
            p, q = (op(">>", h, k(63, 1), 8) for h in self.halves(args[1], 2))
            self.put(first, cut(op("|", p, op("<<", q, k(1, 1), 8), 8), self._size(first)))
        elif name == "ptest":
            e = None
            for p, q in zip(self.halves(args[0], count), self.halves(args[1], count)):
                e = op("&", p, q, 8) if e is None else op("|", e, op("&", p, q, 8), 8)
            no_other = k(0, 8)
            for p, q in zip(self.halves(args[0], count), self.halves(args[1], count)):
                no_other = op("|", no_other, op("&", ("un", "~", p, 8), q, 8), 8)
            self.flags = "zero", 8, self.small(e), self.small(no_other)
        else:
            return self.rare(name, ops, args, a, b, imm, count, rows, vex)
        return True

    def _size(self, o) -> int:
        return o.size if type(o) is Mem else self.SIZES[o]

    def _compared(self, how: str, a, b, size: int):
        how, _, kind = how.partition("_")
        if how in ("true", "false"):
            return "rel", "!=", self.k(how == "true", 4), self.k(0, 4), False
        if how not in COMPARE:
            raise self.Plain
        sign, turned, opposite = ("<>", 0, how == "eq") if how + kind[:1] in ("equ", "neqo") else COMPARE[how]
        c = ("frel", sign, b, a, size) if turned else ("frel", sign, a, b, size)
        return ("not", c) if opposite else c

    def float_condition(self, cc: str, size: int, a, b):
        """ucomisd: "unordered" (one value is no number) sets all three flags, so b, be and e are true for it."""
        sign, opposite = {"a": (">", 0), "be": (">", 1), "ae": (">=", 0), "b": (">=", 1), "ne": ("<>", 0), "e": ("<>", 1), "p": ("?", 0), "np": ("?", 1)}[cc]
        c = "frel", sign, a, b, size
        return ("not", c) if opposite else c
