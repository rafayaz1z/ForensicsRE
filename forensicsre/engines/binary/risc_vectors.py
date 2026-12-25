"""Vector instructions of the ARM family (NEON) in the common form of risc_lift.py (rx-05, gap G68). Nothing is run.

Analogy: a vector register is a tray with several glasses. Every tray is written as halves of 64 bits, and the helpers (add32, mixlo8 ...)
say what happens to each glass of one half. Both processors use the same instructions under two names; here they get one name.
Not done: saturating and rounding forms, tables of 32-bit ARM, loads of two to four mixed trays.
"""
from __future__ import annotations

import re

from . import risc_last
from .disasm import Imm
from .pseudo import cut, k, op, sx, zx

ALL, M = (1 << 64) - 1, 0xFFFFFFFF
BITS = {"b": 8, "h": 16, "s": 32, "d": 64}


def _row(name: str, w: int, t: str, body: str, count: int, out: str) -> str:
    """The text of a helper that gets the glasses of p and q as a[0], a[1] ..."""
    return (f"static inline u64 {name}(u64 p, u64 q) {{ {t}{w} a[{128 // w}]; __builtin_memcpy(a, &p, 8); __builtin_memcpy(a + {64 // w}, &q, 8); "
            f"{body.format(n=count)} return {out}; }}")


HELPERS = {"mul8": "EACH(mul8, u8, a[i] * b[i])"}
for _w in (8, 16, 32, 64):
    HELPERS[f"shu{_w}"] = f"EACH(shu{_w}, u{_w}, (i8)b[i] >= {_w} || (i8)b[i] <= -{_w} ? 0 : (i8)b[i] < 0 ? a[i] >> -(i8)b[i] : a[i] << (i8)b[i])"
    HELPERS[f"shs{_w}"] = f"EACH(shs{_w}, i{_w}, (i8)b[i] >= {_w} ? 0 : (i8)b[i] < 0 ? a[i] >> ((i8)b[i] <= -{_w} ? {_w - 1} : -(i8)b[i]) : (i{_w})((u64)a[i] << (i8)b[i]))"
for _w in (8, 16):
    for _n, _t in (("even", ""), ("odd", " + 1")):
        HELPERS[f"{_n}{_w}"] = _row(f"{_n}{_w}", _w, "u", f"u{_w} r[{64 // _w}]; for (int i = 0; i < {{n}}; i++) r[i] = a[2 * i{_t}]; __builtin_memcpy(&p, r, 8);", 64 // _w, "p")
for _w in (8, 16, 32):
    for _s, _t in (("", "u"), ("s", "i")):
        HELPERS[f"wide{_s}{_w}"] = _row(f"wide{_s}{_w}", _w, _t, f"{_t}{2 * _w} r[{32 // _w}]; for (int i = 0; i < {{n}}; i++) r[i] = ({_t}{2 * _w})a[i] * a[i + {64 // _w}]; __builtin_memcpy(&p, r, 8);", 32 // _w, "p")
        HELPERS[f"total{_s}{_w}"] = _row(f"total{_s}{_w}", _w, _t, "u64 r = 0; for (int i = 0; i < {n}; i++) r += (u64)(i64)a[i];", 128 // _w, "r")
        for _n, _c in (("most", ">"), ("least", "<")):
            HELPERS[f"{_n}{_s}{_w}"] = _row(f"{_n}{_s}{_w}", _w, _t, f"{_t}{_w} r = a[0]; for (int i = 1; i < {{n}}; i++) if (a[i] {_c} r) r = a[i];", 128 // _w, f"(u{_w})r")


HELPERS["pick8"] = _row("pick8", 8, "u", "u64 r = 0; for (int i = 0; i < {n}; i++) if (a[i + 8] < 8) r |= (u64)a[a[i + 8]] << 8 * i;", 8, "r")


class Wrong(Exception):
    """This form is not known."""


def fn(name: str, a, b=None):
    return "fn", name, a, b or k(0, 8), 8


def each(value: int, w: int) -> tuple:
    """The same number in every glass of one half."""
    value &= (1 << w) - 1
    return k(sum(value << i for i in range(0, 64, w)), 8)


def spread(a, w: int):
    """A value of w bits in every glass."""
    if w == 64:
        return zx(a, 8)
    return each(a[1], w) if a[0] == "k" else op("*", zx(cut(a, w // 8), 8), each(1, w), 8)


def lane(p, i: int, w: int):
    return cut(op(">>", p, k(i * w, 1), 8), w // 8) if w < 64 else p


def pack(row: list, w: int):
    """The glasses of one half put together."""
    out = None
    for i, x in enumerate(row):
        x = op("<<", zx(x, 8), k(i * w, 1), 8) if i else zx(x, 8)
        out = x if out is None else op("|", out, x, 8)
    return out


def placed(whole, x, low: int, w: int):
    """whole with the glass at bit low replaced."""
    if w == 64:
        return x
    return op("|", op("&", whole, k(~((1 << w) - 1 << low) & ALL, 8), 8), op("<<", zx(x, 8), k(low, 1), 8), 8)


def even(a, b, w: int):
    return op("|", op("&", a, k(M, 8), 8), op("<<", b, k(32, 1), 8), 8) if w == 32 else a if w == 64 else fn(f"even{w}", a, b)


def odd(a, b, w: int):
    return op("|", op(">>", a, k(32, 1), 8), op("&", b, k(M << 32, 8), 8), 8) if w == 32 else b if w == 64 else fn(f"odd{w}", a, b)


def mix(a, b, w: int, high: bool):
    if w == 64:
        return b if high else a
    return (odd if high else even)(a, b, 32) if w == 32 else fn(f"mix{'hi' if high else 'lo'}{w}", a, b)


def inverse(a):
    return k(~a[1], 8) if a[0] == "k" else ("un", "~", a, 8)


def widened(a, w: int, sign: bool, high: bool):
    return mix(a, fn(f"gt{w}", k(0, 8), a) if sign else k(0, 8), w, high)


def real(sign: str, a, b, w: int):
    return ("fl", sign, a, b, 8) if w == 64 else fn({"+": "addf", "-": "subf", "*": "mulf", "/": "divf"}[sign], a, b)


def compare(sign: str, a, b, w: int):
    if w == 64:
        return "if", ("frel", sign, a, b, 8), k(ALL, 8), k(0, 8), 8
    return pack([("if", ("frel", sign, lane(a, i, 32), lane(b, i, 32), 4), k(M, 4), k(0, 4), 4) for i in range(2)], 32)


TWO = {"cmeq": ("eq", 0, 0), "cmgt": ("gt", 0, 0), "cmge": ("gt", 1, 1), "cmhi": ("gtu", 0, 0), "cmhs": ("gtu", 1, 1), "cmlt": ("gt", 1, 0), "cmle": ("gt", 0, 1), "smax": ("maxs", 0, 0), "smin": ("mins", 0, 0),
       "umax": ("maxu", 0, 0), "umin": ("minu", 0, 0), "ushl": ("shu", 0, 0), "sshl": ("shs", 0, 0)}            # helper, turned round, opposite


def both(name: str, w: int, a, b, old):
    """One half of the result of an instruction with two inputs. None: not one of these."""
    if name in ("and", "orr", "eor", "bic", "orn"):
        return op({"and": "&", "orr": "|", "eor": "^", "bic": "&", "orn": "|"}[name], a, inverse(b) if name in ("bic", "orn") else b, 8)
    if name in ("bsl", "bit", "bif"):
        yes, no, mask = {"bsl": (a, b, old), "bit": (a, old, b), "bif": (old, a, b)}[name]
        return op("|", op("&", yes, mask, 8), op("&", no, inverse(mask), 8), 8)
    if name in ("add", "sub") and w == 64:
        return op("+" if name == "add" else "-", a, b, 8)
    if name in ("add", "sub", "mul"):
        return fn(f"{name}{w}", a, b) if w < 64 else None
    if name in ("mla", "mls"):
        return fn(f"{'add' if name == 'mla' else 'sub'}{w}", old, fn(f"mul{w}", a, b)) if w < 64 else None
    if name in TWO:
        helper, turned, opposite = TWO[name]
        r = fn(f"{helper}{w}", b, a) if turned else fn(f"{helper}{w}", a, b)
        return inverse(r) if opposite else r
    if name == "cmtst":
        return inverse(fn(f"eq{w}", op("&", a, b, 8), k(0, 8)))
    if name in ("uabd", "sabd", "uaba", "saba"):
        r = both("sub", w, fn(f"max{name[0]}{w}", a, b), fn(f"min{name[0]}{w}", a, b), None)
        return both("add", w, old, r, None) if name[-1] == "a" else r
    if w < 32:
        return risc_last.half_two(name, a, b, old) if w == 16 else None
    if name in ("fadd", "fsub", "fmul", "fdiv"):
        return real({"fadd": "+", "fsub": "-", "fmul": "*", "fdiv": "/"}[name], a, b, w)
    if name in ("fmla", "fmls"):
        row = [(lane(a, i, w), lane(b, i, w), lane(old, i, w)) for i in range(64 // w)]
        return pack([("fma", op("^", x, k(1 << w - 1, w // 8), w // 8) if name == "fmls" else x, y, z, w // 8) for x, y, z in row], w)
    if name in ("fmla2", "fmls2"):                                        # 32-bit ARM: rounded twice
        return real("+" if name == "fmla2" else "-", old, real("*", a, b, w), w)
    if name in ("fcmeq", "fcmgt", "fcmge", "fcmlt", "fcmle"):
        return compare({"eq": "==", "gt": ">", "ge": ">=", "lt": "<", "le": "<="}[name[3:]], a, b, w)
    if name in ("fmaxnm", "fminnm"):
        return pack([("fl2", f"__builtin_f{name[1:4]}", lane(a, i, w), lane(b, i, w), w // 8) for i in range(64 // w)], w)
    return None


def swap_bytes(a):
    """The two bytes of every 16 bits change places."""
    return op("|", op("<<", op("&", a, each(0xFF, 16), 8), k(8, 1), 8), op("&", op(">>", a, k(8, 1), 8), each(0xFF, 16), 8), 8)


def single(name: str, w: int, a):
    """One half of the result of an instruction with one input."""
    if name in ("not", "mvn"):
        return inverse(a)
    if name == "neg":
        return op("-", k(0, 8), a, 8) if w == 64 else fn(f"sub{w}", k(0, 8), a)
    if name == "abs":
        return fn(f"maxs{w}", a, single("neg", w, a))
    if name == "cnt":
        return fn("ones8", a)
    if name in ("rev64", "rev32", "rev16"):
        if name == "rev16":
            return swap_bytes(a)
        turned = ("un", "__builtin_bswap64", a, 8)
        r = op("ror", a, k(32, 1), 8) if w == 32 else swap_bytes(turned) if w == 16 else turned
        return r if name == "rev64" else op("ror", r, k(32, 1), 8)
    if w < 32:
        return risc_last.half_one(name, a) if w == 16 else None
    size, top = w // 8, each(1 << w - 1, w)
    row = [lane(a, i, w) for i in range(64 // w)]
    if name == "fneg":
        return op("^", a, top, 8)
    if name == "fabs":
        return op("&", a, inverse(top), 8)
    if name == "fsqrt":
        return pack([("fl", "__builtin_sqrt", x, x, size) for x in row], w)
    if name == "scvtf":
        return fn("floats", a) if w == 32 else ("int>", a, 8)
    if name == "ucvtf":
        return pack([("int>", zx(x, 8), 4) for x in row], w) if w == 32 else ("un", "f64_of_u64", a, 8)
    if name in ("fcvtzs", "fcvtzu"):
        return pack([("un", f"{name[5]}{w}_of{w}", x, size) for x in row], w)
    return None


def shifted(name: str, w: int, a, n: int, old):
    if name in ("shl", "ushr", "sshr"):
        if n >= w and name != "sshr":
            return k(0, 8)
        n = min(n, w - 1)
        return op({"shl": "<<", "ushr": ">>", "sshr": ">>s"}[name], a, k(n, 1), 8) if w == 64 else fn({"shl": "shl", "ushr": "shr", "sshr": "sar"}[name] + str(w), a, k(n, 8))
    if name in ("usra", "ssra"):
        return both("add", w, old, shifted("ushr" if name[0] == "u" else "sshr", w, a, n, None), None)
    if name in ("sli", "sri"):
        keep = (1 << n) - 1 if name == "sli" else ~((1 << w - n) - 1)
        return op("|", op("&", old, each(keep, w), 8), shifted("shl" if name == "sli" else "ushr", w, a, n, None), 8)
    return None


def number(o) -> int:
    return o.value if isinstance(o, Imm) else int(str(o)[1:], 0)


def sure(x):
    if x is None:
        raise Wrong
    return x


def common(n: str, w: int, halves: int, old: list, a: list, rest: list, w1: int, alone: bool = False) -> list:
    """The halves of the result. w: bits of a glass of the result, w1: of the first input; rest: more inputs (halves, or a number)."""
    if n in ("mov", "orr") and not rest:
        return a[:halves]
    up = n[-1] == "2" and n not in ("fmla2", "fmls2", "zip2", "uzp2", "trn2", "rev32")
    bare, b = n[:-1] if up else n, rest[0] if rest else None
    if not alone:
        if bare in ("xtn", "shrn", "fcvtn"):
            if bare == "fcvtn":
                if w != 32:
                    raise Wrong
                r = pack([("narrow", x, 4) for x in a], 32)
            else:
                r = even(*(shifted("ushr", w1, x, number(b), None) if bare == "shrn" else x for x in a), w)
            return [old[0], r] if up else [r]
        src = a[1] if up else a[0]
        if bare in ("uxtl", "sxtl", "ushll", "sshll", "shll"):
            r = [widened(src, w1, bare[:2] in ("sx", "ss"), h) for h in (False, True)]
            by = number(b) if b is not None else 0
            return [shifted("shl", w, x, by, None) for x in r] if by else r
        if bare == "fcvtl" and w == 64:
            return [("flt>", lane(src, i, 32), 8) for i in range(2)]
        m = re.fullmatch(r"([us])(add|sub|mul|abd|ml)(l|w|al|sl)", bare)
        if m and type(b) is list:
            sign, what, kind, w2 = m[1] == "s", m[2], m[3], w // 2
            sb = b[1] if up else b[0]
            if what in ("mul", "ml"):
                r = [fn(f"wide{'s' if sign else ''}{w2}", *(op(">>", x, k(32, 1), 8) if h else x for x in (src, sb))) for h in (0, 1)]
                return r if what == "mul" else [both("add" if kind == "al" else "sub", w, o, x, None) for o, x in zip(old, r)]
            x = a if kind == "w" else [widened(src, w2, sign, bool(h)) for h in (0, 1)]
            y = [widened(sb, w2, sign, bool(h)) for h in (0, 1)]
            return [sure(both(m[1] + "abd" if what == "abd" else what, w, p, q, None)) for p, q in zip(x, y)]
        m = re.fullmatch(r"([us])ad(dl|al)p", n)
        if m:
            out = []
            for i, p in enumerate(a[:halves]):
                x, y = (widened(p, w1, m[1] == "s", h) for h in (False, True))
                r = both("add", w, even(x, y, w), odd(x, y, w), None)
                out.append(both("add", w, old[i], r, None) if m[2] == "al" else r)
            return out
        if n in ("addp", "smaxp", "sminp", "umaxp", "uminp", "faddp", "fmaxnmp", "fminnmp"):
            pairs = [(a[0], a[1]), (b[0], b[1])] if halves == 2 else [(a[0], b[0])]
            return [sure(both(n[:-1], w, even(p, q, w), odd(p, q, w), None)) for p, q in pairs]
        if n[:3] in ("zip", "uzp", "trn") and n[3:] in ("1", "2"):
            high = n[3] == "2"
            if n[:3] == "zip":
                return [mix(a[0], b[0], w, high)] if halves == 1 else [mix(a[high], b[high], w, h) for h in (False, True)]
            if n[:3] == "uzp":
                f = odd if high else even
                return [f(a[0], b[0], w)] if halves == 1 else [f(a[0], a[1], w), f(b[0], b[1], w)]
            if w == 64:
                return [a[high], b[high]]
            mask = each((1 << w) - 1, 2 * w)
            return [op("|", op("&", op(">>", p, k(w, 1), 8) if high else p, mask, 8), op("<<", op("&", op(">>", q, k(w, 1), 8) if high else q, mask, 8), k(w, 1), 8), 8) for p, q in zip(a[:halves], b)]
        if n == "ext":
            x, at = [*a[:halves], *b[:halves], k(0, 8)], number(rest[1])
            i, by = at // 8, at % 8 * 8
            return [x[j + i] if not by else op("|", op(">>", x[j + i], k(by, 1), 8), op("<<", x[j + i + 1], k(64 - by, 1), 8), 8) for j in range(halves)]
    if b is None:
        r = [single(n, w, p) for p in a[:halves]]
    elif type(b) is list:
        r = [both(n, w, a[i], b[i], old[i]) for i in range(halves)]
    elif n[:2] in ("cm", "fc"):                                           # compared with nothing
        r = [both(n, w, a[i], k(0, 8), None) for i in range(halves)]
    else:
        r = [shifted(n, w, a[i], number(b), old[i]) for i in range(halves)]
    return [sure(x) for x in r]


# ------------------------------------------------------------------------------------------------ ARM64
def shape(o) -> tuple:
    """(register, bits of a glass, halves, number of the glass or None); halves 0: a single number"""
    if type(o) is str and (m := re.fullmatch(r"v(\d+)\.(\d*)([bhsd])(?:\[(\d+)\])?", o)):
        w = BITS[m[3]]
        return int(m[1]), w, (int(m[2]) * w // 64 if m[2] else 1), int(m[4]) if m[4] else None
    if type(o) is str and (m := re.fullmatch(r"([bhsd])(\d+)", o)):
        return int(m[2]), BITS[m[1]], 0, None
    raise Wrong


def half(r: int, high=False):
    return "v", f"V{r}" + ("h" if high else ""), 8


def glass(o):
    """The value of one glass: v3.s[1]."""
    r, w, _, at = shape(o)
    return lane(half(r, at * w >= 64), at * w % 64 // w, w), w


def arm64(arch, step) -> list:
    """The effects of one instruction, or Wrong."""
    n, ops = step.name, step.operands
    if n in ("scvtf", "ucvtf") and len(ops) == 2 and str(ops[0])[0] + str(ops[1])[0] in ("ds", "sd", "hs", "hd"):
        raise Wrong                                                       # two sizes: risc_new.py

    def put(r, row):
        return [("set", f"V{r}", row[0]), ("set", f"V{r}h", row[1] if len(row) > 1 else k(0, 8))]

    def row(o):
        r, w, _, at = shape(o)
        return [spread(glass(o)[0], w)] * 2 if at is not None else [half(r), half(r, True)]

    if n in ("ld1", "st1", "ld1r"):
        m = re.fullmatch(r"\{(.*)\}(?:\[(\d+)\])?", ops[0])
        if "-" in m[1]:
            a, b = (shape(x.strip()) for x in m[1].split("-"))
            regs = [((a[0] + i) % 32, *a[1:]) for i in range((b[0] - a[0]) % 32 + 1)]
        else:
            regs = [shape(x) for x in m[1].split(", ")]
        address, moved = arch.place(ops[1])
        if m[2]:
            r, w, i = regs[0][0], regs[0][1], int(m[2])
            x, low = half(r, i * w >= 64), i * w % 64
            return [("store", address, lane(x, low // w, w)) if n == "st1" else ("set", x[1], placed(x, ("load", address, w // 8), low, w)), *moved]
        out, at = [], 0
        for r, w, halves, _ in regs:
            if n == "ld1r":
                out += put(r, [spread(("load", address, w // 8), w)] * halves)
                continue
            for i in range(halves):
                where = op("+", address, k(at, 8), 8)
                at += 8
                out.append(("store", where, half(r, i)) if n == "st1" else ("set", half(r, i)[1], ("load", where, 8)))
            if n == "ld1" and halves == 1:
                out.append(("set", f"V{r}h", k(0, 8)))
        return out + moved
    first = ops[0]
    if first[0] in "xw":
        if n not in ("umov", "smov", "mov", "fmov"):
            raise Wrong
        x, w = glass(ops[1])
        return arch.put(first, (sx if n == "smov" else zx)(x, 8 if first[0] == "x" else 4) if w < 64 else x)
    d, w, halves, at = shape(first)
    if at is not None:
        if n not in ("mov", "ins", "fmov"):
            raise Wrong
        target, low = half(d, at * w >= 64), at * w % 64
        return [("set", target[1], placed(target, cut(arch.reg(ops[1]), w // 8) if ops[1][0] in "xw" else glass(ops[1])[0], low, w))]
    alone, halves, old = not halves, halves or 1, [half(d), half(d, True)]
    if alone and n in ("mov", "dup"):
        return put(d, [zx(glass(ops[1])[0], 8)])
    if n in ("movi", "mvni", "fmov", "bic", "orr") and (isinstance(ops[1], Imm) or ops[1][0] == "#"):
        if n == "fmov":
            from .risc_lift import bits_of
            return put(d, [each(bits_of(float(ops[1][1:]), w // 8)[1], w)] * halves)
        how = str(ops[2]) if len(ops) > 2 else ""
        by = int(how.partition("#")[2] or 0)
        x = each(number(ops[1]) << by | (((1 << by) - 1) if how[:3] == "msl" else 0), w)
        x = inverse(x) if n in ("mvni", "bic") else x
        return put(d, [x] * halves if n in ("movi", "mvni") else [op("&" if n == "bic" else "|", p, x, 8) for p in old[:halves]])
    if n == "dup":
        return put(d, [spread(arch.reg(ops[1]), w)] * halves if ops[1][0] in "xw" else row(ops[1])[:halves])
    if n in ("tbl", "tbx"):
        regs = [int(x) for x in re.findall(r"v(\d+)\.16b", ops[1])]
        if "-" in ops[1]:
            regs = [(regs[0] + i) % 32 for i in range((regs[-1] - regs[0]) % 32 + 1)]
        out = []
        for i in range(halves):
            index, r = half(shape(ops[2])[0], i), None
            for j, t in enumerate(x for reg in regs for x in (half(reg), half(reg, True))):
                part = fn("pick8", t, op("^", index, each(8 * j, 8), 8))
                r = part if r is None else op("|", r, part, 8)
            if n == "tbx":                                                # numbers outside of the table leave the old glass
                r = op("|", r, op("&", old[i], inverse(fn("gtu8", each(16 * len(regs), 8), index)), 8), 8)
            out.append(r)
        return put(d, out)
    a = row(ops[1])
    if alone and len(ops) == 2 and n in ("addp", "faddp", "addv", "smaxv", "umaxv", "sminv", "uminv", "uaddlv", "saddlv"):
        _, w1, h1, _ = shape(ops[1])
        if n == "faddp":
            x = "fl", "+", lane(a[0], 0, w1), a[1] if w1 == 64 else lane(a[0], 1, w1), w1 // 8
        elif n == "addp":
            x = op("+", *a, 8)
        elif n in ("addv", "uaddlv", "saddlv"):
            x = fn(f"total{'s' if n[0] == 's' else ''}{w1}", a[0], a[1] if h1 == 2 else None)
        else:
            x = fn(f"{'most' if 'max' in n else 'least'}{'s' if n[0] == 's' else ''}{w1}", a[0], a[h1 - 1])
        return put(d, [zx(cut(x, w // 8) if x[-1] > w // 8 else x, 8)])
    if alone and w < 64:
        raise Wrong
    out = common(n, w, halves, old, a, [row(o) if type(o) is str and o[0] in "vd" else o for o in ops[2:]], shape(ops[1])[1], alone)
    return put(d, out)


# ------------------------------------------------------------------------------------------------ 32-bit ARM
NAMES = {"vand": "and", "vorr": "orr", "veor": "eor", "vbic": "bic", "vorn": "orn", "vbsl": "bsl", "vbit": "bit", "vbif": "bif", "vmvn": "not", "vcnt": "cnt", "vrev64": "rev64", "vrev32": "rev32", "vrev16": "rev16", "vtst": "cmtst",
         "vadd": "add", "vsub": "sub", "vmul": "mul", "vmla": "mla", "vmls": "mls", "vceq": "cmeq", "vext": "ext", "vmovn": "xtn", "vshrn": "shrn", "vpadd": "addp", "vsli": "sli", "vsri": "sri", "vmov": "mov"}
SIGNED = {"vcgt": ("cmgt", "cmhi"), "vcge": ("cmge", "cmhs"), "vclt": ("cmlt", ""), "vcle": ("cmle", ""), "vmax": ("smax", "umax"), "vmin": ("smin", "umin"), "vshr": ("sshr", "ushr"), "vsra": ("ssra", "usra"),
          "vmovl": ("sxtl", "uxtl"), "vshll": ("sshll", "ushll"), "vaddl": ("saddl", "uaddl"), "vaddw": ("saddw", "uaddw"), "vsubl": ("ssubl", "usubl"), "vsubw": ("ssubw", "usubw"), "vmull": ("smull", "umull"),
          "vmlal": ("smlal", "umlal"), "vmlsl": ("smlsl", "umlsl"), "vabd": ("sabd", "uabd"), "vaba": ("saba", "uaba"), "vpmax": ("smaxp", "umaxp"), "vpmin": ("sminp", "uminp"), "vneg": ("neg", ""), "vabs": ("abs", ""),
          "vpaddl": ("saddlp", "uaddlp"), "vpadal": ("sadalp", "uadalp")}
REAL = {"vadd": "fadd", "vsub": "fsub", "vmul": "fmul", "vmla": "fmla2", "vmls": "fmls2", "vfma": "fmla", "vfms": "fmls", "vceq": "fcmeq", "vcgt": "fcmgt", "vcge": "fcmge", "vclt": "fcmlt", "vcle": "fcmle", "vneg": "fneg", "vabs": "fabs",
        "vpadd": "faddp"}
ONE = {"mov", "not", "neg", "abs", "cnt", "fneg", "fabs", "sxtl", "uxtl", "xtn", "rev16", "rev32", "rev64", "saddlp", "uaddlp", "sadalp", "uadalp"}


def arm32(arch, step) -> list:
    ops = step.operands
    name, _, kind = step.name.partition(".")
    letter, w = re.sub(r"\d.*", "", kind), int((re.search(r"\d+", kind) or [64])[0])

    def halves_of(o) -> list:
        """The halves of d3 or q2, or twice the glass d3[1]."""
        m = re.fullmatch(r"([dq])(\d+)(?:\[(\d+)\])?", o) if type(o) is str else None
        if not m:
            raise Wrong
        n = int(m[2])
        row = [arch.real_reg(f"d{i}") for i in ([n] if m[1] == "d" else [2 * n, 2 * n + 1])]
        return [spread(lane(row[0], int(m[3]), w), w)] * 2 if m[3] else row

    def put(o, row) -> list:
        n = int(o[1:])
        return [x for i, e in enumerate(row) for x in arch.put(f"d{2 * n + i if o[0] == 'q' else n}", e)]

    if name in ("vld1", "vst1"):
        place, out = ops[1], []
        base, is_load = ("v", place.base, 4), name == "vld1"
        if m := re.fullmatch(r"\{d(\d+)(?:-d(\d+))?\}", ops[0]):
            regs = list(range(int(m[1]), int(m[2] or m[1]) + 1))
            total = 8 * len(regs)
            for i, r in enumerate(regs):
                at = op("+", base, k(8 * i, 4), 4)
                out += arch.put(f"d{r}", ("load", at, 8)) if is_load else [("store", at, arch.real_reg(f"d{r}"))]
        elif m := re.fullmatch(r"\{d(\d+)\[(\d*)\](?:-d(\d+)\[\])?\}", ops[0]):
            total, r = w // 8, int(m[1])
            if m[2]:
                whole = arch.real_reg(f"d{r}")
                out = arch.put(f"d{r}", placed(whole, ("load", base, total), int(m[2]) * w, w)) if is_load else [("store", base, lane(whole, int(m[2]), w))]
            else:
                out = [x for j in range(r, int(m[3] or r) + 1) for x in arch.put(f"d{j}", spread(("load", base, total), w))]
        else:
            raise Wrong
        if place.mode == "post" and place.index:
            out.append(("set", place.base, op("+", base, arch.reg(place.index), 4)))
        elif place.mode:
            out.append(("set", place.base, op("+", base, k(total, 4), 4)))
        return out
    first = ops[0]
    if m := re.fullmatch(r"d(\d+)\[(\d)\]", first):
        if name != "vmov":
            raise Wrong
        return arch.put(f"d{m[1]}", placed(arch.real_reg(f"d{m[1]}"), cut(arch.reg(ops[1]), w // 8), int(m[2]) * w, w))
    if not re.fullmatch(r"[dq]\d+", first):
        if name != "vmov" or len(ops) != 2 or not (m := re.fullmatch(r"d(\d+)\[(\d)\]", ops[1])):
            raise Wrong
        return arch.put(first, (sx if letter == "s" else zx)(lane(arch.real_reg(f"d{m[1]}"), int(m[2]), w), 4))
    count, old = 2 if first[0] == "q" else 1, halves_of(first)
    if name == "vdup":
        return put(first, halves_of(ops[1])[:count] if ops[1][0] in "dq" else [spread(arch.reg(ops[1]), w)] * count)
    if len(ops) == 2 and name in ("vmov", "vmvn", "vorr", "vbic") and str(ops[1])[0] == "#":
        if letter == "f":
            from .neon import _float
            from .risc_lift import bits_of
            x = each(bits_of(_float(int(ops[1][1:])), 4)[1], 32)
        else:
            x = each(number(ops[1]), w)
        x = inverse(x) if name in ("vmvn", "vbic") else x
        return put(first, [x] * count if name in ("vmov", "vmvn") else [op("&" if name == "vbic" else "|", p, x, 8) for p in old])
    if name in ("vswp", "vzip", "vuzp", "vtrn"):
        b = halves_of(ops[1])
        rows = (b, old) if name == "vswp" else (common(name[1:] + i, w, count, old, old, [b], w) for i in "12")
        return [x for o, r in zip(ops, rows) for x in put(o, r)]
    if name == "vcvt":
        if len(ops) != 2 or "64" in kind or "16" in kind:
            raise Wrong
        to, frm = kind.split(".")
        what = {"s32": "scvtf", "u32": "ucvtf"}.get(frm) or "fcvtz" + to[0]
        return put(first, [single(what, 32, p) for p in halves_of(ops[1])])
    if name == "vshl":
        fixed = str(ops[2])[0] == "#"
        return put(first, common("shl" if fixed else "sshl" if letter == "s" else "ushl", w, count, old, halves_of(ops[1]), [ops[2] if fixed else halves_of(ops[2])], w))
    what = REAL.get(name) if letter == "f" else NAMES.get(name) or (SIGNED[name][letter == "u"] if name in SIGNED else None)
    if not what or letter == "p":
        raise Wrong
    if len(ops) == 2 and what not in ONE:
        ops = first, first, ops[1]
    a, rest = halves_of(ops[1]), [o if str(o)[0] == "#" else halves_of(o) for o in ops[2:]]
    longer = what in ("sxtl", "uxtl", "sshll", "ushll", "saddlp", "uaddlp", "sadalp", "uadalp") or re.fullmatch(r"[us](add|sub|mul)[lw]|[us]ml[as]l", what)
    out_w = 2 * w if longer else w // 2 if what in ("xtn", "shrn") else w
    return put(first, common(what, out_w, count, old, a if len(a) == 2 or count == 1 else a * 2, rest, w))
