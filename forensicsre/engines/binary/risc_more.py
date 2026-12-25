"""Rarer instructions of ARM processors in the common form of risc_lift.py (rx-09, gap G68): numbers that stop at their limit, rounding, several mixed trays at once, ciphers,
memory shared between threads, system calls, the settings of the floating point unit. Nothing is run; the helpers are explained in risc_helpers.py.

Beside "set", "pair" and "store" there is one more effect: ("ask", registers, helper, values, size, makers): a call whose place in the order matters, because it reads or
changes memory or a setting. makers[i](result) is what register i gets.

Memory tags (stg, irg ...), bfloat16 and half-size numbers of 32-bit ARM: risc_new.py. Not done (they stay ASM lines): whole SVE and SME vectors. Half-size and complex numbers, matrix products, SHA-512, SHA-3, SM3, SM4, sqrdmlah, casp, asx and sax: risc_last.py; SVE: sve.py.
"""
from __future__ import annotations

import re

from . import risc_last, risc_new
from .disasm import Imm
from .pseudo import cut, k, op, sx, zx
from .risc_helpers import WHOLE
from .risc_vectors import Wrong, both, each, fn, half, lane, mix, number, pack, placed, shape, spread, sure, widened

ROUND = {"n": "__builtin_roundeven", "x": "__builtin_rint", "i": "__builtin_rint", "r": "__builtin_rint", "m": "__builtin_floor", "p": "__builtin_ceil", "z": "__builtin_trunc", "a": "__builtin_round"}
TWO = set("sqadd uqadd sqsub uqsub shadd uhadd shsub uhsub srhadd urhadd sqdmulh sqrdmulh pmul srshl urshl sqshl uqshl sqrshl uqrshl".split())
ONE = {"cls": "signs", "clz": "lead", "sqabs": "sqabs", "sqneg": "sqneg"}
BY = {"srshr", "urshr", "srsra", "ursra", "sqshlu"}
NARROW = {"rshrn": ("shrink", 1), "shrn": ("shrink", 0), "xtn": ("shrink", 0), "sqxtn": ("shrinks", 0), "uqxtn": ("shrinku", 0), "sqxtun": ("shrinksu", 0), "sqshrn": ("shrinks", 0), "uqshrn": ("shrinku", 0), "sqshrun": ("shrinksu", 0),
          "sqrshrn": ("shrinks", 1), "uqrshrn": ("shrinku", 1), "sqrshrun": ("shrinksu", 1)}
REAL = {"fabd", "fmax", "fmin", "frecps", "frsqrts", "fmulx"}
REAL |= {f"neon_{n}" for n in ("fabd", "fmax", "fmin", "frecps_twice", "frsqrts_twice")}                        # 32-bit vectors: numbers very close to 0 count as 0


def call(name: str, *values, size: int = 8) -> tuple:
    return "fn", name, *values, size


def ask(regs, name: str, values, size: int = 8, makers=None) -> tuple:
    return "ask", tuple(regs), name, tuple(values), size, [*(makers or [lambda v: v] * len(regs))]


def scale(n: int, size: int):
    """2 to the power of n as the bits of a number with a point."""
    return k((1023 + n) << 52 if size == 8 else (127 + n) << 23, size)


def high(x):
    return op(">>", x, k(32, 1), 8)


def one_real(n: str, a, size: int, by: int = 0):
    """One number: rounded, or changed between a whole number and one with a point. None: not one of these."""
    if m := re.fullmatch(r"frint([nximpza])", n):
        return "fl", ROUND[m[1]], a, a, size
    if m := re.fullmatch(r"fcvt([nmpaz])([su])", n):
        a = ("fl", "*", a, scale(by, size), size) if by else a
        a = a if m[1] == "z" else ("fl", ROUND[m[1]], a, a, size)
        return "un", f"{m[2]}{8 * size}_of{8 * size}", a, size
    if n in ("scvtf", "ucvtf"):
        from .risc_lift import from_int
        r = from_int(a, size, n[0] == "s")
        return ("fl", "*", r, scale(-by, size), size) if by else r
    if n in ("frecpe", "frsqrte"):
        return call(f"about_{n[1:]}{8 * size}", a, size=size)
    return None


def more(n: str, w: int, w1: int, halves: int, old: list, a: list, rest: list) -> list:
    """The halves of the result, like risc_vectors.common."""
    b = rest[0] if rest and type(rest[0]) is list else None
    by = number(rest[0]) if rest and b is None else 0
    up = n[-1] == "2"
    bare = n[:-1] if up else n
    if n in TWO:
        return [fn(f"{n}{w}", a[i], b[i] if b else each(by, w)) for i in range(halves)]
    if n in ("suqadd", "usqadd"):
        return [fn(f"{n}{w}", old[i], a[i]) for i in range(halves)]
    if n in ("srshr", "urshr", "sqshlu"):
        return [fn(f"{n}{w}", a[i], k(by, 8)) for i in range(halves)]
    if n in ("srsra", "ursra"):
        return [both("add", w, old[i], fn(f"{n[0]}rshr{w}", a[i], k(by, 8)), None) for i in range(halves)]
    if n in ONE:
        return [fn(f"{ONE[n]}{w}", a[i]) for i in range(halves)]
    if n == "rbit":
        return [call("bits_in_bytes", a[i]) for i in range(halves)]
    if bare in NARROW:
        kind, rounded = NARROW[bare]
        r = call(f"{kind}{w1}", a[0], a[1], k(by, 4), k(rounded, 4))
        return [old[0], r] if up else [r]
    if m := re.fullmatch(r"(r?)(add|sub)hn", bare):
        r = call(f"shrink{w1}", *(both(m[2], w1, p, q, None) for p, q in zip(a, b)), k(w, 4), k(int(bool(m[1])), 4))
        return [old[0], r] if up else [r]
    src, other = (x and x[up] for x in (a, b))
    if m := re.fullmatch(r"([us])abal", bare):
        rows = [[widened(x, w1, m[1] == "s", h) for h in (False, True)] for x in (src, other)]
        return [sure(both(m[1] + "aba", w, p, q, o)) for p, q, o in zip(*rows, old)]
    if m := re.fullmatch(r"sqdm(ul|la|ls)l", bare):
        r = [fn(f"doubled{w1}", *(high(x) if h else x for x in (src, other))) for h in (0, 1)]
        return r if m[1] == "ul" else [fn(f"{'sqadd' if m[1] == 'la' else 'sqsub'}{w}", o, x) for o, x in zip(old, r)]
    if bare == "pmull" and w1 == 8:
        return [fn("poly_wide8", *(high(x) if h else x for x in (src, other))) for h in (0, 1)]
    if n in ("sdot", "udot"):
        return [both("add", 32, old[i], fn(f"dot{n[0]}8", a[i], b[i]), None) for i in range(halves)]
    if bare == "fcvtl" and w == 32:                                       # from numbers with 16 bits
        row = [call("half_to32", zx(lane(src, i, 16), 4), size=4) for i in range(4)]
        return [pack(row[:2], 32), pack(row[2:], 32)]
    if bare == "fcvtn" and w == 16:
        r = pack([cut(call("half_of32", lane(x, i, 32), size=4), 2) for x in a for i in (0, 1)], 16)
        return [old[0], r] if up else [r]
    if w == 16:                                                           # half-size numbers
        return [sure(risc_last.half_two(n, a[i], b[i], old[i]) if b else risc_last.half_one(n, a[i]) if not rest else None) for i in range(halves)]
    if w < 32:
        raise Wrong
    size, count = w // 8, 64 // w
    if n in REAL:
        return [pack([call(f"{n}{w}", lane(a[i], j, w), lane(b[i], j, w), size=size) for j in range(count)], w) for i in range(halves)]
    if n in ("facge", "facgt", "facle", "faclt"):
        sign, mask = {"ge": ">=", "gt": ">", "le": "<=", "lt": "<"}[n[3:]], k((1 << w - 1) - 1, size)
        return [pack([("if", ("frel", sign, op("&", lane(a[i], j, w), mask, size), op("&", lane(b[i], j, w), mask, size), size), k(-1, size), k(0, size), size) for j in range(count)], w) for i in range(halves)]
    if n in ("urecpe", "ursqrte"):
        return [pack([call(f"about_{n}32", lane(a[i], j, 32), size=4) for j in (0, 1)], 32) for i in range(halves)]
    return [pack([sure(one_real(n, lane(a[i], j, w), size, by)) for j in range(count)], w) for i in range(halves)]


SECRET = re.compile(r"aes(e|d|mc|imc)|sha1(c|p|m|su0|su1)|sha256(h2?|su0|su1)")


def secret(n: str, d: list, a: list, b: list) -> list:
    """AES, SHA-1 and SHA-256: the two halves of the result. d: the register itself, a and b: the others."""
    part = (k(0, 4), k(1, 4))
    if n in ("aese", "aesd"):
        x = [op("^", p, q, 8) for p, q in zip(d, a)]
        return [call("aes_enclast" if n == "aese" else "aes_declast", *x, p) for p in part]
    if n == "aesmc":
        return [call("aes_step", *a, p, k(0, 4), k(0, 4), k(1, 4)) for p in part]
    if n == "aesimc":
        return [call("aes_imc", *a, p) for p in part]
    if n in ("sha256h", "sha256h2"):
        x, y = (a, d) if n[-1] == "2" else (d, a)
        return [call("sha256_four", *x, *y, *b, k(i + 2 * (n[-1] == "2"), 4)) for i in (0, 1)]
    if n == "sha256su0":
        return [fn("sha256_words0", d[0], d[1]), fn("sha256_words0", d[1], a[0])]
    if n == "sha256su1":                                                  # new words: d + sigma1(words 14, 15, then the two just made) + words 9 to 12
        low = call("sha256_words1", d[0], b[1], mix(high(a[0]), a[1], 32, False))
        return [low, call("sha256_words1", d[1], low, mix(high(a[1]), b[0], 32, False))]
    if n in ("sha1c", "sha1p", "sha1m"):
        return [call(f"sha1_{n[-1]}", *d, cut(a[0], 4), *b, p) for p in part]
    if n == "sha1su0":
        return [op("^", op("^", d[1], d[0], 8), b[0], 8), op("^", op("^", a[0], d[1], 8), b[1], 8)]
    if n == "sha1su1":
        return [call("sha1_words1", *d, *a, p) for p in part]
    raise Wrong


# ------------------------------------------------------------------------------------------------ ARM64
SHARED = re.compile(r"(cas|swp|ldadd|ldclr|ldeor|ldset|ldsmax|ldsmin|ldumax|ldumin|stadd|stclr|steor|stset|stsmax|stsmin|stumax|stumin)(a|l|al)?(b|h)?")
HOW = {"add": "add", "clr": "and", "eor": "xor", "set": "or", "smax": "smax", "smin": "smin", "umax": "umax", "umin": "umin"}


def several(text: str) -> tuple:
    """([registers], bits of a glass, halves, number of the glass or None) of {v30.8b-v31.8b}, {v1.s, v2.s}[1] and the like."""
    m = re.fullmatch(r"\{(.*)\}(?:\[(\d+)\])?", text)
    if not m:
        raise Wrong
    at = int(m[2]) if m[2] else None
    if "-" in m[1]:
        first, last = (shape(x.strip()) for x in m[1].split("-"))
        return [(first[0] + i) % 32 for i in range((last[0] - first[0]) % 32 + 1)], first[1], first[2], at
    regs = [shape(x.strip()) for x in m[1].split(",")]
    return [r[0] for r in regs], regs[0][1], regs[0][2], at


def shared(arch, n: str, ops: tuple) -> list | None:
    """Memory that other threads may change in between."""
    wide = [lambda v: zx(v, 8)]
    if m := re.fullmatch(r"(ld|st)(a|l)?xp", n):
        address, moved = arch.place(ops[-1])
        regs, names = [str(o) for o in ops[:-1]], [[] if "zr" in str(o) else [f"x{str(o)[1:]}"] for o in ops[:-1]]
        small = regs[-1][0] == "w"
        if m[1] == "ld":
            if small:
                parts = [(r, f) for r, f in zip(names, (lambda v: zx(cut(v, 4), 8), high)) if r]
                return [ask([r[0] for r, _ in parts], "load_linked64", [address], 8, [f for _, f in parts]), *moved]
            return [ask(names[0], "load_linked_pair", [address]), ask(names[1], "linked_second", []), *moved]
        a, b = arch.reg(regs[1]), arch.reg(regs[2])
        if small:
            from .risc_lift import joined
            return [ask(names[0], "store_linked64", [address, joined(a, b)], 4, wide[:len(names[0])]), *moved]
        return [ask(names[0], "store_linked_pair", [address, a, b], 4, wide[:len(names[0])]), *moved]
    if m := re.fullmatch(r"(ld|st)(a|l)?xr(b|h)?", n):
        address, moved = arch.place(ops[-1])
        regs = [str(o) for o in ops[:-1]]
        size = {"b": 1, "h": 2}.get(m[3] or "", 4 if regs[-1][0] == "w" else 8)
        gone = "zr" in regs[0]
        out = [] if gone else [f"x{regs[0][1:]}"]
        if m[1] == "ld":
            return [ask(out, f"load_linked{8 * size}", [address], size, wide[gone:]), *moved]
        return [ask(out, f"store_linked{8 * size}", [address, cut(arch.reg(regs[1]), size)], 4, wide[gone:]), *moved]
    if m := SHARED.fullmatch(n):
        address, _ = arch.place(ops[-1])
        regs = [str(o) for o in ops[:-1]]
        size = {"b": 1, "h": 2}.get(m[3] or "", 4 if regs[0][0] == "w" else 8)
        first = cut(arch.reg(regs[0]), size)
        result = regs[0] if m[1] == "cas" else regs[1] if len(regs) > 1 else "xzr"
        if m[1] == "cas":
            name, values = "cas", [address, first, cut(arch.reg(regs[1]), size)]
        elif m[1] == "swp":
            name, values = "swap", [address, first]
        else:
            name = HOW[m[1][2:]]
            values = [address, ("un", "~", first, size) if name == "and" else first]
        gone = "zr" in result
        return [ask([] if gone else [f"x{result[1:]}"], f"atomic_{name}{8 * size}", values, size, wide[gone:])]
    return None


def value(o: str):
    """The lowest bits of a register, as many as its name says; or one glass of it."""
    if m := re.fullmatch(r"([bhsd])(\d+)", str(o)):
        return cut(half(int(m[2])), {"b": 1, "h": 2, "s": 4, "d": 8}[m[1]])
    r, w, _, at = shape(str(o))
    if at is None:
        raise Wrong
    return lane(half(r, at * w >= 64), at * w % 64 // w, w)


def row_of(o: str) -> list:
    """Both halves of a register, or one of its glasses everywhere."""
    r, w, _, at = shape(o)
    return [half(r), half(r, True)] if at is None else [spread(value(o), w)] * 2


def fixed(o) -> bool:
    return isinstance(o, Imm) or str(o)[0] == "#"


def put64(r: int, row: list) -> list:
    return [("set", f"V{r}", row[0]), ("set", f"V{r}h", row[1] if len(row) > 1 else k(0, 8))]


def arm64(arch, step) -> list:
    from .risc_lift import SCALABLE
    if any(SCALABLE.match(str(o)) for o in step.operands):
        raise Wrong
    if (out := risc_new.arm64(arch, step)) is not None:
        return out
    if (out := risc_last.arm64(arch, step)) is not None:
        return out
    n, ops = step.name, step.operands
    if n == "svc":
        if not ops or number(ops[0]):
            raise Wrong
        return [ask(["x0"], "linux_call_arm64", [arch.reg(f"x{i}") for i in (8, 0, 1, 2, 3, 4, 5)])]
    if n == "clrex":
        return []
    if n == "mrs" and str(ops[1]) in ("fpcr", "fpsr"):
        return [ask([f"x{ops[0][1:]}"], f"read_{ops[1]}", [])]
    if n == "msr" and str(ops[0]) in ("fpcr", "fpsr"):
        return [ask([], f"set_{ops[0]}", [arch.reg(ops[1])])]
    if (out := shared(arch, n, ops)) is not None:
        return out
    first = str(ops[0])
    if n in ("ldr", "ldur", "str", "stur") and re.fullmatch(r"[bh]\d+", first):
        address, moved = arch.place(ops[1])
        return (put64(int(first[1:]), [zx(("load", address, 1 if first[0] == "b" else 2), 8)]) if n[0] == "l" else [("store", address, value(first))]) + moved
    if m := re.fullmatch(r"(ld|st)([234])(r?)", n):
        return mixed64(arch, ops, *m.groups())
    if m := re.fullmatch(r"crc32(c?)([bhwx])", n):
        size = {"b": 1, "h": 2, "w": 4, "x": 8}[m[2]]
        return arch.put(first, call(f"crc32{m[1]}_{8 * size}", arch.reg(ops[1]), zx(cut(arch.reg(ops[2]), size), 8), size=4))
    if first[0] in "wx":
        size = 4 if first[0] == "w" else 8
        if n == "cls":
            return arch.put(first, ("un", "__builtin_clrsb" + "ll" * (size == 8), arch.reg(ops[1]), size))
        if m := re.fullmatch(r"fcvt([nmpaz])([su])", n):
            a = value(ops[1])
            real, by = a[-1], number(ops[2]) if len(ops) > 2 else 0
            if real not in (4, 8):
                raise Wrong
            a = ("fl", "*", a, scale(by, real), real) if by else a
            a = a if m[1] == "z" else ("fl", ROUND[m[1]], a, a, real)
            return arch.put(first, ("un", f"{m[2]}{8 * size}_of{8 * real}", a, size))
        raise Wrong
    plain = int(re.search(r"\d+", first)[0])
    if SECRET.fullmatch(n):
        rows = [[half(int(re.search(r"\d+", str(o))[0]), h) for h in (False, True)] for o in ops]
        return put64(plain, secret(n, rows[0], rows[1], rows[2] if len(rows) > 2 else rows[1]))
    if n == "sha1h":
        return put64(plain, [zx(op("ror", value(ops[1]), k(2, 1), 4), 8)])
    if n in ("pmull", "pmull2") and first.endswith(".1q"):
        x, y = (half(int(re.search(r"\d+", o)[0]), n[-1] == "2") for o in ops[1:3])
        return put64(plain, [fn("clmul_lo", x, y), fn("clmul_hi", x, y)])
    d, w, halves, at = shape(first)
    if at is not None:
        raise Wrong
    if not halves:
        return put64(d, [zx(single64(n, ops, d, w), 8)])
    a = row_of(ops[1])
    if n in ("sdot", "udot") and "[" in ops[2]:
        r, at = re.fullmatch(r"v(\d+)\.4b\[(\d)\]", ops[2]).groups()
        rest = [[spread(lane(half(int(r), int(at) > 1), int(at) % 2, 32), 32)] * 2]
    else:
        rest = [o if fixed(o) else row_of(o) for o in ops[2:]]
    return put64(d, more(n, w, shape(ops[1])[1], halves, [half(d), half(d, True)], a, rest))


def mixed64(arch, ops, way: str, n: str, every: str) -> list:
    """Several trays whose glasses lie mixed in memory: a b c a b c ..."""
    regs, w, halves, at = several(str(ops[0]))
    address, moved = arch.place(ops[1])
    size, out = w // 8, []
    for i, r in enumerate(regs):
        spot = op("+", address, k(i * size, 8), 8)
        if at is not None:
            x, low = half(r, at * w >= 64), at * w % 64
            out.append(("store", spot, lane(x, low // w, w)) if way == "st" else ("set", x[1], placed(x, ("load", spot, size), low, w)))
        elif every:
            out += put64(r, [spread(("load", spot, size), w)] * halves)
        elif way == "ld":
            out += [ask([half(r, j)[1]], f"unmix{n}_{w}", [address, k(i, 4), k(j, 4)]) for j in range(halves)]
            out += [("set", half(r, True)[1], k(0, 8))] if halves == 1 else []
        else:
            out += [ask([], f"mix_to{n}_{w}", [address, half(r, j), k(i, 4), k(j, 4)]) for j in range(halves)]
    return out + moved


def single64(n: str, ops: tuple, d: int, w: int):
    """One number in a vector register."""
    a, old, size = value(ops[1]), [half(d), half(d, True)], w // 8
    by = number(ops[2]) if len(ops) > 2 and fixed(ops[2]) else 0
    if n == "fcvt":
        if w == 16 and a[-1] == 4:
            return cut(call("half_of32", a, size=4), 2)
        if a[-1] != 2 or w < 32:
            raise Wrong
        r = call("half_to32", zx(a, 4), size=4)
        return r if w == 32 else ("flt>", r, 8)
    if w >= 32 and a[-1] == size and (r := one_real(n, a, size, by)) is not None:
        return r
    if n in REAL and w >= 32:
        return call(f"{n}{w}", a, value(ops[2]), size=size)
    if n in NARROW:
        return cut(more(n, w, 2 * w, 1, old, [zx(a, 8), k(0, 8)], [Imm(by)])[0], size)
    if n not in TWO | set(ONE) | BY | {"suqadd", "usqadd", "facge", "facgt"}:
        raise Wrong
    rest = [] if len(ops) < 3 else [ops[2]] if fixed(ops[2]) else [[zx(value(ops[2]), 8)]]
    return cut(more(n, w, w, 1, old, [zx(a, 8)], rest)[0], size)


# ------------------------------------------------------------------------------------------------ 32-bit ARM
PAIRS = {"vqadd": "qadd", "vqsub": "qsub", "vhadd": "hadd", "vhsub": "hsub", "vrhadd": "rhadd", "vrshl": "rshl", "vqshl": "qshl", "vqrshl": "qrshl", "vrshr": "rshr", "vrsra": "rsra", "vqshrn": "qshrn", "vqrshrn": "qrshrn",
         "vqmovn": "qxtn", "vabal": "abal", "vabdl": "abdl"}
SAME = {"vqdmulh": "sqdmulh", "vqrdmulh": "sqrdmulh", "vcls": "cls", "vclz": "clz", "vqabs": "sqabs", "vqneg": "sqneg", "vqshlu": "sqshlu", "vrshrn": "rshrn", "vqshrun": "sqshrun", "vqrshrun": "sqrshrun", "vqmovun": "sqxtun",
        "vaddhn": "addhn", "vraddhn": "raddhn", "vsubhn": "subhn", "vrsubhn": "rsubhn", "vqdmull": "sqdmull", "vqdmlal": "sqdmlal", "vqdmlsl": "sqdmlsl", "vudot": "udot", "vsdot": "sdot", "vrecpe": "urecpe", "vrsqrte": "ursqrte"}
FLOATS = {"vabd": "fabd", "vmax": "fmax", "vmin": "fmin", "vrecps": "frecps_twice", "vrsqrts": "frsqrts_twice", "vrecpe": "frecpe", "vrsqrte": "frsqrte", "vacge": "facge", "vacgt": "facgt", "vacle": "facle", "vaclt": "faclt"}
LINKED = re.compile(r"(ld|st)(r|a|l)ex(b|h|d)?")
LANES = re.compile(r"(s|u|q|uq|sh|uh)(add|sub)(8|16)")
SIZES = {"b": 1, "h": 2, "d": 8}


def whole32(arch, step) -> list | None:
    """Instructions on the ordinary registers."""
    from .risc_lift import joined
    n, ops = step.name, step.operands
    if n == "svc":
        if not ops or number(ops[0]):
            raise Wrong
        return [ask(["r0"], "linux_call_arm", [arch.reg(f"r{i}") for i in (7, 0, 1, 2, 3, 4, 5)], 4)]
    if n == "clrex":
        return []
    if n == "vmrs" and str(ops[1]) == "fpscr" and "pc" not in str(ops[0]):
        return [ask([ops[0]], "read_fpscr", [], 4)]
    if n == "vmsr" and str(ops[0]) == "fpscr":
        return [ask([], "set_fpscr", [arch.reg(ops[1])], 4)]
    if m := LINKED.fullmatch(n):
        address, w = arch.place(ops[-1], step)[0], SIZES.get(m[3], 4)
        if m[1] == "ld":
            two = [lambda v: cut(v, 4), lambda v: cut(high(v), 4)]
            return [ask(ops[:2] if w == 8 else ops[:1], f"load_linked{8 * w}", [address], w, two if w == 8 else [lambda v: zx(v, 4)])]
        kept = joined(arch.reg(ops[1]), arch.reg(ops[2])) if w == 8 else cut(arch.reg(ops[1]), w)
        return [ask(ops[:1], f"store_linked{8 * w}", [address, kept], 4)]
    if m := re.fullmatch(r"crc32(c?)([bhw])", n):
        w = SIZES.get(m[2], 4)
        return arch.put(ops[0], call(f"crc32{m[1]}_{8 * w}", arch.reg(ops[1]), zx(cut(arch.reg(ops[2]), w), 8), size=4))
    if LANES.fullmatch(n):
        a, b = arch.reg(ops[1]), arch.reg(ops[2])
        kept = [("set", "GE", call(f"ge_{n}", a, b, size=4))] if n[:4] in ("sadd", "uadd", "ssub", "usub") else []
        return kept + arch.put(ops[0], call(f"each_{n}", a, b, size=4))
    if n == "sel":
        return arch.put(ops[0], call("choose_bytes", ("v", "GE", 4), arch.reg(ops[1]), arch.reg(ops[2]), size=4))
    if n in WHOLE:
        return arch.put(ops[0], call(f"whole_{n}", arch.reg(ops[1]), arch.reg(ops[2]), arch.reg(ops[3]) if len(ops) > 3 else k(0, 4), size=4))
    if n in ("usad8", "usada8"):
        r = call("byte_steps", arch.reg(ops[1]), arch.reg(ops[2]), size=4)
        return arch.put(ops[0], op("+", r, arch.reg(ops[3]), 4) if n[4] == "a" else r)
    if n in ("ssat", "usat"):
        return arch.put(ops[0], call(f"sat_{n[0]}", arch.last(ops, 2, step), k(number(ops[1]), 4), size=4))
    if n in ("ssat16", "usat16"):
        return arch.put(ops[0], call(f"sat_{n[0]}16", arch.reg(ops[2]), k(number(ops[1]), 4), size=4))
    if n in ("pkhbt", "pkhtb"):
        a, b = arch.reg(ops[1]), arch.last(ops, 2, step)
        top, low = (b, a) if n == "pkhbt" else (a, b)
        return arch.put(ops[0], op("|", op("&", low, k(0xFFFF, 4), 4), op("&", top, k(0xFFFF0000, 4), 4), 4))
    if n in ("uxtb16", "sxtb16", "uxtab16", "sxtab16"):
        plus = n[3] == "a"
        a = arch.last(ops, 2 if plus else 1, step)
        r = op("&", a, k(0xFF00FF, 4), 4) if n[0] == "u" else call("apart_s8", a, size=4)
        return arch.put(ops[0], call("add_halves", arch.reg(ops[1]), r, size=4) if plus else r)
    if n == "umaal" or re.fullmatch(r"smlal[bt][bt]|sml[as]ldx?", n):
        low, up, a, b = (arch.reg(o) for o in ops[:4])
        if n == "umaal":
            return [("pair", ops[0], ops[1], op("+", op("+", op("*", zx(a, 8), zx(b, 8), 8), zx(low, 8), 8), zx(up, 8), 8))]

        def part(x, top):
            return sx(cut(op(">>", x, k(16, 1), 4) if top else x, 2), 8)
        if n[:5] == "smlal" and n[5] in "bt":
            r = op("*", part(a, n[5] == "t"), part(b, n[6] == "t"), 8)
        else:
            cross = n[-1] == "x"
            r = op("-" if n[3] == "s" else "+", op("*", part(a, False), part(b, cross), 8), op("*", part(a, True), part(b, not cross), 8), 8)
        return [("pair", ops[0], ops[1], op("+", joined(low, up), r, 8))]
    return None


def list_of(text: str) -> tuple:
    """([numbers of the d registers], glass: None, a number, or "all") of {d16-d17}, {d16, d18}, {d14[2], d16[2]}, {d16[]-d17[]}."""
    body = text.strip("{}")
    glasses, regs = set(re.findall(r"\[(\d*)\]", body)), [int(x) for x in re.findall(r"d(\d+)", body)]
    if "-" in body:
        regs = list(range(regs[0], regs[-1] + 1))
    return regs, None if not glasses else "all" if glasses == {""} else int(glasses.pop())


def filled(e, v):
    """The expression e with its one open place ("?") filled."""
    return v if e == ("v", "?", 8) else tuple(filled(x, v) if type(x) is tuple else x for x in e)


def mixed32(arch, ops, way: str, n: int, w: int) -> list:
    regs, at = list_of(str(ops[0]))
    size, place = w // 8, ops[1]
    base, per, out = ("v", place.base, 4), len(regs) // n, []
    for i, r in enumerate(regs):
        spot, d = op("+", base, k(i // per * size, 4), 4), f"d{r}"
        if at == "all":
            out += arch.put(d, spread(("load", spot, size), w))
        elif at is not None:
            out += arch.put(d, placed(arch.real_reg(d), ("load", spot, size), at * w, w)) if way == "ld" else [("store", spot, lane(arch.real_reg(d), at, w))]
        elif way == "ld":
            sets = arch.put(d, ("v", "?", 8))
            out.append(ask([x[1] for x in sets], f"unmix{n}_{w}", [base, k(i // per, 4), k(i % per, 4)], 8, [lambda v, e=x[2]: filled(e, v) for x in sets]))
        else:
            out.append(ask([], f"mix_to{n}_{w}", [base, arch.real_reg(d), k(i // per, 4), k(i % per, 4)]))
    if place.mode == "post" and place.index:
        out.append(("set", place.base, op("+", base, arch.reg(place.index), 4)))
    elif place.mode:
        out.append(("set", place.base, op("+", base, k(n * size if at is not None else 8 * len(regs), 4), 4)))
    return out


def single32(arch, name: str, kind: str, ops: tuple) -> list:
    """One number in a register of the floating point unit."""
    from .risc_lift import from_int, if_
    first, letter, real = str(ops[0]), kind[:1], 8 if "f64" in kind else 4
    if m := re.fullmatch(r"vrint([nximpzar])", name):
        a = arch.real_reg(ops[1])
        return arch.put(first, ("fl", ROUND[m[1]], a, a, real))
    if (m := re.fullmatch(r"vcvt([anmpr])", name)) and len(ops) == 2:
        a = arch.real_reg(ops[1])
        return arch.put(first, ("un", f"{letter}32_of{8 * real}", ("fl", ROUND[m[1]], a, a, real), 4))
    if name[:4] == "vsel":
        return arch.put(first, if_(("cond", name[4:]), arch.real_reg(ops[1]), arch.real_reg(ops[2]), real))
    if name == "vcvt" and len(ops) == 3 and "16" not in kind:              # numbers with a fixed point
        to, frm = kind.split(".")
        by, a = number(ops[2]), arch.real_reg(first)
        if to[0] == "f":
            return arch.put(first, ("fl", "*", from_int(cut(a, 4), real, frm[0] == "s"), scale(-by, real), real))
        r = ("un", f"{to[0]}32_of{8 * real}", ("fl", "*", a, scale(by, real), real), 4)
        return arch.put(first, r if real == 4 else (sx if to[0] == "s" else zx)(r, 8))
    raise Wrong


def arm32(arch, step) -> list:
    if (out := risc_new.arm32(arch, step)) is not None:
        return out
    if (out := risc_last.arm32(arch, step)) is not None:
        return out
    if (out := whole32(arch, step)) is not None:
        return out
    ops = step.operands
    name, _, kind = step.name.partition(".")
    if name in ("vmrs", "vmsr") or not ops or name[0] not in "vas":
        raise Wrong
    letter, w = kind[:1] if not kind[:1].isdigit() else "", int((re.search(r"\d+", kind) or [64])[0])
    first = str(ops[0])

    def row(o) -> list:
        m = re.fullmatch(r"([dq])(\d+)(?:\[(\d+)\])?", str(o))
        if not m:
            raise Wrong
        values = [arch.real_reg(f"d{i}") for i in ([int(m[2])] if m[1] == "d" else [2 * int(m[2]), 2 * int(m[2]) + 1])]
        return [spread(lane(values[0], int(m[3]), w), w)] * 2 if m[3] else values

    def put(values: list) -> list:
        at = int(first[1:])
        return [x for i, e in enumerate(values) for x in arch.put(f"d{2 * at + i if first[0] == 'q' else at}", e)]
    if m := re.fullmatch(r"v(ld|st)([234])", name):
        return mixed32(arch, ops, m[1], int(m[2]), w)
    if SECRET.fullmatch(name):
        rows = [row(o) for o in ops]
        return put(secret(name, rows[0], rows[1], rows[2] if len(rows) > 2 else rows[1]))
    if name == "sha1h":
        return put([zx(op("ror", cut(row(ops[1])[0], 4), k(2, 1), 4), 8), k(0, 8)])
    if name in ("vtbl", "vtbx"):
        regs, index, r = list_of(str(ops[1]))[0], row(ops[2])[0], None
        for j, t in enumerate(regs):
            part = fn("pick8", arch.real_reg(f"d{t}"), op("^", index, each(8 * j, 8), 8))
            r = part if r is None else op("|", r, part, 8)
        if name == "vtbx":                                                # a number too large leaves the old byte
            r = op("|", r, op("&", row(ops[0])[0], ("un", "~", fn("gtu8", each(8 * len(regs), 8), index), 8), 8), 8)
        return put([r])
    if name in ("vcvtb", "vcvtt"):
        if kind not in ("f32.f16", "f16.f32"):
            raise Wrong
        a, top = arch.real_reg(ops[1]), name[-1] == "t"
        if kind == "f32.f16":
            return arch.put(first, call("half_to32", zx(cut(op(">>", a, k(16, 1), 4) if top else a, 2), 4), size=4))
        r, old = op("&", call("half_of32", a, size=4), k(0xFFFF, 4), 4), arch.real_reg(first)
        return arch.put(first, op("|", op("<<", r, k(16, 1), 4), op("&", old, k(0xFFFF, 4), 4), 4) if top else op("|", op("&", old, k(0xFFFF0000, 4), 4), r, 4))
    if name == "vcvt" and kind == "f32.f16":
        a = row(ops[1])[0]
        return put([pack([call("calm32", call("half_to32", zx(lane(a, i + j, 16), 4), size=4), size=4) for j in (0, 1)], 32) for i in (0, 2)])
    if name == "vcvt" and kind == "f16.f32":
        return put([pack([cut(call("half_of32", call("calm32", lane(x, i, 32), size=4), size=4), 2) for x in row(ops[1]) for i in (0, 1)], 16)])
    if first[0] == "s" or "f64" in kind:
        return single32(arch, name, kind, ops)
    count, old = 2 if first[0] == "q" else 1, row(first)
    if letter == "p" and name == "vmull":
        a, b = row(ops[1])[0], row(ops[2])[0]
        return put([fn("clmul_lo", a, b), fn("clmul_hi", a, b)] if w == 64 else more("pmull", 16, 8, 2, old, [a, a], [[b, b]]))
    if letter == "p":
        what = "pmul" if name == "vmul" else None
    elif name == "vcvt" and len(ops) == 3 and kind in ("f32.s32", "f32.u32", "s32.f32", "u32.f32"):
        what, w = kind[4] + "cvtf" if letter == "f" else "fcvtz" + letter, 32
    elif m := re.fullmatch(r"vcvt([anmp])", name):
        what, w = f"fcvt{m[1]}{letter}", 32
    elif (m := re.fullmatch(r"vrint([nxmpza])", name)) and kind == "f32":
        what = f"frint{m[1]}"
    elif letter == "f":
        what = FLOATS.get(name) if w == 32 else None
    else:
        what = letter + PAIRS[name] if name in PAIRS and letter in ("s", "u") else SAME.get(name)
    if not what:
        raise Wrong
    if len(ops) == 2 and what not in {*ONE, *NARROW, "frecpe", "frsqrte", "urecpe", "ursqrte"} and not what.startswith(("fcvt", "frint")):
        ops = first, first, ops[1]
    if what in ("sdot", "udot"):
        w = 32                                                            # one glass: four small numbers together
    calm = letter == "f" and (lambda x: pack([call("calm32", lane(x, i, 32), size=4) for i in (0, 1)], 32)) if what in ("facge", "facgt", "facle", "faclt") else None
    a, rest = row(ops[1]), [o if fixed(o) else row(o) for o in ops[2:]]
    if calm:
        a, rest = [calm(x) for x in a], [[calm(x) for x in r] for r in rest]
    if letter == "f" and f"neon_{what}" in REAL:
        what = f"neon_{what}"
    if what in ("sabdl", "uabdl"):
        rows = [[widened(x[0], w, what[0] == "s", h) for h in (False, True)] for x in (a, rest[0])]
        return put([sure(both(what[:4], 2 * w, p, q, None)) for p, q in zip(*rows)])
    long = what in ("sabal", "uabal", "sqdmull", "sqdmlal", "sqdmlsl")
    small = what in NARROW or what.endswith("hn")
    out_w = 2 * w if long else w // 2 if small else 32 if what in ("sdot", "udot") else w
    return put(more(what, out_w, w, count, old, a * 2 if len(a) == 1 else a, rest))
