"""The rarer vector instructions for the pseudo-C of x86 code (rx-09, gap G68). Nothing is run.

Analogy: vectors.py knows the everyday kitchen tools; this is the drawer with the special ones: the cherry stoner, the egg slicer. Each one becomes a call
of a small helper function with a telling name (pick32of4, aes_enc, mulhu16); the text of the helpers is in vector_helpers.py.

The older registers of 64 bits (mm0 to mm7) are read too. They share their place with the x87 unit; code that uses both at once is not followed.

vfixupimm, vp2intersect, vdbpsadbw, 3DNow! and the rest of AMD's XOP are in vectors_last.py.
"""
from __future__ import annotations

import re

from . import vectors_last
from .disasm import Mem

WIDTH = {"b": 8, "w": 16, "d": 32, "q": 64}
SIGNS = {"add": "+", "sub": "-"}
PARTWISE = {  # instruction: helper for one part of 64 bits of both operands
    "pmulhuw": "mulhu16", "pmulhw": "mulhs16", "pmulhrsw": "mulhr16", "pmaddwd": "madd16", "pmaddubsw": "madd8", "pavgb": "avg8", "pavgw": "avg16", "psadbw": "sad8",
    "pmultishiftqb": "multishift8", "gf2p8mulb": "gf_mul8", "pdpbusd": "dot8", "pdpwssd": "madd16",
    **{f"p{n}{w}": f"{h}{WIDTH[w]}" for n, h in (("adds", "addsat"), ("subs", "subsat"), ("addus", "adduat")) for w in "bw"},
    **{f"psign{w}": f"sign{WIDTH[w]}" for w in "bwd"},
    **{f"ps{n}v{w}": f"{h}v{WIDTH[w]}" for n, h in (("ll", "shl"), ("rl", "shr"), ("ra", "sar")) for w in "wdq"},
    **{f"pro{n}v{w}": f"ro{n}v{WIDTH[w]}" for n in "lr" for w in "dq"}}
ALONE = {**{f"pabs{w}": f"abs{WIDTH[w]}" for w in "bwdq"}, **{f"popcnt{w}": f"ones{WIDTH[w]}" for w in "bwdq"}, "plzcntd": "zeros32", "plzcntq": "zeros64"}
BOTH_HALVES = {"phaddw": "hadd16", "phaddd": "hadd32", "phaddsw": "haddsat16", "phsubw": "hsub16", "phsubd": "hsub32", "phsubsw": "hsubsat16", "haddps": "haddf", "hsubps": "hsubf"}
ORDER = {"132": (0, 2, 1), "213": (1, 0, 2), "231": (1, 2, 0)}
NEAR, EVEN = "__builtin_rint", "__builtin_roundeven"                       # rounded as the program has set it; to the nearest even one
TURN = {0: EVEN, 1: "floor", 2: "ceil", 3: "trunc"}


class More(vectors_last.Last):
    """A part of vectors.Vectors: called for what that file does not know."""

    @staticmethod
    def fn(name: str, *parts, size: int = 8):
        return "fn", name, *parts, size

    def ask(self, name: str, values: list, size: int = 8):
        """A call of a helper that reads or changes memory, so its place in the order matters."""
        self.settle(name)
        self.temps += 1
        self.out.append(["call", f"t{self.temps}", name, values, f"u{8 * size}"])
        return "v", f"t{self.temps}", size

    def whole(self, row: list, size: int) -> list:
        """Parts of 32 bits back to parts of 64."""
        return [self.join(row[i], row[i + 1]) for i in range(0, len(row), 2)] if size == 4 else row

    def rows_of(self, o, count: int, size: int) -> list:
        return self.pieces(self.halves(o, count), 4) if size == 4 else self.halves(o, count)

    def by_pieces(self, first, make, operands, count: int, size: int, vex: bool):
        self.fill(first, self.whole([make(*t) for t in zip(*(self.rows_of(o, count, size) for o in operands))], size), vex)

    def glue(self, row: list, bits: int):
        e = row[0]
        for i, p in enumerate(row[1:], 1):
            e = self.op("|", e, self.op("<<", p, self.k(bits * i, 1), 8), 8)
        return e

    def stores(self, first, row: list):
        """A row of 64-bit parts goes to memory; the last one may be smaller."""
        to = self.address(first)
        for i, e in enumerate(row):
            if 8 * i < first.size:
                self.out.append(["store", self.op("+", to, self.k(8 * i, self.w), self.w), self.cut(e, min(8, first.size - 8 * i))])

    def narrowed(self, name: str, o) -> list:
        """vpmovdb and its family: every part becomes smaller, cut off or (s, us) limited."""
        m = re.fullmatch(r"pmov(s|us)?([wdq])([bwd])", name)
        f, t = WIDTH[m[2]], WIDTH[m[3]]
        per = 64 * t // f
        made = [self.fn(f"low{(m[1] or '')[:1]}{f}to{t}", p) for p in self.halves(o, self.COUNT[o[0]])]
        return [self.glue(made[i:i + 64 // per], per) for i in range(0, len(made), 64 // per)]

    def fused(self, opposite, sign: str, size: int):
        top = self.k(1 << 8 * size - 1, size)

        def make(x, y, z):
            return "fma", self.op("^", x, top, size) if opposite else x, y, self.op("^", z, top, size) if sign == "sub" else z, size
        return make

    # ------------------------------------------------------------------------------------------------ rounding, gather, compress
    def rounded(self, name: str, ops, how: str) -> bool:
        """An instruction that says itself how its result is rounded: down, up, to zero."""
        if m := re.fullmatch(r"cvt(s[sd])2(si|usi)", name):
            size, n = 8 if m[1] == "sd" else 4, self._size(ops[0])
            e = ("fl", {"down": "floor", "up": "ceil", "zero": "trunc"}[how], self.low(ops[1], size), self.k(0, size), size)
            self.put(ops[0], ("trunc", e, n) if m[2] == "si" else self.fn(f"tou{8 * n}", ("flt>", e, 8) if size == 4 else e, size=n))
            return True
        size = 8 if name[-1] == "d" else 4
        if m := re.fullmatch(r"(add|sub|mul|div|sqrt)([ps])[sd]", name):
            args, one, above = ops[-1:] if m[1] == "sqrt" else ops[1:], m[2] == "s", ops[1]

            def make(*t):
                return self.fn(f"{m[1]}{8 * size}_{how}", *t, size=size)
        elif m := re.fullmatch(r"f(n?)m(add|sub)(132|213|231)([ps])[sd]", name):
            args, one, above, plain = [ops[i] for i in ORDER[m[3]]], m[4] == "s", ops[0], self.fused(m[1], m[2], size)

            def make(*t):
                return self.fn(f"fma{8 * size}_{how}", *plain(*t)[1:4], size=size)
        else:
            raise self.Plain
        if one:
            self.put_low(ops[0], make(*(self.low(o, size) for o in args)), above, True)
        else:
            self.by_pieces(ops[0], make, args, self.COUNT[ops[0][0]], size, True)
        return True

    def places(self, o, by: int, lanes: int) -> list:
        """The addresses of a gather or scatter: base + part of a vector register * scale."""
        if self.w == 4:
            raise self.Plain
        base = self.small(self.address(Mem(o.size, o.base, None, 1, o.disp, o.seg, o.target, o.wide, o.shown)))
        row = self.pieces(self.halves(o.index, self.COUNT[o.index[0]]), by)[:lanes]
        return [self.temp(self.op("+", base, self.op("*", self.sx(e, 8), self.k(o.scale, 8), 8), 8)) for e in row]

    def bit(self, mask, i: int):
        return self.op("&", self.op(">>", mask, self.k(i, 1), 8), self.k(1, 8), 8)

    def gather(self, name: str, ops, chosen=None) -> bool:
        """vgatherdps and its family: every part comes from its own address; only the chosen ones are read."""
        m = re.fullmatch(r"p?gather([dq])([dqp])([sd]?)", name)
        by, size = 4 if m[1] == "d" else 8, 8 if m[2] == "q" or m[3] == "d" else 4
        first, o = ops[0], ops[1]
        count = self.COUNT[first[0]]
        total = 8 * count // size
        lanes = min(total, 8 * self.COUNT[o.index[0]] // by)
        old, mask, out = self.pieces(self.halves(first, count), size), self.mask(chosen) if chosen else None, []
        marks = None if chosen else self.pieces(self.halves(ops[2], count), size)
        for i, at in enumerate(self.places(o, by, lanes)):
            c = ("rel", "!=", self.bit(mask, i), self.k(0, 8), False) if chosen else ("rel", "<", marks[i], self.k(0, size), True)
            out.append(self.temp(("if", c, ("load", at, size), old[i], size)))
        self.fill(first, self.whole(out + [self.k(0, size)] * (total - lanes), size), True)
        if chosen:
            self.set_mask(chosen, self.k(0, 8))
        else:
            self.fill(ops[2], [self.k(0, 8)] * 2, True)
        return True

    def scatter(self, name: str, ops) -> bool:
        m = re.fullmatch(r"p?scatter([dq])([dqp])([sd]?)", name)
        by, size = 4 if m[1] == "d" else 8, 8 if m[2] == "q" or m[3] == "d" else 4
        to, chosen, count = ops[0], re.search(r"k[1-7]", ops[0].extra)[0], self.COUNT[ops[1][0]]
        lanes = min(8 * count // size, 8 * self.COUNT[to.index[0]] // by)
        row, mask = self.pieces(self.halves(ops[1], count), size), self.mask(chosen)
        for i, at in enumerate(self.places(to, by, lanes)):
            self.ask(f"put{8 * size}if", [self.bit(mask, i), at, row[i]])
        self.set_mask(chosen, self.k(0, 8))
        return True

    def squeeze(self, name: str, ops, chosen, zero: bool) -> bool:
        """vcompress: the chosen parts move together; vexpand: the other way round."""
        m = re.fullmatch(r"p?(compress|expand)(p?)([bwdqs])", name)
        w = {"b": 8, "w": 16, "d": 64 if m[2] else 32, "q": 64, "s": 32}[m[3]]
        first, other = ops
        if type(first) is Mem:
            row, under = self.halves(other, self.COUNT[other[0]]), re.search(r"k[1-7]", first.extra)
            self.ask(f"squeeze_to{w}of{len(row)}", [self.address(first), self.mask(under[0]) if under else self.k(-1, 8), *row])
            return True
        count = self.COUNT[first[0]]
        mask = self.temp(self.op("&", self.mask(chosen) if chosen else self.k(-1, 8), self.k((1 << 64 * count // w) - 1, 8), 8))
        old = [self.k(0, 8)] * count if zero or not chosen else self.halves(first, count)
        if type(other) is Mem:
            at = self.address(other)
            self.fill(first, [self.ask(f"unsqueeze_from{w}of{count}", [at, mask, self.k(i, 4), old[i]]) for i in range(count)], True)
        else:
            row = [self.small(e) for e in self.halves(other, count)]
            self.fill(first, [self.fn(f"{'un' if m[1] == 'expand' else ''}squeeze{w}of{count}", mask, self.k(i, 4), old[i], *row) for i in range(count)], True)
        return True

    # ------------------------------------------------------------------------------------------------ registers of 64 bits
    def narrow_tray(self, name: str, args, imm) -> bool:
        """mm0 to mm7: the instructions that mix the parts of both operands. False: the usual way fits."""
        first, k, op = args[0], self.k, self.op
        a, b = args[0], args[-1]
        if not re.match(r"pack|punpck|palignr", name):
            return False
        x = self.half(a, 0)
        y = self.half(b, 0) if self.is_vector(b) else self.zx(self.read(b), 8)
        if m := re.fullmatch(r"pack([us])s(wb|dw)", name):
            e = self.fn(f"pack{m[1]}{16 if m[2] == 'wb' else 32}", x, y)
        elif m := re.fullmatch(r"punpck([lh])(bw|wd|dq)", name):
            if m[2] == "dq":
                e = self.join(*(self.pieces([p], 4)[m[1] == "h"] for p in (x, y)))
            else:
                e = self.fn(f"mix{'lo' if m[1] == 'l' else 'hi'}{8 if m[2] == 'bw' else 16}", x, y)
        elif name == "palignr":
            n = 8 * min(imm, 16)
            e = y if not n else op("|", op(">>", y, k(n, 1), 8), op("<<", x, k(64 - n, 1), 8), 8) if n < 64 else op(">>", x, k(n - 64, 1), 8) if n < 128 else k(0, 8)
        else:
            raise self.Plain
        self.fill(first, [e], False)
        return True

    # ------------------------------------------------------------------------------------------------ everything else
    def rare(self, name: str, ops, args, a, b, imm, count: int, rows: int, vex: bool) -> bool:
        for part in (self._xop, self._calculations, self._orders, self._conversions, self._ciphers, self._memory, self._last):
            if part(name, ops, args, a, b, imm, count, rows, vex):
                return True
        raise self.Plain

    def _xop(self, name, ops, args, a, b, imm, count, rows, vex) -> bool:
        """AMD's XOP (rx-18): the count of a rotate or shift is the low byte of each part, with a sign (below 0: to the right)."""
        fn, k, op, first = self.fn, self.k, self.op, ops[0]
        if m := re.fullmatch(r"p(rot|shl|sha)([bwdq])", name):
            w = WIDTH[m[2]]
            if imm is not None:
                if m[1] != "rot" or len(args) != 2:
                    return False
                counts = [k(sum((imm & w - 1) << i for i in range(0, 64, w)), 8)] * count
            elif len(args) == 3:
                counts = self.halves(args[2], count)
            else:
                return False
            self.fill(first, [fn(f"xop_{m[1]}{w}", p, q) for p, q in zip(self.halves(args[1], count), counts)], vex)
        elif m := re.fullmatch(r"pcom(lt|le|gt|ge|eq|neq|false|true)?(u?)([bwdq])", name):
            how = m[1] or ("lt", "le", "gt", "ge", "eq", "neq", "false", "true")[(imm or 0) & 7]
            if len(args) != 3 or (m[1] is None) == (imm is None):
                return False
            helper = f"xop_com{how}{'u' if m[2] else 'i'}{WIDTH[m[3]]}"
            self.fill(first, [fn(helper, p, q) for p, q in zip(self.halves(args[1], count), self.halves(args[2], count))], vex)
        elif name == "pcmov" and len(args) == 4:
            x, y, s = (self.halves(o, count) for o in args[1:])
            self.fill(first, [op("|", op("&", p, c, 8), op("&", q, ("un", "~", c, 8), 8), 8) for p, q, c in zip(x, y, s)], vex)
        elif (m := re.fullmatch(r"ph(add|sub)(u?)([bwd])([wdq])", name)) and len(args) == 2 and (m[1] == "add" or not m[2]):
            helper = f"xop_h{m[1]}{'u' if m[2] else 'i'}{WIDTH[m[3]]}_{WIDTH[m[4]]}"
            if WIDTH[m[4]] <= WIDTH[m[3]] or m[1] == "sub" and WIDTH[m[4]] != 2 * WIDTH[m[3]]:
                return False
            self.fill(first, [fn(helper, p, k(0, 8)) for p in self.halves(args[1], count)], vex)
        elif (m := re.fullmatch(r"pmacs(s?)(ww|dd)", name)) and len(args) == 4:
            helper = f"xop_macs{m[1]}{16 if m[2] == 'ww' else 32}"
            self.fill(first, [fn(helper, *t) for t in zip(*(self.halves(o, count) for o in args[1:]))], vex)
        else:
            return False
        return True

    def _calculations(self, name, ops, args, a, b, imm, count, rows, vex) -> bool:
        k, op, cut, fn, first = self.k, self.op, self.cut, self.fn, ops[0]
        size = {"d": 8, "s": 4}.get(name[-1], 8)
        zero = k(0, 8)
        if name in PARTWISE:
            made = [fn(PARTWISE[name], p, q) for p, q in zip(self.halves(a, count), self.halves(b, count))]
            self.fill(first, [fn("add32", p, q) for p, q in zip(self.halves(first, count), made)] if name[:3] == "pdp" else made, vex)
        elif name in ALONE:
            self.fill(first, [fn(ALONE[name], p, zero) for p in self.halves(args[1], count)], vex)
        elif name in BOTH_HALVES or name in ("haddpd", "hsubpd"):
            x, y = self.halves(a, count), self.halves(b, count)
            pairs = [(x[0], y[0])] if count == 1 else [row[i:i + 2] for i in range(0, count, 2) for row in (x, y)]
            self.fill(first, [fn(BOTH_HALVES[name], *t) if name in BOTH_HALVES else ("fl", SIGNS[name[1:4]], *t, 8) for t in pairs], vex)
        elif name in ("addsubps", "addsubpd"):
            x, y = self.rows_of(a, count, size), self.rows_of(b, count, size)
            self.fill(first, self.whole([("fl", "+" if i % 2 else "-", p, q, size) for i, (p, q) in enumerate(zip(x, y))], size), vex)
        elif name == "sqrtps":
            self.by_pieces(first, lambda p: ("fl", "sqrt", p, k(0, 4), 4), args[1:], count, 4, vex)
        elif m := re.fullmatch(r"fm(addsub|subadd)(132|213|231)p[sd]", name):
            how = self.fused("", "add", size), self.fused("", "sub", size)
            three = [self.rows_of(args[i], count, size) for i in ORDER[m[2]]]
            self.fill(first, self.whole([how[(i % 2 == 0) == (m[1] == "addsub")](*t) for i, t in enumerate(zip(*three))], size), vex)
        elif (m := re.fullmatch(r"f(n?)m(add|sub)([ps])[sd]", name)) and len(args) == 4:            # the form of AMD with four operands
            make = self.fused(m[1], m[2], size)
            if m[3] == "s":
                self.fill(first, [self.zx(make(*(self.low(o, size) for o in args[1:])), 8), zero], vex)
            else:
                self.by_pieces(first, make, args[1:], count, size, vex)
        elif name in ("pdpbusds", "pdpwssds"):
            self.fill(first, [fn("dotsat8" if name[3] == "b" else "dotsat16", *t) for t in zip(self.halves(first, count), self.halves(a, count), self.halves(b, count))], vex)
        elif name in ("pmadd52luq", "pmadd52huq"):
            self.fill(first, [op("+", o, fn("mul52lo" if name[7] == "l" else "mul52hi", p, q), 8) for o, p, q in zip(self.halves(first, count), self.halves(a, count), self.halves(b, count))], vex)
        elif name == "pmuldq":
            self.fill(first, [op("*", self.sx(cut(p, 4), 8), self.sx(cut(q, 4), 8), 8) for p, q in zip(self.halves(a, count), self.halves(b, count))], vex)
        elif name == "mpsadbw":
            x, y = self.halves(a, count), self.halves(b, count)
            self.fill(first, [fn("mpsad8", *x[i:i + 2], *y[i:i + 2], k(imm >> 3 * (i // 2) & 7, 8), k(j, 4)) for i in range(0, count, 2) for j in (0, 1)], vex)
        elif name == "phminposuw":
            self.fill(first, [fn("minpos16", *self.halves(args[1], 2)), zero], vex)
        elif name in ("dpps", "dppd"):
            x, y, out = self.halves(a, count), self.halves(b, count), []
            for i in range(0, count, 2):
                if name == "dppd":
                    e = self.temp(("fl", "+", *(("fl", "*", x[i + j], y[i + j], 8) if imm >> 4 + j & 1 else zero for j in (0, 1)), 8))
                    out += [e if imm >> j & 1 else zero for j in (0, 1)]
                else:
                    e = self.temp(fn("dot32f", *x[i:i + 2], *y[i:i + 2], k(imm >> 4, 8), size=4))
                    out += self.whole([e if imm >> j & 1 else k(0, 4) for j in range(4)], 4)
            self.fill(first, out, vex)
        elif m := re.fullmatch(r"ps(ll|rl|ra)([wdq])", name):
            n, how = WIDTH[m[2]], {"ll": "shl", "rl": "shr", "ra": "sar"}[m[1]]
            x = self.halves(args[0] if len(args) < 3 else args[1], count)
            if imm is not None:
                how, c = (how, k(min(imm, n - 1), 8)) if m[1] == "ra" or imm < n else (None, None)
            else:
                how, c = how + "all", self.small(self.halves(args[-1], min(2, count))[0])
            self.fill(first, [fn(f"{how}{n}", p, c) if how else zero for p in x], vex)
        elif m := re.fullmatch(r"psh([lr])d(v?)([wdq])", name):
            n = WIDTH[m[3]]
            c = self.halves(args[2], count) if m[2] else [k(sum((imm & n - 1) << i for i in range(0, 64, n)), 8)] * count
            x, y = (self.halves(o, count) for o in (args[:2] if m[2] else args[1:3]))
            self.fill(first, [fn(f"funnel_{m[1]}{n}", *t) for t in zip(x, y, c)], vex)
        elif m := re.fullmatch(r"cmp([a-z]+?(?:_[ou][qs])?)p[sd]", name):
            self.by_pieces(first, lambda p, q: ("if", self._compared(m[1], p, q, size), k(-1, size), k(0, size), size), (a, b), count, size, vex)
        elif name in ("testps", "testpd"):
            top, both, carry = k((1 << 63) | (1 << 31 if size == 4 else 0), 8), zero, zero
            for p, q in zip(self.halves(args[0], count), self.halves(args[1], count)):
                both = op("|", both, op("&", op("&", p, q, 8), top, 8), 8)
                carry = op("|", carry, op("&", op("&", ("un", "~", p, 8), q, 8), top, 8), 8)
            self.flags = "zero", 8, self.small(both), self.small(carry)
        elif m := re.fullmatch(r"pcmp([ie])str([im])", name):
            own = m[1] == "i"                                                  # i: a text ends at its first 0; e: the lengths are in eax and edx
            lengths = [k(0, 4), k(0, 4)] if own else [self.get("eax"), self.get("edx")]
            found = self.temp(fn("string_match", *self.halves(args[0], 2), *self.halves(args[1], 2), *lengths, k(imm | 0x100 * own, 4)))
            if m[2] == "i":
                self.put("ecx", self.temp(fn("match_at", found, k(imm, 4), size=4)))
            else:
                self.fill("xmm0", [fn("match_mask", found, k(imm, 4), k(i, 4)) for i in (0, 1)], vex)
            self.flags = "eflags", 2, self.temp(cut(op(">>", found, k(32, 1), 8), 2)), k(0, 2)
        elif name in ("pmovmskb", "movmskps", "movmskpd"):
            n, e = {"b": 8, "s": 32, "d": 64}[name[-1]], zero
            for i, p in enumerate(self.halves(args[1], count)):
                e = op("|", op("<<", fn(f"tops{n}", p, zero), k(i * 64 // n, 1), 8), e, 8)
            self.put(first, cut(e, self._size(first)))
        else:
            return False
        return True

    def _orders(self, name, ops, args, a, b, imm, count, rows, vex) -> bool:
        k, op, cut, fn, first = self.k, self.op, self.cut, self.fn, ops[0]
        size = {"d": 8, "s": 4}.get(name[-1], 8)
        if name == "pshufb":
            x, order = self.halves(a, count), self.halves(b, count)
            if count == 1:
                made = [fn("shuffle8", op("&", order[0], k(0x8787878787878787, 8), 8), x[0], k(0, 8))]
            else:
                x = [self.small(e) for e in x]
                made = [fn("shuffle8", order[i], x[i - i % 2], x[i - i % 2 + 1]) for i in range(count)]
            self.fill(first, made, vex)
        elif name in ("pshuflw", "pshufhw", "pshufw"):
            self.fill(first, [p if name != "pshufw" and i % 2 != (name == "pshufhw") else fn("order16", p, k(imm, 8)) for i, p in enumerate(self.halves(args[1], count))], vex)
        elif name == "permilps" and imm is not None:
            return self.tray("vpshufd", ops)
        elif name in ("permilps", "permilpd"):
            x, order = [self.small(e) for e in self.halves(a, count)], self.halves(b, count)
            self.fill(first, [fn("pick32of2" if size == 4 else "pick64of2", e if size == 4 else op(">>", e, k(1, 1), 8), x[i - i % 2], x[i - i % 2 + 1]) for i, e in enumerate(order)], vex)
        elif (m := re.fullmatch(r"perm([ti]2)?(p[sd]|[bwdq])", name)) and imm is None:
            w = {"ps": 32, "pd": 64}.get(m[2]) or WIDTH[m[2]]
            if m[1]:
                order, one = (first, args[1]) if m[1][0] == "i" else (args[1], first)
                row, order = self.halves(one, count) + self.halves(args[2], count), self.halves(order, count)
            else:
                order, row = self.halves(args[1], count), self.halves(args[2], count)
            row, order = [self.small(e) for e in row], [self.small(e) for e in order]
            self.fill(first, [fn(f"pick{w}of{len(row)}", e, *row) for e in order], vex)
        elif name in ("perm2i128", "perm2f128"):
            row = self.halves(a, 4) + self.halves(b, 4)
            self.fill(first, [k(0, 8) if imm >> i & 8 else row[2 * (imm >> i & 3) + j] for i in (0, 4) for j in (0, 1)], vex)
        elif name in ("broadcastf128", "broadcasti128"):
            self.fill(first, self.halves(args[1], 2) * (rows // 2), vex)
        elif name in ("broadcastf32x2", "broadcasti32x2"):
            self.fill(first, [self.half(args[1], 0) if self.is_vector(args[1]) else self.read(args[1])] * rows, vex)
        elif name in ("movshdup", "movsldup"):
            high = name[4] == "h"
            self.fill(first, [self.join(p[high], p[high]) for e in self.halves(args[1], count) for p in [self.pieces([e], 4)]], vex)
        elif name == "movddup":
            x = self.halves(args[1], count)
            self.fill(first, [x[i - i % 2] for i in range(count)], vex)
        elif name == "insertps":
            x = self.pieces(self.halves(a, 2), 4)
            x[imm >> 4 & 3] = self.pieces(self.halves(b, 2), 4)[imm >> 6] if self.is_vector(b) else self.low(b, 4)
            self.fill(first, self.whole([k(0, 4) if imm >> i & 1 else p for i, p in enumerate(x)], 4), vex)
        elif (m := re.fullmatch(r"pextr([bwdq])|extractps", name)) and imm is not None:
            n, row = {"b": 1, "w": 2, "q": 8}.get(m[1], 4), self.halves(args[1], count)
            at = imm % (8 * count // n) * n
            e = cut(op(">>", row[at // 8], k(8 * (at % 8), 1), 8), n)
            self.write(first, e if type(first) is Mem else self.zx(e, self._size(first)))
        elif (m := re.fullmatch(r"pinsr([bwdq])", name)) and imm is not None:
            n, row = WIDTH[m[1]] // 8, list(self.halves(a, count))
            at = imm % (8 * count // n) * n
            e, shift = self.zx(cut(self.read(b), n), 8), 8 * (at % 8)
            row[at // 8] = e if n == 8 else op("|", op("&", row[at // 8], k(~((1 << 8 * n) - 1 << shift), 8), 8), op("<<", e, k(shift, 1), 8), 8)
            self.fill(first, row, vex)
        elif name in ("pblendvb", "blendvps", "blendvpd") and len(args) == 3:                        # the third one is always xmm0
            n, out = {"b": 8, "s": 32, "d": 64}[name[-1]], []
            for p, q, c in zip(*(self.halves(o, count) for o in args)):
                m = self.temp(fn(f"sar{n}", c, k(n - 1, 8)))
                out.append(op("|", op("&", p, ("un", "~", m, 8), 8), op("&", q, m, 8), 8))
            self.fill(first, out, False)
        elif name in ("pconflictd", "pconflictq"):
            row = [self.small(e) for e in self.halves(args[1], count)]
            self.fill(first, [fn(f"conflict{WIDTH[name[-1]]}of{count}", k(i, 4), *row) for i in range(count)], vex)
        else:
            return False
        return True

    def _conversions(self, name, ops, args, a, b, imm, count, rows, vex) -> bool:
        k, op, cut, zx, fn, first = self.k, self.op, self.cut, self.zx, self.fn, ops[0]
        size = {"d": 8, "s": 4}.get(name[-1], 8)

        def source(need: int) -> list:
            """The parts that are read; a smaller place in memory as one part."""
            return self.halves(args[1], max(1, need)) if self.is_vector(args[1]) or args[1].size >= 8 else [zx(self.read(args[1]), 8)]

        def fill(row: list):
            self.fill(first, row + [k(0, 8)] * (2 - len(row)), vex)
        if m := re.fullmatch(r"pmov([sz])x([bwd])([wdq])", name):
            f, t = WIDTH[m[2]], WIDTH[m[3]]
            per, row = 64 // t * f, source(rows * f // t)
            self.fill(first, [fn(f"wide{'s' if m[1] == 's' else 'u'}{f}to{t}", op(">>", row[i * per // 64], k(i * per % 64, 1), 8)) for i in range(rows)], vex)
        elif m := re.fullmatch(r"pmov(s|us)?([wdq])([bwd])", name):
            made = self.narrowed(name, args[1])
            self.stores(first, made) if type(first) is Mem else fill(made)
        elif name in ("cvtsd2si", "cvtss2si"):
            size = 8 if name[4] == "d" else 4
            self.put(first, ("trunc", ("fl", NEAR, self.low(args[1], size), k(0, size), size), self._size(first)))
        elif name == "cvtps2dq":
            self.by_pieces(first, lambda p: fn("int32near", p, size=4), args[1:], count, 4, vex)
        elif name in ("cvtpd2dq", "cvtpd2udq", "cvtps2udq", "cvtps2qq", "cvtps2uqq", "cvttps2qq", "cvttpd2udq", "cvttpd2qq", "cvtpd2qq", "cvtpd2uqq", "cvttpd2uqq", "cvttps2udq", "cvttps2uqq"):
            src, how, n = 8 if "pd2" in name else 4, name.split("2")[1], 4 if name[-2:] == "dq" else 8
            row = source((count if self.is_vector(args[1]) else args[1].size // 8) if src == 8 else rows * 4 // n)
            row = self.pieces(row, 4)[:rows * 8 // n] if src == 4 else row
            row = row if name[3] == "t" else [("fl", NEAR, p, k(0, src), src) for p in row]
            made = [fn(f"tou{8 * n}", ("flt>", p, 8) if src == 4 else p, size=n) if how[0] == "u" else ("trunc", p, n) for p in row]
            fill(self.whole(made, n))
        elif name in ("cvtqq2pd", "cvtuqq2pd", "cvtqq2ps", "cvtuqq2ps", "cvtudq2pd", "cvtudq2ps"):
            kind = name[3:].split("2")[0]
            n = 4 if kind == "udq" else 8
            row = source((count if self.is_vector(args[1]) else args[1].size // 8) if size < n else rows * n // size)
            row = [zx(p, 8) for p in self.pieces(row, 4)][:rows * 8 // size] if n == 4 else row
            fill(self.whole([fn(f"fromu64_{8 * size}", p, size=size) if kind == "uqq" else ("int>", p, size) for p in row], size))
        elif name in ("cvtusi2sd", "cvtusi2ss"):
            e = self.read(args[-1])
            self.put_low(first, ("int>", zx(e, 8), size) if self.size_of(e) == 4 else fn(f"fromu64_{8 * size}", e, size=size), a, vex)
        elif name in ("cvttsd2usi", "cvttss2usi"):
            e, n = self.low(args[1], 8 if name[5] == "d" else 4), self._size(first)
            self.put(first, fn(f"tou{8 * n}", e if name[5] == "d" else ("flt>", e, 8), size=n))
        elif name == "cvtph2ps":
            self.fill(first, self.whole([fn("half_to32", zx(p, 4), size=4) for p in self.pieces(source(rows // 2), 2)][:2 * rows], 4), vex)
        elif name == "cvtps2ph" and imm & 3 == 0:
            made = [zx(fn("half_of32", p, size=4), 8) for p in self.pieces(self.halves(args[1], count), 4)]
            made = [self.glue(made[i:i + 4], 16) for i in range(0, len(made), 4)]
            self.stores(first, made) if type(first) is Mem else fill(made)
        elif (m := re.fullmatch(r"(round|rndscale)([ps])[sd]", name)) and imm is not None:
            def turn(p):
                return ("fl", NEAR if imm & 4 else TURN[imm & 3], p, k(0, size), size) if imm < 16 else fn(f"rounded{8 * size}", p, k(imm, 4), size=size)
            if m[2] == "s":
                self.put_low(first, turn(self.low(args[-1], size)), a if len(args) == 3 else first, vex)
            else:
                self.by_pieces(first, turn, args[1:], count, size, vex)
        elif m := re.fullmatch(r"(rcp|rsqrt)(14)?([ps])[sd]", name):
            def about(p):
                return fn(f"{m[1]}{m[2] or ''}_about{8 * size}", p, size=size)
            if m[3] == "s":
                self.put_low(first, about(self.low(args[-1], size)), a if len(args) == 3 else first, vex)
            else:
                self.by_pieces(first, about, args[1:], count, size, vex)
        elif m := re.fullmatch(r"(getexp|getmant|scalef|reduce|range)([ps])[sd]", name):
            word, more = {"getexp": "exponent", "getmant": "mantissa", "scalef": "scaled", "reduce": "reduced", "range": "ranged"}[m[1]], [k(imm, 4)] if imm is not None else []

            def make(*t):
                return fn(f"{word}{8 * size}", *t, *more, size=size)
            two = args[1:] if m[1] in ("scalef", "range") else args[-1:]
            if m[2] == "s":
                self.put_low(first, make(*(self.low(o, size) for o in two)), args[1], vex)
            else:
                self.by_pieces(first, make, two, count, size, vex)
        # --- registers of 64 bits (mm0 to mm7) together with the others
        elif name in ("movq2dq", "movdq2q"):
            self.fill(first, [self.half(args[1], 0), k(0, 8)], vex)
        elif name in ("cvtpi2ps", "cvtpi2pd"):
            made = self.whole([("int>", p, size) for p in self.pieces(self.halves(args[1], 1), 4)], size)
            self.fill(first, [made[0], self.half(first, 1)] if size == 4 else made, vex)
        elif name in ("cvttps2pi", "cvtps2pi", "cvttpd2pi", "cvtpd2pi"):
            size = 8 if "pd" in name else 4
            row = self.pieces(self.halves(args[1], size // 4), size)
            self.fill(first, self.whole([("trunc", p if name[3] == "t" else ("fl", NEAR, p, k(0, size), size), 4) for p in row], 4), vex)
        else:
            return False
        return True

    def _ciphers(self, name, ops, args, a, b, imm, count, rows, vex) -> bool:
        k, op, fn, first = self.k, self.op, self.fn, ops[0]

        def parts(o, n: int = 2) -> list:
            return [self.small(e) for e in self.halves(o, n)]
        if m := re.fullmatch(r"aes(enc|dec)(last)?", name):
            x, key = parts(a, count), self.halves(b, count)
            self.fill(first, [op("^", fn(f"aes_{m[1]}{m[2] or ''}", x[i - i % 2], x[i - i % 2 + 1], k(i % 2, 4)), key[i], 8) for i in range(count)], vex)
        elif name == "aesimc":
            x = parts(args[1])
            self.fill(first, [fn("aes_imc", *x, k(i, 4)) for i in (0, 1)], vex)
        elif name == "aeskeygenassist":
            self.fill(first, [fn("aes_key", p, k(imm, 8)) for p in self.halves(args[1], 2)], vex)
        elif m := re.fullmatch(r"pclmul([lh]q[lh])?qdq", name):
            x, y = parts(a, count), parts(b, count)
            p, q = (m[1][0] == "h", m[1][2] == "h") if m[1] else (imm & 1, imm >> 4 & 1)
            self.fill(first, [fn(how, x[i + p], y[i + q]) for i in range(0, count, 2) for how in ("clmul_lo", "clmul_hi")], vex)
        elif m := re.fullmatch(r"gf2p8affine(inv)?qb", name):
            self.fill(first, [fn("gf_affine8", fn("gf_inverse8", p) if m[1] else p, q, k(imm, 8)) for p, q in zip(self.halves(a, count), self.halves(b, count))], vex)
        elif name == "sha256rnds2":
            d, s, w = parts(args[0]), parts(args[1]), self.half("xmm0", 0)
            self.fill(first, [fn("sha256_turns", *d, *s, w, k(i, 4)) for i in (0, 1)], vex)
        elif name == "sha256msg1":
            x, y = parts(a), parts(b)
            self.fill(first, [fn("sha256_msg1", x[0], x[1]), fn("sha256_msg1", x[1], y[0])], vex)
        elif name == "sha256msg2":
            x, y = parts(a), parts(b)
            low = self.temp(fn("sha256_msg2", x[0], y[1]))
            self.fill(first, [low, fn("sha256_msg2", x[1], low)], vex)
        elif name == "sha1rnds4":
            x, y = parts(a), parts(b)
            self.fill(first, [fn("sha1_turns", *x, *y, k(imm & 3, 4), k(i, 4)) for i in (0, 1)], vex)
        elif name == "sha1nexte":
            top = self.small(self.pieces([self.half(a, 1)], 4)[1])
            x = self.halves(b, 2)
            turned = op("|", op("<<", top, k(30, 1), 4), op(">>", top, k(2, 1), 4), 4)
            self.fill(first, [x[0], op("+", x[1], op("<<", self.zx(turned, 8), k(32, 1), 8), 8)], vex)
        elif name == "sha1msg1":
            x, y = parts(a), parts(b)
            self.fill(first, [op("^", x[0], y[1], 8), op("^", x[1], x[0], 8)], vex)
        elif name == "sha1msg2":
            x, y = parts(a), parts(b)
            self.fill(first, [fn("sha1_msg2", *x, *y, k(i, 4)) for i in (0, 1)], vex)
        else:
            return False
        return True

    def _memory(self, name, ops, args, a, b, imm, count, rows, vex) -> bool:
        k, op, first = self.k, self.op, ops[0]
        if name in ("movntdqa", "movntpd", "movntq"):
            return self.tray(("v" if vex else "") + "movdqu", ops)
        if name in ("extracti128", "extractf128"):
            self.stores(first, [self.half(args[1], i + 2 * (imm & 1)) for i in (0, 1)])
        elif name in ("maskmovdqu", "maskmovq") and len(args) == 2:
            at = self.small(self.full("rdi"))
            for i, (p, c) in enumerate(zip(self.halves(args[0], count), self.halves(args[1], count))):
                for j in range(8):
                    self.ask("put8if", [self.bit(c, 8 * j + 7), op("+", at, k(8 * i + j, self.w), self.w), op(">>", p, k(8 * j, 1), 8)])
        elif m := re.fullmatch(r"p?maskmov([dqp])([sd]?)", name):
            size = 8 if m[1] == "q" or m[2] == "d" else 4
            marks = self.pieces(self.halves(args[1], count), size)
            at = self.small(self.address(first if type(first) is Mem else args[2]))
            places = [op("+", at, k(size * i, self.w), self.w) for i in range(len(marks))]
            if type(first) is Mem:
                for c, to, e in zip(marks, places, self.pieces(self.halves(args[2], count), size)):
                    self.ask(f"put{8 * size}if", [op(">>", c, k(8 * size - 1, 1), size), to, e])
            else:
                self.fill(first, self.whole([self.temp(("if", ("rel", "<", c, k(0, size), True), ("load", p, size), k(0, size), size)) for c, p in zip(marks, places)], size), vex)
        elif re.match(r"p?gather", name) and len(args) == 3:
            return self.gather(name, ops)
        else:
            return False
        return True
