"""AVX-512 for the pseudo-C (re-39, gap G68): registers of 512 bits (zmm, written as eight parts of 64 bits), mask registers (k0 to k7) and the new forms of older instructions.

Analogy: a mask is a row of yes/no switches above the glasses on the tray. "With mask" means: only the glasses with a yes get the new content.

Used only for functions that have such instructions. Rounding written in the instruction, gather, scatter, compress and expand are in vectors_more.py (rx-09).
"""
from __future__ import annotations

import re

from .disasm import Imm, Mem

K = re.compile(r"k[0-7]$")
NEW = re.compile(r"k(mov|not|and|or|xor|xnor|shift|add|unpck|test)|v(movdq[au](8|16|32|64)$|p(xor|and|andn|or)[dq]$|pternlog|\w+(32x4|64x2|32x8|64x4)$|p(max|min)[su]q$|psraq|pro[lr]|valign|rndscale|pmov([bwdq]2m|m2[bwdq]))")
WIDTH = {"b": 8, "w": 16, "d": 32, "q": 64}
DIRECTION = {"rd": "down", "ru": "up", "rz": "zero"}                     # rounding to the nearest is the usual way and needs no helper
SAE = re.compile(r"\{(?:(r[nduz])-)?sae\}$")
ONES = (1 << 64) - 1


def uses(steps) -> bool:
    """Does one of these instructions need this file?"""
    for one in steps:
        if NEW.match(one.name):
            return True
        for o in one.operands:
            text = o if type(o) is str else o.extra if type(o) is Mem else ""
            if text and ("{" in text or text[0] == "z" and text[1:3] == "mm" or K.match(text) or re.match(r"[xy]mm(1[6-9]|[23]\d)", text)):
                return True
    return False


def element(name: str) -> int:
    """The size of the parts that a mask switches."""
    if m := re.search(r"(32|64)x\d$", name) or re.match(r"movdq[au](8|16|32|64)$", name):
        return int(m[1]) // 8
    if name in ("pmaddubsw", "pmaddwd", "cvtps2ph") or name[:3] == "pdp":
        return 2 if name in ("pmaddubsw", "cvtps2ph") else 4
    if m := re.match(r"pmov[su]{0,2}[wdq]([bwd])$", name):
        return WIDTH[m[1]] // 8
    if name.startswith("cvt") and name.endswith("dq"):
        return 4
    if name[-2:] in ("ps", "pd", "ss", "sd"):
        return 4 if name[-1] == "s" else 8
    if m := re.match(r"punpck[lh](bw|wd|dq|qdq)$", name):
        return {"bw": 1, "wd": 2, "dq": 4, "qdq": 8}[m[1]]
    return {"b": 1, "w": 2, "d": 4, "q": 8}.get(name[-1], 4)


class Wide:
    """A part of vectors.Vectors."""

    def mask(self, name: str, width: int = 64):
        e = self.env.setdefault(name, ("v", name, 8))
        return e if width == 64 else self.op("&", e, self.k((1 << width) - 1, 8), 8)

    def set_mask(self, name: str, e):
        self.env[name] = self.small(e)
        self.fresh.add(name)

    def lose_mask(self, name: str):
        self.env[name] = self.temp(("after", name, 8))
        self.fresh.add(name)

    def bits(self, parts: list, width: int, opposite: bool = False):
        """One yes/no bit for every lane: from lanes that are all ones or all zeros."""
        e, per = self.k(0, 8), 64 // width
        for i, p in enumerate(parts):
            e = self.op("|", e, self.op("<<", ("fn", f"tops{width}", p, self.k(0, 8), 8), self.k(i * per, 1), 8), 8)
        return self.op("^", e, self.k((1 << per * len(parts)) - 1, 8), 8) if opposite else e

    def truth(self, table: int, a, b, c):
        """vpternlog: any rule for three bits, written as a table of eight answers."""
        op, ones, none = self.op, self.k(ONES, 8), self.k(0, 8)

        def no(e):
            return none if e == ones else ones if e == none else e[2] if e[:2] == ("un", "~") else ("un", "~", e, 8)

        def choose(x, yes, other):
            if yes == other:
                return yes
            if yes == no(other):
                return no(x) if yes == none else x if yes == ones else op("^", x, other, 8)
            if other == none or yes == none:
                return op("&", x if other == none else no(x), yes if other == none else other, 8)
            if yes == ones or other == ones:
                return op("|", x if yes == ones else no(x), other if yes == ones else yes, 8)
            return op("|", op("&", x, yes, 8), op("&", no(x), other, 8), 8)

        def one(two):
            return (none, no(c), c, ones)[two]
        return choose(a, choose(b, one(table >> 6 & 3), one(table >> 4 & 3)), choose(b, one(table >> 2 & 3), one(table & 3)))

    def wide(self, word: str, ops) -> bool:
        k, op = self.k, self.op
        if word[0] == "k" and any(type(o) is str and K.match(o) for o in ops):
            return self.switches(word, ops)
        if word[0] != "v" or not ops:
            return self.tray(word, ops)
        name, first, chosen, zero = word[1:], ops[0], None, False
        if type(first) is str and (m := re.fullmatch(r"(\w+?)(?:\{(k[1-7])\})?(\{z\})?", first)):
            first, chosen, zero = m[1], m[2], bool(m[3])
        if re.match(r"p?(compress|expand)", name):
            return self.squeeze(name, [first, *ops[1:]], chosen, zero)
        if re.match(r"p?scatter", name):
            return self.scatter(name, ops)
        if chosen and re.match(r"p?gather", name):
            return self.gather(name, [first, *ops[1:]], chosen)
        how = next((DIRECTION.get(m[1]) for o in ops[1:] if type(o) is str and (m := SAE.search(o))), None)
        ops = [ops[0], *(SAE.sub("", o) if type(o) is str else o for o in ops[1:])]
        for o in (first, *ops[1:]):
            text = o if type(o) is str else o.extra if type(o) is Mem else ""
            if "{" in re.sub(r"\{1to\d+\}$", "", text) and o is not first:
                raise self.Plain
        if type(first) is Mem and "{" in first.extra:
            return self.store_under_mask(name, ops)
        ops = [first, *ops[1:]]
        if type(first) is str and K.match(first) and name[:-1] == "p2intersect":
            return self.pair_of_masks(name, ops)
        if type(first) is str and K.match(first):
            e = self.mask_from(name, ops[1:])
            self.set_mask(first, op("&", e, self.mask(chosen), 8) if chosen else e)
            return True
        blend = re.match(r"p?blendm", name)
        if blend and chosen:                                                    # the parts that are not chosen come from the second operand
            name, word, zero = "movdqu" + str(8 * element(name)), "vmovdqu", zero
            kept, ops = self.halves(ops[1], self.COUNT[first[0]]), [first, ops[2]]
        if not chosen:
            return self.rounded(name, ops, how) if how else self.trays_of(word, ops)
        if not self.is_vector(first):
            raise self.Plain
        one = name[-2:] in ("ss", "sd") and not name.startswith("broadcast")
        size, count = element(name), 2 if one else self.COUNT[first[0]]
        old = kept if blend else self.halves(first, count)
        if one and name in ("movss", "movsd") and type(ops[1]) is Mem:             # read only when the mask says so
            c = "rel", "!=", self.bit(self.mask(chosen), 0), k(0, 8), False
            e = self.temp(("if", c, ("load", self.address(ops[1]), size), k(0, size) if zero else self.cut(old[0], size), size))
            self.fill(first, [self.zx(e, 8), k(0, 8)], True)
            return True
        if not (self.rounded(name, ops, how) if how else self.trays_of(word, ops)):
            raise self.Plain
        if one:
            new, m = self.halves(first, 2), self.temp(("fn", f"spread{8 * size}", self.bit(self.mask(chosen), 0), k(0, 8), 8))
            m = m if size == 8 else op("|", m, k(0xFFFFFFFF00000000, 8), 8)
            m = self.temp(m)
            rest = op("&", old[0], ("un", "~", m, 8), 8)
            self.fill(first, [op("&", new[0], m, 8) if zero else op("|", op("&", new[0], m, 8), rest, 8), new[1]], True)
            return True
        new, out, per = self.halves(first, count), [], 8 // size
        for i in range(count):
            m = self.temp(("fn", f"spread{8 * size}", op(">>", self.mask(chosen), k(i * per, 1), 8), k(0, 8), 8))
            kept = op("&", new[i], m, 8)
            out.append(kept if zero else op("|", kept, op("&", old[i], ("un", "~", m, 8), 8), 8))
        self.fill(first, out, True)
        return True

    def store_under_mask(self, name: str, ops) -> bool:
        """Every part that is not chosen is written back as it was: the same content at the end, although the program itself does not touch those places."""
        chosen = re.search(r"k[1-7]", ops[0].extra)[0]
        if name in ("movss", "movsd"):
            size = 4 if name[-1] == "s" else 8
            self.ask(f"put{8 * size}if", [self.bit(self.mask(chosen), 0), self.address(ops[0]), self.low(ops[1], size)])
            return True
        if narrow := re.match(r"pmov(?:s|us)?([wdq])([bwd])$", name):
            row = self.narrowed(name, ops[1])
        elif not re.match(r"mov(dq[au](8|16|32|64)|[au]p[sd])$", name):
            raise self.Plain
        else:
            row = self.halves(ops[1], self.COUNT[ops[1][0]])
        size, to = element(name), self.address(ops[0])
        if narrow and ops[0].size < 8 * len(row):
            raise self.Plain
        for i, e in enumerate(row):
            m = self.temp(("fn", f"spread{8 * size}", self.op(">>", self.mask(chosen), self.k(i * (8 // size), 1), 8), self.k(0, 8), 8))
            at = self.op("+", to, self.k(8 * i, self.w), self.w)
            old = self.temp(("load", at, 8))
            self.out.append(["store", at, self.op("|", self.op("&", e, m, 8), self.op("&", old, ("un", "~", m, 8), 8), 8)])
        return True

    def mask_from(self, name: str, ops):
        """The instructions whose answer is a mask."""
        k = self.k
        count = self.COUNT[next(o for o in ops if type(o) is str)[0]]
        if m := re.fullmatch(r"pcmp(eq|gt|lt|le|neq|nlt|nle)(u?)([bwdq])", name):
            n, (how, turned, opposite) = WIDTH[m[3]], {"eq": ("eq", 0, 0), "neq": ("eq", 0, 1), "gt": ("gt", 0, 0), "nle": ("gt", 0, 0), "lt": ("gt", 1, 0), "nlt": ("gt", 1, 1), "le": ("gt", 0, 1)}[m[1]]
            x, y = (self.halves(o, count) for o in (ops[::-1] if turned else ops))
            return self.bits([("fn", f"{how}{'u' if m[2] and how == 'gt' else ''}{n}", p, q, 8) for p, q in zip(x, y)], n, bool(opposite))
        if m := re.fullmatch(r"ptest(n?)m([bwdq])", name):
            n = WIDTH[m[2]]
            return self.bits([("fn", f"eq{n}", self.op("&", p, q, 8), k(0, 8), 8) for p, q in zip(self.halves(ops[0], count), self.halves(ops[1], count))], n, not m[1])
        if m := re.fullmatch(r"pmov([bwdq])2m", name):
            return self.bits(self.halves(ops[0], count), WIDTH[m[1]])
        if m := re.fullmatch(r"fpclass([ps])([sd])", name):
            size, e = 8 if m[2] == "d" else 4, k(0, 8)
            for i, p in enumerate([self.low(ops[0], size)] if m[1] == "s" else self.pieces(self.halves(ops[0], count), size)):
                e = self.op("|", e, self.op("<<", ("fn", f"classed{8 * size}", p, k(ops[-1].value & 255, 4), 8), k(i, 1), 8), 8)
            return e
        if name == "pshufbitqmb":
            return self.glue([("fn", "bits8at", p, q, 8) for p, q in zip(self.halves(ops[0], count), self.halves(ops[1], count))], 8)
        if m := re.fullmatch(r"cmp([a-z]+?(?:_[ou][qs])?)([ps])([sd])", name):
            size, e = 8 if m[3] == "d" else 4, k(0, 8)
            rows = [[self.low(o, size)] if m[2] == "s" else self.pieces(self.halves(o, count), size) for o in ops]
            for i, (p, q) in enumerate(zip(*rows)):
                e = self.op("|", e, ("if", self._compared(m[1], p, q, size), k(1 << i, 8), k(0, 8), 8), 8)
            return e
        raise self.Plain

    def switches(self, word: str, ops) -> bool:
        """Instructions on the masks themselves."""
        k, op = self.k, self.op
        first = ops[0]
        if m := re.fullmatch(r"kmov([bwdq])", word):
            n = WIDTH[m[1]]
            if type(first) is str and K.match(first):
                self.set_mask(first, self.mask(ops[1], n) if type(ops[1]) is str and K.match(ops[1]) else self.zx(self.cut(self.read(ops[1]), n // 8), 8))
            elif type(first) is Mem:
                self.write(first, self.cut(self.mask(ops[1], n), n // 8))
            else:
                self.put(first, self.cut(self.mask(ops[1], n), self._size(first)))
        elif m := re.fullmatch(r"k(and|andn|or|xor|xnor|add)([bwdq])", word):
            n = WIDTH[m[2]]
            x, y = self.mask(ops[1], n), self.mask(ops[2], n)
            if m[1] in ("xor", "xnor") and ops[1] == ops[2]:
                e = k(0 if m[1] == "xor" else (1 << n) - 1, 8)
            elif m[1] == "andn":
                e = op("&", op("^", x, k((1 << n) - 1, 8), 8), y, 8)
            else:
                e = op({"and": "&", "or": "|", "add": "+"}.get(m[1], "^"), x, y, 8)
                e = op("^", e, k((1 << n) - 1, 8), 8) if m[1] == "xnor" else op("&", e, k((1 << n) - 1, 8), 8) if m[1] == "add" else e
            self.set_mask(first, e)
        elif m := re.fullmatch(r"knot([bwdq])", word):
            self.set_mask(first, op("^", self.mask(ops[1], WIDTH[m[1]]), k((1 << WIDTH[m[1]]) - 1, 8), 8))
        elif m := re.fullmatch(r"kshift([lr])([bwdq])", word):
            n, by = WIDTH[m[2]], ops[2].value & 255
            e = k(0, 8) if by >= n else op("<<" if m[1] == "l" else ">>", self.mask(ops[1], n), k(by, 1), 8)
            self.set_mask(first, op("&", e, k((1 << n) - 1, 8), 8) if m[1] == "l" and n < 64 else e)
        elif m := re.fullmatch(r"kunpck(bw|wd|dq)", word):
            n = WIDTH[m[1][0]]
            self.set_mask(first, op("|", op("<<", self.mask(ops[1], n), k(n, 1), 8), self.mask(ops[2], n), 8))
        elif m := re.fullmatch(r"kortest([bwdq])", word):
            n = WIDTH[m[1]]
            e = self.mask(ops[0], n) if ops[0] == ops[1] else op("|", self.mask(ops[0], n), self.mask(ops[1], n), 8)
            self.flags = "mask", 8, self.small(e), k((1 << n) - 1, 8)
        else:
            raise self.Plain
        return True

    def trays_of(self, word: str, ops) -> bool:
        """The new instructions without a mask; older ones go to the older part under their older name."""
        name, first, k, op = word[1:] if word[0] == "v" else word, ops[0], self.k, self.op
        if word[0] != "v" or type(first) is str and not self.is_vector(first):
            return self.tray(word, ops)
        imm = ops[-1].value & 255 if type(ops[-1]) is Imm else None
        args = [o for o in ops if type(o) is not Imm]
        size = self.COUNT[next(o for o in (*args[1:], first) if self.is_vector(o))[0]]
        count = self.COUNT[first[0]] if type(first) is str else size
        if m := re.fullmatch(r"movdq([au])(8|16|32|64)", name):
            return self.tray("vmovdqu", ops)
        if m := re.fullmatch(r"(pxor|pand|pandn|por)[dq]", name):
            return self.tray("v" + m[1], ops)
        if m := re.fullmatch(r"pternlog([dq])", name):
            rows = [[self.small(e) for e in self.halves(o, count)] for o in args] if imm not in (0, 255) else [[k(0, 8)] * count] * 3
            self.fill(first, [self.truth(imm, *t) for t in zip(*rows)], True)
        elif m := re.fullmatch(r"extract[if](32x4|64x2|32x8|64x4|128)", name):
            n = 4 if m[1] in ("32x8", "64x4") else 2
            at = imm % (size // n) * n
            values = [self.half(args[1], at + i) for i in range(n)]
            if self.is_vector(first):
                self.fill(first, values, True)
            else:
                to = self.address(first)
                for i, e in enumerate(values):
                    self.out.append(["store", op("+", to, k(8 * i, self.w), self.w), e])
        elif m := re.fullmatch(r"insert[if](32x4|64x2|32x8|64x4|128)", name):
            n = 4 if m[1] in ("32x8", "64x4") else 2
            row, at = list(self.halves(args[1], count)), imm % (count // n) * n
            row[at:at + n] = self.halves(args[2], n)
            self.fill(first, row, True)
        elif m := re.fullmatch(r"broadcast[if](32x4|64x2|32x8|64x4|128)", name):
            n = 4 if m[1] in ("32x8", "64x4") else 2
            self.fill(first, self.halves(args[1], n) * (count // n), True)
        elif m := re.fullmatch(r"shuf[if](32x4|64x2)", name):
            if count == 2:
                raise self.Plain
            lanes, x, y = count // 2, self.halves(args[1], count), self.halves(args[2], count)
            step, out = {2: 1, 4: 2}[lanes], []
            for i in range(lanes):
                row, at = x if i < lanes // 2 else y, imm >> i * step & lanes - 1
                out += row[2 * at:2 * at + 2]
            self.fill(first, out, True)
        elif name in ("permpd", "permq", "permd", "permps") and imm is None:
            order, row, wide = self.halves(args[1], count), self.halves(args[2], count), name[-1] == "q" or name == "permpd"
            if any(e[0] != "k" for e in order):
                return self.tray(word, ops)                                   # the order is only known when the program runs
            if wide:
                self.fill(first, [row[e[1] & count - 1] for e in order], True)
            else:
                flat, at = self.pieces(row, 4), [e[1] >> s & 2 * count - 1 for e in order for s in (0, 32)]
                self.fill(first, [self.join(flat[at[i]], flat[at[i + 1]]) for i in range(0, 2 * count, 2)], True)
        elif m := re.fullmatch(r"perm([ti])2(pd|q|d|ps)", name):
            order, one = (first, args[1]) if m[1] == "i" else (args[1], first)
            order, row = self.halves(order, count), self.halves(one, count) + self.halves(args[2], count)
            if any(e[0] != "k" for e in order):
                return self.tray(word, ops)
            if m[2] in ("pd", "q"):
                self.fill(first, [row[e[1] & 2 * count - 1] for e in order], True)
            else:
                flat, at = self.pieces(row, 4), [e[1] >> s & 4 * count - 1 for e in order for s in (0, 32)]
                self.fill(first, [self.join(flat[at[i]], flat[at[i + 1]]) for i in range(0, 2 * count, 2)], True)
        elif name in ("rndscalesd", "rndscaless") and imm < 16:
            return self.tray("vrounds" + name[-1], ops)
        elif name in ("alignd", "alignq"):
            row, per = self.halves(args[2], count) + self.halves(args[1], count), 1 if name[-1] == "q" else 2
            at = imm % (count * per)
            if per == 1:
                self.fill(first, row[at:at + count], True)
            else:
                flat = self.pieces(row, 4)[at:at + 2 * count]
                self.fill(first, [self.join(flat[i], flat[i + 1]) for i in range(0, 2 * count, 2)], True)
        elif m := re.fullmatch(r"p(maxs|mins|maxu|minu)q", name):
            self.fill(first, [("fn", f"{m[1]}64", p, q, 8) for p, q in zip(self.halves(args[1], count), self.halves(args[2], count))], True)
        elif name == "pmullq":
            self.fill(first, [op("*", p, q, 8) for p, q in zip(self.halves(args[1], count), self.halves(args[2], count))], True)
        elif name == "psraq" and imm is not None:
            self.fill(first, [("fn", "sar64", p, k(min(imm, 63), 8), 8) for p in self.halves(args[1], count)], True)
        elif m := re.fullmatch(r"pro([lr])([dq])", name):
            n = WIDTH[m[2]]
            left = imm % n if m[1] == "l" else -imm % n
            x = [self.small(e) for e in self.halves(args[1], count)]
            self.fill(first, [op("|", ("fn", f"shl{n}", p, k(left, 8), 8), ("fn", f"shr{n}", p, k(n - left, 8), 8), 8) if left else p for p in x], True)
        elif m := re.fullmatch(r"pmovm2([bwdq])", name):
            n = WIDTH[m[1]]
            self.fill(first, [("fn", f"spread{n}", op(">>", self.mask(args[1]), k(64 // n * i, 1), 8), k(0, 8), 8) for i in range(count)], True)
        elif m := re.fullmatch(r"pbroadcastm(b2q|w2d)", name):
            self.fill(first, [self.mask(args[1], 8) if m[1] == "b2q" else op("*", self.mask(args[1], 16), k(0x100000001, 8), 8)] * count, True)
        elif (m := re.fullmatch(r"pmov(wb|dw|qd)", name)) and self.is_vector(first):
            row = self.halves(args[1], size)
            row = [self.join(self.cut(p, 4), self.cut(q, 4)) if m[1] == "qd" else ("fn", "less16" if m[1] == "wb" else "less32", p, q, 8) for p, q in zip(row[::2], row[1::2])]
            self.fill(first, row + [k(0, 8)] * (2 - len(row)), True)
        else:
            return self.tray(word, ops)
        return True
