"""Simple Java-like source rebuilt from Dalvik instructions (re-28, gap G67). Nothing is run.

Analogy: the listing gives every move of the hands; this tells the same story in sentences. It is a reading aid, not the original source: registers
keep their names (v0, p1), a jump that fits no if, loop or switch stays "goto", and a catch block says for which steps it stands.
"""
from __future__ import annotations

import struct

from . import flow, pseudo
from .dex import OPS, Dex, NotReadable, _escape, java_name, words

MAX_UNITS = 20_000
ROOT = 0xFFFFFFFF
LONGEST = 240
SIGN = {"add": ("+", 6), "sub": ("-", 6), "rsub": ("-", 6), "mul": ("*", 7), "div": ("/", 7), "rem": ("%", 7), "and": ("&", 3), "or": ("|", 1),
        "xor": ("^", 2), "shl": ("<<", 5), "shr": (">>", 5), "ushr": (">>>", 5)}
REL = {"eq": "==", "ne": "!=", "lt": "<", "ge": ">=", "gt": ">", "le": "<="}
BACK = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}
SHORT = {"int": "I", "long": "J", "float": "F", "double": "D", "byte": "B", "char": "C", "short": "S"}
NO_RESULT = ("invoke", "filled", "if-", "return", "throw", "monitor", "aput", "iput", "sput", "fill", "packed", "sparse", "goto", "nop")


def _params(proto: str) -> list:
    out, at = [], 1
    while proto[at] != ")":
        end = at
        while proto[end] == "[":
            end += 1
        end = proto.index(";", end) + 1 if proto[end] == "L" else end + 1
        out.append(proto[at:end])
        at = end
    return out


def operands(units: tuple, at: int) -> tuple:
    """(name, size, registers, number, index of the thing meant, jump goal) of one instruction."""
    u = units[at]
    a, (name, form, _) = u >> 8, OPS[u & 255]
    size = int(form[0])
    b = units[at + 1] if size > 1 else 0
    wide = b | units[at + 2] << 16 if size > 2 else b
    s16, s32, low, high = (b ^ 0x8000) - 0x8000, (wide ^ 0x80000000) - 0x80000000, a & 15, a >> 4
    regs, number, index, goal = [], None, None, None
    if form in ("12x", "22c", "22s", "22t"):
        regs = [low, high]
        number, index, goal = (s16 if form == "22s" else None), (b if form == "22c" else None), (at + s16 if form == "22t" else None)
    elif form == "11n":
        regs, number = [low], (high ^ 8) - 8
    elif form in ("11x", "21t", "21s", "21h", "31i", "51l", "21c", "31c", "31t"):
        regs = [a]
        if form == "21s":
            number = s16
        elif form == "21h":
            number = s16 << (16 if name == "const/high16" else 48)
        elif form == "31i":
            number = s32
        elif form == "51l":
            value = sum(x << 16 * i for i, x in enumerate(units[at + 1:at + 5]))
            number = (value ^ 1 << 63) - (1 << 63)
        elif form in ("21c", "31c"):
            index = wide
        elif form != "11x":
            goal = at + (s16 if form == "21t" else s32)
    elif form in ("10t", "20t", "30t"):
        goal = at + ((a ^ 128) - 128 if form == "10t" else s16 if form == "20t" else s32)
    elif form == "22x":
        regs = [a, b]
    elif form == "32x":
        regs = [b, units[at + 2]]
    elif form == "22b":
        regs, number = [a, b & 255], ((b >> 8) ^ 128) - 128
    elif form == "23x":
        regs = [a, b & 255, b >> 8]
    elif form in ("35c", "45cc"):
        last = units[at + 2]
        regs, index = [last & 15, last >> 4 & 15, last >> 8 & 15, last >> 12, low][:high], b
    elif form in ("3rc", "4rcc"):
        regs, index = list(range(units[at + 2], units[at + 2] + a)), b
    return name, size, regs, number, index, goal


def _split(name: str, regs: list) -> tuple:
    """(registers written, registers read)"""
    if name.startswith(NO_RESULT):
        return [], regs
    if name == "check-cast" or name.endswith("/2addr"):
        return regs[:1], regs
    return regs[:1], regs[1:]


def _deep(x: tuple, strength: int) -> str:
    return x[0] if x[1] >= strength else f"({x[0]})"


class _Value:
    """What a register holds inside a block: a text that waits for its one reader, a constant, or (waits False) only the kind that is known."""

    def __init__(self, text, strength=9, kind="", number=None, effect=False, reads=None, compare=None):
        self.text, self.strength, self.kind, self.number, self.effect, self.reads, self.compare = text, strength, kind, number, effect, reads, compare

    @property
    def waits(self) -> bool:
        return self.reads is not None


class Method(pseudo.Function):
    """One method; the order of if, loop and switch is found by the same code as for pseudo-C."""

    def __init__(self, dex: Dex, owner: str, m: dict):  # noqa: super().__init__ is for machine code, its preparations are replaced here
        self.dex, self.owner = dex, owner
        body = dex.code(m["code"])
        self.units, self.catches = body["units"], body["catches"]
        if len(self.units) > MAX_UNITS:
            raise NotReadable(f"more than {MAX_UNITS} code units")
        self.result = m["type"].rpartition(")")[2]
        self.names, self.kinds, self.written = {}, {}, set()
        self.code, at, u = {}, 0, self.units
        while at < len(u):
            if u[at] in (0x100, 0x200, 0x300):
                at += 4 + 2 * u[at + 1] if u[at] == 0x100 else 2 + 4 * u[at + 1] if u[at] == 0x200 else 4 + (u[at + 1] * (u[at + 2] | u[at + 3] << 16) + 1) // 2
                continue
            if u[at] & 255 not in OPS:
                raise NotReadable(f"unknown instruction {u[at] & 255:02x} at {at:04x}")
            self.code[at] = operands(u, at)
            at += self.code[at][1]
        for name, _, regs, *_ in self.code.values():
            self.written.update(_split(name, regs)[0])
        at = body["registers"] - body["in"]
        if not m["flags"] & 8:
            self.names[at] = "self" if at in self.written else "this"
            self.kinds[at] = owner
            at += 1
        for i, kind in enumerate(_params(m["type"]), 1):
            self.names[at] = f"p{i}"
            self.kinds[at] = kind
            at += 2 if kind in "JD" else 1
        self.first = {at: _Value(self.names[at], kind=k) for at, k in self.kinds.items()}
        self.kinds = {at: k for at, k in self.kinds.items() if at not in self.written}
        self._readers()
        self._ways()
        self.above, self.line = flow.dominators(self.graph, ROOT)
        if self.lost & set(self.line):                                  # filling bytes behind the last return are no way out
            raise NotReadable("a way leads out of the method")
        self.place = {b: i for i, b in enumerate(self.line)}
        self.parents = {b: [] for b in self.line}
        for b in self.line:
            for n in self.graph[b]:
                self.parents[n].append(b)
        self.start, self.steps, self.outside = ROOT, set(self.line), {}
        self._alive()
        self.body, self.end, self.known = {}, {}, {}
        for b in self.line[1:]:
            self._block(b)

    def _readers(self):
        """Kind of the numbers a register holds, when everything that reads it agrees (a bit pattern alone does not say int, float or null)."""
        seen = {}
        for at, (name, _, regs, _, index, _) in self.code.items():
            plain, kinds = name.split("/")[0], []
            word, _, tail = plain.partition("-")
            if word == "invoke" and OPS[self.units[at] & 255][2] == "method":
                owner, _, proto = self.dex.method(index)
                kinds = [] if "static" in name else [owner]
                for k in _params(proto):
                    kinds += [k] + ["?"] * (k in "JD")
            elif word == "return" and regs:
                kinds = [self.result]
            elif word in ("iput", "sput"):
                kinds = [self.dex.field(index)[2]]
            elif word.startswith("cmp"):
                kinds = ["", SHORT[tail], SHORT[tail]]
            elif word in SIGN and tail in SHORT:
                kinds = [SHORT[tail]] * 3
            elif word == "if" and len(regs) == 2:
                kinds = ["I", "I"]
            for r, k in zip(regs, kinds):
                if r in _split(name, regs)[1]:
                    seen.setdefault(r, set()).add("L" if k[:1] in ("L", "[") and k else k)
        self.hints = {r: next(iter(ks)) for r, ks in seen.items() if len(ks) == 1 and ks <= {"F", "D", "L", "Z", "J"}}

    def _table(self, at: int) -> list:
        """[(number, goal)] of a switch, or the values of an array."""
        name, place, u = self.code[at][0], self.code[at][5], self.units
        if not 0 <= place < len(u) or u[place] != {"packed-switch": 0x100, "sparse-switch": 0x200, "fill-array-data": 0x300}[name]:
            raise NotReadable(f"the table of {at:04x} is missing")
        raw = struct.pack(f"<{len(u) - place}H", *u[place:])
        count = u[place + 1]
        if name == "packed-switch":
            first, *goals = struct.unpack_from(f"<{count + 1}i", raw, 4)
            return [(first + i, at + g) for i, g in enumerate(goals)]
        if name == "sparse-switch":
            rows = struct.unpack_from(f"<{2 * count}i", raw, 4)
            return [(rows[i], at + rows[count + i]) for i in range(count)]
        number, form = struct.unpack_from("<I", raw, 4)[0], {1: "b", 2: "h", 4: "i", 8: "q"}.get(count)
        if not form:
            raise NotReadable(f"the array of {at:04x} has an unknown width")
        return list(struct.unpack_from(f"<{number}{form}", raw, 8))

    def _ways(self):
        ways, heads = {}, {0} | {c[3] for c in self.catches}
        for c in self.catches:
            for edge in c[:2]:                                            # the result of a call belongs to the call in front of it
                heads.add(edge + 1 if edge in self.code and self.code[edge][0].startswith("move-result") else edge)
        for at, (name, size, *_, goal) in self.code.items():
            after = at + size
            if name.startswith("if-"):
                ways[at] = [goal, after]
            elif name.startswith("goto"):
                ways[at] = [goal]
            elif "switch" in name:
                ways[at] = list(dict.fromkeys([g for _, g in self._table(at)] + [after]))
            elif name.startswith(("return", "throw")):
                ways[at] = []
            else:
                continue
            heads.update(ways[at], [after])
        self.blocks, self.graph, self.handlers, lost = {}, {}, {}, set()
        heads = {h for h in heads if h in self.code}
        for head in sorted(heads):
            rows, at = [], head
            while True:
                rows.append(at)
                after = at + self.code[at][1]
                if at in ways:
                    goals = ways[at]
                    break
                if after in heads or after not in self.code:
                    goals = [after]
                    break
                at = after
            self.blocks[head], self.graph[head] = rows, [g for g in goals if g in self.code]
            if len(self.graph[head]) < len(goals):
                lost.add(head)
        for start, end, kind, goal in self.catches:
            if goal not in self.blocks:
                raise NotReadable("a catch block is missing")
            self.handlers.setdefault(goal, []).append((start, end, kind))
        self.graph[ROOT], self.lost = [0] + [h for h in self.handlers if h], lost

    def _guards(self, b: int) -> list:
        """Catch blocks the steps of this block can jump to."""
        last = self.blocks[b][-1]
        return [h for h, rows in self.handlers.items() if h in self.place and any(s <= last and b < e for s, e, _ in rows)]

    def _alive(self):
        """Registers that are still read after each block."""
        first, kills, self.later = {}, {}, {}
        for b in self.line[1:]:
            need, kill = set(), set()
            for at in self.blocks[b]:
                wrote, read = _split(self.code[at][0], self.code[at][2])
                need |= set(read) - kill
                kill |= set(wrote)
            first[b], kills[b] = need, kill
        guards = {b: self._guards(b) for b in first}
        alive, changed = {b: set(x) for b, x in first.items()}, True
        while changed:
            changed = False
            for b in reversed(self.line[1:]):
                caught = set().union(*(alive[h] for h in guards[b]))
                self.later[b] = caught.union(*(alive[n] for n in self.graph[b]))
                new = first[b] | caught | self.later[b] - kills[b]
                if new != alive[b]:
                    alive[b], changed = new, True
        self.guarded = {b for b in guards if guards[b]}

    def _name(self, r: int) -> str:
        return self.names.get(r, f"v{r}")

    @staticmethod
    def _const(value: int, kind: str) -> str:
        if kind == "Z" and value in (0, 1):
            return ("false", "true")[value]
        if kind[:1] in ("L", "[") and kind and value == 0:
            return "null"
        if kind == "F":
            x = struct.unpack("<f", struct.pack("<i", value))[0]
            return f"{float(f'{x:.9g}')!r}f" if x - x == 0 else f"Float.intBitsToFloat({value})"
        if kind == "D":
            x = struct.unpack("<d", struct.pack("<q", value))[0]
            return repr(x) if x - x == 0 else f"Double.longBitsToDouble({value}L)"
        if kind == "C" and 32 <= value < 127:
            return "'" + chr(value).replace("\\", "\\\\").replace("'", "\\'") + "'"
        return f"{value}L" if kind in ("J", "wide") else str(value)

    # --- one block
    def _block(self, b: int):
        self.b, self.out, self.fresh, self.called = b, [], {}, None
        self.now = dict(self.first if b == 0 else self.known.get(self.parents[b][0], {})) if len(self.parents[b]) == 1 and b not in self.handlers else {}
        rows, self.end[b] = self.blocks[b], None
        self.uses = [_split(self.code[at][0], self.code[at][2]) for at in rows]
        for self.i, at in enumerate(rows):
            self._step(at, b)
        if self.called:
            self._effects()
            self.out.append(self.called[0] + ";")
        for r in [r for r, x in self.now.items() if x.waits]:
            if r in self.later[b] or self.now[r].effect:
                self._write(r)
        self.body[b] = self.out
        self.known[b] = {r: x for r, x in self.now.items() if x.number is None and not x.waits}

    def _single(self, r: int) -> bool:
        """Is the value that this step writes read exactly once, in this block?"""
        n = 0
        for wrote, read in self.uses[self.i + 1:]:
            n += read.count(r)
            if r in wrote:
                return n == 1 and self.b not in self.guarded
        return n == 1 and r not in self.later[self.b]

    def _write(self, r: int):
        x = self.now.pop(r)
        self.out.append(f"{self._name(r)} = {x.text};")
        if x.kind:
            self.now[r] = _Value(self._name(r), kind=x.kind)

    def _effects(self):
        """Waiting calls and reads of memory are written now: the next line must not overtake them."""
        for r in [r for r, x in self.now.items() if x.effect]:
            self._write(r)

    def _changes(self, r: int, wide: bool = False):
        """Register r gets a new value: texts that read the old one are written first."""
        new = {r, r + 1} if wide else {r}
        for other in [o for o, y in self.now.items() if o not in new and y.waits and y.reads & new]:
            self._write(other)
        for x in new:
            self.now.pop(x, None)

    def _use(self, r: int, kind: str = "") -> tuple:
        x = self.now.get(r)
        if x is None:
            return self._name(r), 9, self.kinds.get(r, "")
        if x.number is not None:
            shown = self._const(x.number, kind or x.kind)
            return shown, 8 if shown[0] == "-" else 9, kind
        if x.waits:
            del self.now[r]
        return x.text, x.strength, x.kind

    def _set(self, r: int, text: str, strength: int, kind: str, effect: bool, reads=(), compare=None):
        hang = set().union(*(self.sources.get(u, {u}) for u in reads))
        self._changes(r, kind in ("J", "D"))
        self.now[r] = _Value(text, strength, kind, None, effect, hang, compare)
        if len(text) > LONGEST or r in hang or (kind in ("J", "D") and r + 1 in hang) or not self._single(r):
            if effect:
                self._effects()
            if r in self.now and self.now[r].waits:
                self._write(r)

    def _keep(self, r: int, number: int, kind: str):
        """A constant: repeated where it is read, and written down when a later block reads it."""
        self._changes(r, kind == "wide")
        self.now[r] = _Value("", 9, kind, number)
        if r in self.later[self.b] and (self.b in self.guarded or not any(r in wrote for wrote, _ in self.uses[self.i + 1:])):
            self.out.append(f"{self._name(r)} = {self._const(number, self.hints.get(r) or kind)};")

    def _args(self, regs: list, kinds: list) -> str:
        got, i = [], 0
        for k in kinds:
            got.append(self._use(regs[i], k)[0])
            i += 2 if k in ("J", "D") else 1
        return ", ".join(got)

    def _step(self, at: int, b: int):
        name, _, regs, number, index, goal = self.code[at]
        plain = name.split("/")[0]
        word, _, tail = plain.partition("-")
        now, use, out = self.now, self._use, self.out
        read = self.uses[self.i][1]
        if self.called and not name.startswith("move-result"):
            self._effects()
            out.append(self.called[0] + ";")
            self.called = None
        waiting = [r for r in now if r in read and now[r].effect]
        if len(waiting) > 1:                                             # their order must stay
            self._effects()
        loaded = any(r in now and now[r].effect for r in read)
        self.sources = {r: now[r].reads if r in now and now[r].waits else set() if r in now and now[r].number is not None else {r} for r in read}
        every = set().union(*self.sources.values())
        if word in ("nop", "goto"):
            return
        if word == "const" and index is None:
            self._keep(regs[0], number, "wide" if "wide" in name else "")
        elif word == "const":
            if plain == "const-string":
                self._set(regs[0], f'"{_escape(self.dex.string(index))}"', 9, "Ljava/lang/String;", False)
            elif plain == "const-class":
                self._set(regs[0], java_name(self.dex.type(index)) + ".class", 9, "Ljava/lang/Class;", False)
            else:
                self._set(regs[0], f"<{self.dex.say(OPS[self.units[at] & 255][2], index)}>", 9, "", False)
        elif name.startswith("move-result"):
            text, kind, used = self.called or ("<result of the step before>", "", set())
            self.called = None
            self._effects()
            self.sources = {}
            self._set(regs[0], text, 9, kind, True, used)
        elif name == "move-exception":
            kinds = {k for _, _, k in self.handlers.get(b, [])}
            self._changes(regs[0])
            out.append(f"{self._name(regs[0])} = the caught exception;")
            if len(kinds) == 1 and None not in kinds:
                now[regs[0]] = _Value(self._name(regs[0]), kind=next(iter(kinds)))
        elif word == "move":
            if regs[1] in now and now[regs[1]].number is not None:
                self._keep(regs[0], now[regs[1]].number, now[regs[1]].kind)
            else:
                x = use(regs[1])
                self._set(regs[0], *x, loaded, read)
                if "wide" in name:
                    self._changes(regs[0] + 1)
        elif word in ("return", "throw"):
            x = use(regs[0], self.result if word == "return" else "")[0] if regs else ""
            self._effects()
            out.append(f"{word} {x};" if regs else "return;")
        elif word == "monitor":
            x = use(regs[0])[0]
            self._effects()
            out.append(f"// lock {'taken' if tail == 'enter' else 'given back'}: {x}")
        elif name == "check-cast":
            kind = self.dex.type(index)
            self._set(regs[0], f"({java_name(kind)}) {_deep(use(regs[0], kind), 8)}", 8, kind, loaded, read)
        elif name == "instance-of":
            self._set(regs[0], f"{_deep(use(regs[1]), 5)} instanceof {java_name(self.dex.type(index))}", 4, "Z", loaded, read)
        elif name == "array-length":
            self._set(regs[0], _deep(use(regs[1]), 9) + ".length", 9, "I", True, read)
        elif name == "new-instance":
            self._effects()
            self._changes(regs[0])
            later = [self.code[x] for x in self.blocks[b][self.i + 1:]]
            if any(c[0].startswith("invoke-direct") and c[2][0] == regs[0] and self.dex.method(c[4])[1] == "<init>" for c in later):
                self.fresh[regs[0]] = self.dex.type(index)
            else:
                out.append(f"{self._name(regs[0])} = new {java_name(self.dex.type(index))};    // its constructor is called later")
        elif name == "new-array":
            kind = self.dex.type(index)
            base = java_name(kind).replace("[]", "")
            self._set(regs[0], f"new {base}[{use(regs[1], 'I')[0]}]{java_name(kind)[len(base) + 2:]}", 8, kind, True, read)
        elif word == "filled":
            kind = self.dex.type(index)
            self.called = f"new {java_name(kind)} {{{self._args(regs, [kind[1:]] * len(regs))}}}", kind, every
        elif word == "fill":
            box, values = use(regs[0]), self._table(at)
            self._effects()
            shown = ", ".join(self._const(v, box[2][1:2]) for v in values[:200])
            out.append(f"{box[0]}[...] = {{{shown}{f', ... {len(values) - 200} more' if len(values) > 200 else ''}}};")
        elif word in ("aget", "aput", "iget", "iput", "sget", "sput"):
            if word[0] == "a":
                box = use(regs[1])
                kind = box[2][1:] if box[2][:1] == "[" else {"boolean": "", "byte": "B", "char": "C", "short": "S"}.get(tail, "")
                place = f"{_deep(box, 9)}[{use(regs[2], 'I')[0]}]"
            else:
                owner, field, kind = self.dex.field(index)
                place = (_deep(use(regs[1]), 9) if word[0] == "i" else java_name(owner)) + "." + field
            if word.endswith("get"):
                self._set(regs[0], place, 9, kind, True, read)
                if tail == "wide":
                    self._changes(regs[0] + 1)
            else:
                x = use(regs[0], kind or ("J" if tail == "wide" else ""))[0]
                self._effects()
                out.append(f"{place} = {x};")
        elif word == "invoke":
            self._call(name, regs, index, at, every)
        elif word in ("cmpl", "cmpg", "cmp"):
            kind = SHORT[tail]
            x, y = use(regs[1], kind), use(regs[2], kind)
            self._set(regs[0], f"{word}({x[0]}, {y[0]})", 9, "", loaded, read, (word, _deep(x, 5), _deep(y, 5)))
        elif word == "if":
            self.end[b] = "if", self._test(regs, REL[tail[:2]], tail.endswith("z")), goal, at + 2
            self._effects()
        elif word in ("packed", "sparse"):
            x = use(regs[0], "I")[0]
            self._effects()
            self.end[b] = "switch", x, self._table(at), at + 3
        else:
            self._calculate(plain.split("-"), regs, number, loaded, read)

    def _test(self, regs: list, sign: str, zero: bool) -> tuple:
        """(condition, its opposite)"""
        now, use = self.now, self._use
        if not zero:
            kind = next((k for k in (now[r].kind if r in now else self.kinds.get(r, "") for r in regs) if k), "")
            x, y = _deep(use(regs[0], kind), 5), _deep(use(regs[1], kind), 5)
            return f"{x} {sign} {y}", f"{x} {BACK[sign]} {y}"
        three = now[regs[0]].compare if regs[0] in now else None
        x = use(regs[0])
        if three:
            how, p, q = three                                            # cmpl gives -1 and cmpg gives 1 when a value is no number
            if how == "cmp" or sign in ("==", "!="):
                return f"{p} {sign} {q}", f"{p} {BACK[sign]} {q}"
            if sign in ((">", ">=") if how == "cmpg" else ("<", "<=")):
                return f"!({p} {BACK[sign]} {q})", f"{p} {BACK[sign]} {q}"
            return f"{p} {sign} {q}", f"!({p} {sign} {q})"
        if x[2] == "Z" and sign in ("==", "!="):
            return (f"!{_deep(x, 8)}", x[0])[::1 if sign == "==" else -1]
        nothing = "null" if x[2][:1] in ("L", "[") and x[2] else "0"
        return f"{_deep(x, 5)} {sign} {nothing}", f"{_deep(x, 5)} {BACK[sign]} {nothing}"

    def _calculate(self, parts: list, regs: list, number, loaded: bool, read: list):
        use = self._use
        if parts[0] in ("neg", "not"):
            k = SHORT[parts[1]]
            self._set(regs[0], ("-" if parts[0] == "neg" else "~") + _deep(use(regs[1], k), 9), 8, k, loaded, read)
            return
        if "to" in parts:
            k = SHORT[parts[2]]
            self._set(regs[0], f"({parts[2]}) {_deep(use(regs[1], SHORT[parts[0]]), 8)}", 8, k, loaded, read)
            return
        (sign, power), k = SIGN[parts[0]], SHORT[parts[1]] if len(parts) > 1 else "I"
        if number is not None:
            x, y = use(regs[1], k), (str(number), 9 if number >= 0 else 8, k)
            if parts[0] == "rsub":
                x, y = y, x
            elif parts[0] == "add" and number < 0:
                sign, y = "-", (str(-number), 9, k)
        else:
            one, two = regs if len(regs) == 2 else regs[1:]
            x, y = use(one, k), use(two, "I" if parts[0] in ("shl", "shr", "ushr") else k)
        if x[2] == y[2] == "Z" and power < 4:
            k = "Z"
        effect = loaded or parts[0] in ("div", "rem") and k in "IJ"         # a division by zero must stay where it is
        self._set(regs[0], f"{_deep(x, power)} {sign} {_deep(y, power + 1)}", power, k, effect, read)

    def _call(self, name: str, regs: list, index: int, at: int, every: set):
        if OPS[self.units[at] & 255][2] != "method":
            self.called = f"<{self.dex.say('call_site', index)}>({', '.join(self._use(r)[0] for r in regs)})", "", every
        else:
            owner, method, proto = self.dex.method(index)
            kinds, result = _params(proto), proto.rpartition(")")[2]
            if name.startswith("invoke-static"):
                self.called = f"{java_name(owner)}.{method}({self._args(regs, kinds)})", result, every
            elif method == "<init>":
                kind = self.fresh.pop(regs[0], None)
                if kind:
                    given = self._args(regs[1:], kinds)
                    self._effects()
                    self._set(regs[0], f"new {java_name(kind)}({given})", 8, kind, True, regs[1:])
                    return
                me = self._use(regs[0])[0]
                word = ("this" if owner == self.owner else "super") if me == "this" else f"{me}.<constructor of {java_name(owner)}>"
                self.called = f"{word}({self._args(regs[1:], kinds)})", result, every
            else:
                me = _deep(self._use(regs[0], owner), 9)
                self.called = f"{'super' if name.startswith('invoke-super') else me}.{method}({self._args(regs[1:], kinds)})", result, every
        self._effects()

    # --- the order of the blocks
    @staticmethod
    def _opposite(c):
        return c[1], c[0]

    @staticmethod
    def _words(c) -> str:
        return c[0]

    def _content(self, b: int, after, loop, leave, depth: int, out: list):
        if b == ROOT:
            if not self.handlers:
                self._goto(0, after, loop, leave, depth, out)
                return
            out.append((depth, "try {"))
            self._goto(0, after, loop, leave, depth + 1, out)
            for goal, rows in self.handlers.items():
                kinds = " | ".join(dict.fromkeys(java_name(k) if k else "everything" for _, _, k in rows))
                where = ", ".join(dict.fromkeys(f"{s:04x} to {e:04x}" for s, e, _ in rows))
                out.append((depth, f"}} catch ({kinds}) {{    // only for the steps {where}"))
                self._goto(goal, after, loop, leave, depth + 1, out)
            out.append((depth, "}"))
            return
        if any(b in c[:2] for c in self.catches):
            out.append((depth, f"// step {b:04x}"))
        out += [(depth, line) for line in self.body[b]]
        end = self.end[b]
        if end is None:
            if self.graph[b]:
                self._goto(self.graph[b][0], after, loop, leave, depth, out)
        elif end[0] == "if":
            self._if(end[1], end[2], end[3], after, loop, leave, depth, out)
        else:
            arms = {}
            for number, goal in end[2]:
                arms.setdefault(goal, []).append(str(number))
            out.append((depth, f"switch ({end[1]}) {{"))
            for goal, numbers in [*((g, n) for g, n in arms.items() if g != end[3]), (end[3], None)]:
                out.append((depth, " ".join(f"case {n}:" for n in numbers) if numbers else "default:"))
                self._goto(goal, None, loop, after, depth + 1, out)
                if not out[-1][1].startswith((*pseudo.JUMPS, "throw")):
                    out.append((depth + 1, "break;"))
            out.append((depth, "}"))

    def _frame(self, name: str, body: str) -> list:
        rows = [r.replace("while (1) {", "while (true) {") if r.strip() == "while (1) {" else r for r in body.split("\n")]
        if "self" in self.names.values():
            rows.insert(0, "    self = this;")
        return [name + " {", *rows, "}"]


def declared(m: dict, owner: str) -> str:
    head = words(m["flags"] & 0xFFFF)
    given = ", ".join(f"{java_name(k)} p{i}" for i, k in enumerate(_params(m["type"]), 1))
    if m["name"] == "<clinit>":
        return "static"
    if m["name"] == "<init>":
        return f"{head}{java_name(owner).rpartition('.')[2]}({given})"
    return f"{head}{java_name(m['type'].rpartition(')')[2])} {m['name']}({given})"


def source(dex: Dex, counts: dict):
    """Yields the lines of all classes; counts gets rebuilt, with_goto, not_rebuilt."""
    for key in ("rebuilt", "with_goto", "not_rebuilt"):
        counts.setdefault(key, 0)
    for item in dex.classes():
        if type(item) is str:
            yield f"// {item}"
            continue
        what = "interface" if item["flags"] & 0x200 else "class"
        above = f" extends {java_name(item['above'])}" if item["above"] and item["above"] != "Ljava/lang/Object;" else ""
        also = f" implements {', '.join(map(java_name, item['interfaces']))}" if item["interfaces"] else ""
        yield f"{words(item['flags'] & 0xFFFF, 'class')}{what} {java_name(item['name'])}{above}{also} {{"
        for flags, name, kind in item["fields"]:
            yield f"    {words(flags, 'field')}{java_name(kind)} {name};"
        for m in item["methods"]:
            yield ""
            if not m["code"]:
                yield f"    {declared(m, item['name'])};"
                continue
            try:
                rows = Method(dex, item["name"], m).lines(declared(m, item["name"]))
                counts["rebuilt"] += 1
                counts["with_goto"] += any(r.lstrip().startswith("goto L_") for r in rows)
            except (NotReadable, pseudo.NotRebuilt, struct.error, KeyError, IndexError, ValueError, RecursionError) as exc:
                counts["not_rebuilt"] += 1
                rows = [f"{declared(m, item['name'])};    // not rebuilt: {exc if isinstance(exc, ValueError) else type(exc).__name__}; see the listing"]
            for r in rows:
                yield f"    {r}"
        yield "}"
        yield ""
