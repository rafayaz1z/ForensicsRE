"""Listing and simple pseudo-C for ARM64, ARM/Thumb and MIPS programs (rx-05, gap G68). Own code; nothing is run.

Analogy: the same newspaper in three languages. arm64.py, arm32.py and mips.py read the words, risc_lift.py translates each instruction
into one common form, and this module does the rest once: which way the program goes, what stands on the stack, loops, switches, text.
The text itself is written by pseudo.py, the x86 part; the limits named there count here too.

A jump table is followed without knowing the habits of a compiler: the code before the jump is worked out as a formula, the comparison in
front of it says how many rows there are, and the formula is then filled in row by row. Every row must land inside the function.
"""
from __future__ import annotations

import re
import struct
import time

from . import callmap, flow, functions, gocode, pseudo, pseudo_more, risc_helpers, risc_lift, risc_vectors, vector_helpers, vectors
from .arm64 import Place
from .disasm import Target
from .pseudo import COUNTS, NotRebuilt, cut, k, kind_of, names, op, rel, size_of, sx, text, weight, zx
from .risc_lift import FLOAT_COND, Unlifted, insert, joined

MAX_INSTRUCTIONS, MAX_FUNCTIONS, TIME_LIMIT, PSEUDO_LIMIT = 400_000, 20_000, 25.0, 25.0
MAX_NODES, MAX_ARMS = 20_000, 1_024
CPU = {40: "arm", 183: "arm64", 8: "mips"}
TO_X86 = {"eq": "e", "ne": "ne", "mi": "s", "pl": "ns", "hi": "a", "ls": "be", "ge": "ge", "lt": "l", "gt": "g", "le": "le"}
DIVIDE = {"__aeabi_idiv": "4s", "__aeabi_idivmod": "4s", "__divsi3": "4s", "__aeabi_uidiv": "4", "__aeabi_uidivmod": "4", "__udivsi3": "4", "__aeabi_ldivmod": "8s", "__aeabi_uldivmod": "8", "__aeabi_lmul": "8*", "__muldi3": "8*"}
HELPERS = {  # name: text
    **{f"s{n}_of{f}": f"static inline u{n} s{n}_of{f}(u{f} a) {{ f{f} x = f{f}_(a); return x != x ? 0 : x <= -0x1p{n - 1} ? (u{n})1 << {n - 1} : x >= 0x1p{n - 1} ? ((u{n})1 << {n - 1}) - 1 : (u{n})(i{n})x; }}" for n in (32, 64) for f in (32, 64)},
    **{f"u{n}_of{f}": f"static inline u{n} u{n}_of{f}(u{f} a) {{ f{f} x = f{f}_(a); return x > 0 ? x >= 0x1p{n} ? (u{n})-1 : (u{n})x : 0; }}" for n in (32, 64) for f in (32, 64)},
    **{f"m{n}_of{f}": f"static inline u{n} m{n}_of{f}(u{f} a) {{ f{f} x = f{f}_(a); return x > -0x1p{n - 1} - {'1' if n == 32 and f == 64 else '0'} && x < 0x1p{n - 1} ? (u{n})(i{n})x : x == -0x1p{n - 1} ? (u{n})1 << {n - 1} : ((u{n})1 << {n - 1}) - 1; }}"
       for n in (32, 64) for f in (32, 64)},
    **{f"f{f}_of_u64": f"static inline u{f} f{f}_of_u64(u64 a) {{ return b{f}((f{f})a); }}" for f in (32, 64)},
    **{f"bits_turned{n}": f"static inline u{n} bits_turned{n}(u{n} a) {{ u{n} r = 0; for (int i = 0; i < {n}; i++) r |= (a >> i & 1) << ({n - 1} - i); return r; }}" for n in (32, 64)}}


def machine_of(parsed: dict) -> str | None:
    if parsed.get("format") == "pe":                                      # Windows programs: only ARM64
        return "arm64" if (parsed.get("coff") or {}).get("machine") == 0xAA64 else None
    return CPU.get((parsed.get("header") or {}).get("machine"))


# ------------------------------------------------------------------------------------------------ working out values
def rebuild(e, leaf):
    """The same expression with every register and every load looked up in leaf(e); numbers are worked out on the way."""
    kind = e[0]
    if kind in ("v", "cond"):
        return leaf(e)
    if kind == "k":
        return e
    if kind == "load":
        return leaf(("load", rebuild(e[1], leaf), e[2]))
    if kind == "op":
        a, b, sign, size = rebuild(e[2], leaf), rebuild(e[3], leaf), e[1], e[4]
        if a[0] == b[0] == "k" and sign in (">>s", "ror", "/", "%", "&&", "||"):
            x, y, n = a[1], b[1], 8 * size
            if sign == ">>s":
                return k(pseudo.signed(x, a[2]) >> min(y, n), size)
            if sign == "ror":
                return k(x >> y % n | x << n - y % n, size) if y % n else a
            if sign in "/%" and y:
                return k(x // y if sign == "/" else x % y, size)
        return op(sign, a, b, size)
    if kind in ("zx", "sx", "cut"):
        return {"zx": zx, "sx": sx, "cut": cut}[kind](rebuild(e[1], leaf), e[2])
    if kind == "if":
        c, a, b = (rebuild(x, leaf) for x in e[1:4])
        known = decided(c)
        return a if known is True else b if known is False or a == b else ("if", c, a, b, e[4])
    if kind == "rel":
        return rel(e[1], rebuild(e[2], leaf), rebuild(e[3], leaf), e[4])
    return tuple(rebuild(x, leaf) if type(x) is tuple else x for x in e)


def decided(c) -> bool | None:
    if c[0] == "rel" and c[2][0] == c[3][0] == "k":
        a, b = (pseudo.signed(x[1], x[2]) if c[4] else x[1] for x in c[2:4])
        return {"==": a == b, "!=": a != b, "<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[c[1]]
    if c[0] == "not":
        inner = decided(c[1])
        return None if inner is None else not inner
    return None


def flip(c):
    return pseudo.no(c)


def offset_of(e, where: dict) -> int | None:
    """How far from the first stack height an address is, when it is a stack register plus a number."""
    if e[0] == "v":
        return where.get(e[1])
    if e[0] == "op" and e[1] in "+-" and e[3][0] == "k" and (base := offset_of(e[2], where)) is not None:
        n = pseudo.signed(e[3][1], e[3][2])
        return base + n if e[1] == "+" else base - n
    return None


def flag_condition(flags, cc: str):
    """The condition of a processor of the ARM family from the last flags, as an expression. None: not known."""
    if flags is None:
        return None
    kind = flags[0]
    if kind == "pick":
        c, new, old = flags[1:]
        a = flag_condition(new, cc)
        if type(old) is int:
            n, z, carry, v = (old >> i & 1 for i in (3, 2, 1, 0))
            yes = {"eq": z, "ne": not z, "cs": carry, "cc": not carry, "mi": n, "pl": not n, "vs": v, "vc": not v, "hi": carry and not z, "ls": not carry or z, "ge": n == v, "lt": n != v,
                   "gt": not z and n == v, "le": z or n != v}[cc]
            return None if a is None else ("op", "||", flip(c), a, 1) if yes else ("op", "&&", c, a, 1)
        b = flag_condition(old, cc)
        return None if a is None or b is None else ("op", "||", ("op", "&&", c, a, 1), ("op", "&&", flip(c), b, 1), 1)
    _, size, a, b = flags
    zero = k(0, size)
    if kind == "float":
        sign, opposite = FLOAT_COND[cc]
        c = "frel", sign, a, b, size
        return ("not", c) if opposite else c
    signs = {"lt": "<", "ge": ">=", "le": "<=", "gt": ">"}
    if kind == "wide":                                                    # 8 bytes compared in two steps: only less or not less is known
        return rel("<" if cc in ("lt", "cc") else ">=", a, b, cc in ("lt", "ge")) if cc in ("lt", "ge", "cc", "cs") else None
    if cc in ("vs", "vc"):                                                # a signed sum or difference that did not fit
        if kind not in ("sub", "add"):
            return None
        full = op("-", a, b, size)                                         # after an addition a is the sum and b one of the two numbers
        return rel("<" if cc == "vs" else ">=", op("&", op("^", a, b, size), op("^", a, full, size), size), zero, True)
    if cc in ("eq", "ne"):
        return None if kind == "none" else rel("==" if cc == "eq" else "!=", a, b if kind == "sub" else zero)
    if kind == "sub":
        if cc in ("mi", "pl"):
            return rel("<" if cc == "mi" else ">=", op("-", a, b, size), zero, True)
        if cc in signs:
            return rel(signs[cc], a, b, True)
        return rel({"cs": ">=", "cc": "<", "hi": ">", "ls": "<="}[cc], a, b) if cc in ("cs", "cc", "hi", "ls") else None
    if cc in ("mi", "pl") and kind in ("and", "add", "shift"):
        return rel("<" if cc == "mi" else ">=", a, zero, True)
    if kind == "and" and cc in signs:                                     # the overflow flag is 0 after a logical instruction
        return rel(signs[cc], a, zero, True)
    if kind == "add" and cc in ("cs", "cc"):
        return rel("<" if cc == "cs" else ">=", a, b)
    if kind == "shift" and cc in ("cs", "cc"):
        return rel("!=" if cc == "cs" else "==", b, zero)
    return None


HELPERS.update(risc_vectors.HELPERS)


UNREAD = Unlifted, TypeError, ValueError, KeyError, IndexError, AttributeError          # damaged code: the step stays assembly


def _wide_floats(data: bytes, parsed: dict) -> bool:
    """32-bit MIPS: has every floating point register 64 bits? The program says so itself (section .MIPS.abiflags), and programs with MSA always do."""
    if parsed["format"] != "elf" or parsed["header"].get("machine_name", "") and data[4] == 2:
        return False
    for one in parsed.get("sections", []):
        if one["name"] == ".MIPS.abiflags":
            flags = data[one["offset"]:one["offset"] + 8]
            return len(flags) == 8 and (flags[7] in (4, 6, 7) or flags[5] == 3)
    return bool((parsed["header"].get("flags", 0) or 0) & 0x200)


class Node:
    """One step of the walk: an instruction (for MIPS with the one behind the jump), what it does, and where it goes."""
    __slots__ = ("address", "after", "step", "effects", "late", "control", "next", "plain", "arms", "pick")

    def __init__(self, address: int, step):
        self.address, self.step, self.effects, self.late, self.control = address, step, [], [], ("next",)
        self.next, self.plain, self.arms, self.after, self.pick = [], [], None, address + step.size, None


# ------------------------------------------------------------------------------------------------ the program
class Program:
    """The same face as native.Program: listing(), pseudo(), counts, limits, starts, names, bits."""

    def __init__(self, data: bytes, parsed: dict):
        self.cpu = machine_of(parsed)
        self.deadline = time.monotonic() + TIME_LIMIT
        self.image = callmap.Image(data, parsed)
        self.windows = parsed["format"] == "pe"
        self.image.big = self.big = not self.windows and data[5:6] == b"\x02"
        self.bits, self.fixed_place = self.image.bits, not self.windows and parsed["header"].get("type") != 3
        self.arch = {"arm": risc_lift.Arm32, "arm64": risc_lift.Arm64}[self.cpu]() if self.cpu != "mips" else risc_lift.Mips(self.bits, self.big, _wide_floats(data, parsed))
        self.order = ">" if self.big else "<"
        self.ranges = [(base, base + len(code), code) for base, _o, code in self.image.code]
        self.fixed = [(s["vaddr"], s["vaddr"] + s["filesz"]) for s in parsed.get("segments", []) if s["type_name"] == "LOAD" and "W" not in s["flags"]]
        if self.windows:
            self.fixed = [(self.image.base + s["virtual_address"], self.image.base + s["virtual_address"] + s["raw_size"]) for s in parsed["sections"] if not s["characteristics"] >> 31]
        self.short_isa = {}                                               # rx-16: {start: "MIPS16e" or "microMIPS"}
        symbols, self.data_marks = self._symbols()
        if self.cpu == "mips":
            flags = parsed["header"].get("flags", 0) or 0
            guess = "microMIPS" if flags & 0x02000000 else "MIPS16e" if flags & 0x04000000 else None
            for a in symbols:
                if a & 1 and guess:
                    self.short_isa.setdefault(a & ~1, guess)
            symbols = {a & ~1: n for a, n in symbols.items()}
        self.slots, self.got, self.local = callmap.slots(self.image), None, None
        if self.cpu == "mips":
            self._mips_table()
        found = functions.find(data, parsed)
        entry = parsed["optional"]["image_base"] + parsed["optional"]["entry_point"] if self.windows else parsed["header"]["entry_point"]
        self.thumb = {}                                                   # {start: Thumb?}
        raw = {**dict.fromkeys(found["starts"]), **dict.fromkeys(symbols)}
        if entry:
            raw[entry] = None
        starts = {}
        for a in raw:
            even = a & ~1 if self.cpu == "arm" else a
            if self.cpu == "arm" and a & 1:
                self.thumb[even] = True
            starts[even] = None
        self.names = {a & ~1 if self.cpu == "arm" else a: n for a, n in symbols.items()}
        for a, name in gocode.names(found.get("go")).items():             # rx-06
            self.names.setdefault(a, name)
        self.known = {}
        for a, (what, _size, _libs) in functions.recognise(self.image, found["starts"]).items():
            self.names.setdefault(a & ~1 if self.cpu == "arm" else a, what[0] + " (fits a known C library function)")
        self.entry = entry & ~1 if self.cpu == "arm" else entry
        if not self._code(self.entry):
            self.entry = None
        every = sorted(a for a in starts if self._code(a) and a % 2 == 0)
        self.short_starts = [a for a in every if a in self.short_isa]
        self.ends = every
        self.starts = sorted(a for a in starts if self._code(a) and (a % 4 == 0 or self.cpu == "arm" and a % 2 == 0) and a not in self.short_isa)
        if self.cpu == "arm":
            self._modes({a for a in symbols if not a & 1} | ({entry} if entry and not entry & 1 else set()))
        self.stub_names = {}
        self.counts = {"functions": 0, "instructions": 0, "not_decoded": 0, "computed_jumps": 0, "jump_tables": 0, "blocks": 0, "loops": 0, "functions_found": len(self.starts)}
        self.limits, self.found = [], {}

    # ---- what stands where
    def _code(self, address) -> tuple | None:
        return next(((low, code) for low, high, code in self.ranges if low <= address < high), None) if address is not None else None

    def _symbols(self) -> tuple:
        """({address with the Thumb bit: name}, {address: "a", "t" or "d"} from the marks $a, $t, $d, $x of the ARM family)."""
        image, out, marks = self.image, {}, {}
        data, sections, order, wide = image.data, image.parsed.get("sections", []), self.order, image.bits == 64
        size = 24 if wide else 16
        for s in () if self.windows else sections:
            if s["type"] not in (2, 11) or not 0 < s["link"] < len(sections):
                continue
            base = sections[s["link"]]["offset"]
            for at in range(s["offset"], min(s["offset"] + s["size"], len(data)) - size + 1, size):
                if wide:
                    name, info, other, part, where, _ = struct.unpack_from(order + "IBBHQQ", data, at)
                else:
                    name, where, _, info, other, part = struct.unpack_from(order + "IIIBBH", data, at)
                if self.cpu == "mips" and info & 15 == 2 and part and (other & 0xF0 == 0xF0 or other & 0xC0 == 0x80):   # rx-16
                    self.short_isa[where & ~1] = "MIPS16e" if other & 0xF0 == 0xF0 else "microMIPS"
                if not part or not name or len(out) > callmap.MAX_SLOTS:
                    continue
                first = data[base + name:base + name + 2]
                if first[:1] == b"$" and info & 15 == 0:
                    marks[where] = chr(first[1]) if len(first) > 1 else ""
                elif info & 15 == 2:
                    end = data.find(b"\0", base + name, base + name + 400)
                    if end > 0:
                        out.setdefault(where, data[base + name:end].decode("utf-8", "replace"))
        return out, marks

    def _mips_table(self):
        """MIPS programs reach functions through one table (GOT): first fixed addresses, then one row for each named symbol."""
        image = self.image
        place = next((s for s in image.parsed.get("segments", []) if s["type_name"] == "DYNAMIC"), None)
        if not place:
            return
        word, data = self.bits // 8, image.data
        tags = {}
        for at in range(place["offset"], min(place["offset"] + place["filesz"], len(data)) - 2 * word + 1, 2 * word):
            tag, number = struct.unpack_from(self.order + ("QQ" if word == 8 else "II"), data, at)
            if not tag:
                break
            tags[tag] = number
        table, local, count, first = (tags.get(t) for t in (3, 0x7000000A, 0x70000011, 0x70000013))
        if None in (table, local, count, first):
            return
        self.got = table + 0x7FF0
        self.local = table, table + local * word
        symbols, strings = image.offset(tags.get(6, 0)), image.offset(tags.get(5, 0))
        size = 24 if word == 8 else 16
        for i in range(first, min(count, first + callmap.MAX_SLOTS)):
            if symbols is None or strings is None or symbols + (i + 1) * size > len(data):
                break
            start = strings + struct.unpack_from(self.order + "I", data, symbols + i * size)[0]
            end = data.find(b"\0", start, start + 400)
            if end > start:
                self.slots[table + (local + i - first) * word] = data[start:end].decode("utf-8", "replace")

    def number(self, address: int, size: int) -> int | None:
        at = self.image.offset(address)
        if at is None or at + size > len(self.image.data):
            return None
        return int.from_bytes(self.image.data[at:at + size], "big" if self.big else "little")

    def constant(self, address: int, size: int) -> int | None:
        """A number the program can not change: code, read-only data, and the first part of the MIPS table."""
        if any(a <= address and address + size <= b for a, b in self.fixed) or self.local and self.local[0] <= address < self.local[1]:
            return self.number(address, size)
        return None

    def _modes(self, arm_words: set):
        """ARM or Thumb, for every start: symbols and the entry say it, calls pass it on, else the first instructions decide."""
        from . import arm32
        for a in arm_words:
            self.thumb.setdefault(a, False)
        for low, high, code in self.ranges:
            for mode in (False, True) if len(code) < 8_000_000 else ():
                if mode:
                    half = struct.unpack(f"<{len(code) // 2}H", code[:len(code) // 2 * 2])
                    for i in range(len(half) - 1):
                        a, b = half[i], half[i + 1]
                        if a >> 11 == 0x1E and b & 0xC000 == 0xC000 and (b & 0x1000 or not b & 1):
                            one = arm32.decode(code, 2 * i, low + 2 * i, True)
                            if one.name in ("bl", "blx") and type(one.operands[0]) is Target:
                                self.thumb.setdefault(one.operands[0].value & ~1, one.name == "bl")
        for a in self.starts:
            if a not in self.thumb:
                _, code = self._code(a)
                at = a - self._code(a)[0]
                if a % 4:
                    self.thumb[a] = True
                    continue
                bad = [sum(x.name == "(bad)" for _, x in zip(range(8), arm32.sweep(code[at:at + 32], a, mode))) for mode in (False, True)]
                first = int.from_bytes(code[at + 2:at + 4], "little")
                self.thumb[a] = bad[0] > bad[1] or bad[0] == bad[1] and first >> 12 != 14

    def name(self, address: int) -> str:
        address = address & ~1 if self.cpu == "arm" else address
        return self.names.get(address) or self.stub(address) or ("entry" if address == self.entry else f"sub_{address:x}")

    def stub(self, address: int) -> str:
        """The imported function a few instructions lead to (the linkage table)."""
        address = address & ~1 if self.cpu == "arm" else address
        if address in self.stub_names:
            return self.stub_names[address]
        out = ""
        if self.slots and address not in self.names:
            out = self._stub(address, False) or (self._stub(address, True) if self.cpu == "arm" else "")
        self.stub_names[address] = out
        return out

    def _stub(self, address: int, thumb: bool) -> str:
        where = self._code(address)
        if not where:
            return ""
        env, at, state = {}, address, (thumb, ())
        if self.got:
            env["gp"] = k(self.got, self.bits // 8)
        for _ in range(8):
            try:
                step, state = self.arch.step(where[1], at - where[0], at, state)
                way, effects = self.arch.way(step), self.arch.lift(step)
            except UNREAD:
                return ""
            leaf = self.path_leaf(env, at)
            if step.name == "bx" and step.operands[0] == "pc":            # from Thumb to ARM code
                at, state = at + 4 & ~3, (False, ())
                continue
            if way[0] in ("go", "call"):
                return self.slot_of(rebuild(way[1], leaf))
            if way[0] != "next":
                return ""
            self.run(env, effects, leaf)
            at += step.size
        return ""

    def slot_of(self, e) -> str:
        """The imported name behind a load from a known row of the import table."""
        if e[0] in ("zx", "sx"):
            e = e[1]
        return self.slots.get(e[1][1], "") if e[0] == "load" and e[1][0] == "k" else ""

    # ---- values along one way through the code
    def path_leaf(self, env: dict, at: int, flags=None):
        w = self.bits // 8

        def leaf(e):
            if e[0] == "v":
                return env.get(e[1], e)
            if e[0] == "cond":
                return flag_condition(flags, e[1]) or e
            if self.got and e[1] in env.get("*", {}) and env["*"][e[1]] == k(self.got, w):
                return k(self.got, w)
            if e[1][0] == "k" and e[1][1] not in self.slots:
                value = self.constant(e[1][1], e[2])
                if value is not None:
                    return k(value, e[2])
            return e
        return leaf

    def run(self, env: dict, effects: list, leaf):
        """Carries out the effects on the values known so far."""
        new = {}
        for x in effects:
            if x[0] == "set":
                new[x[1]] = rebuild(x[2], leaf)
            elif x[0] == "pair":
                e = rebuild(x[3], leaf)
                new[x[1]], new[x[2]] = cut(e, 4), cut(op(">>", e, k(32, 1), 8), 4)
            elif x[0] == "ask":                                           # nobody knows what it gives
                new.update((r, ("v", f"?{r}{len(env)}{id(x)}", self.arch.size_of(r))) for r in x[1])
            elif x[0] == "store":
                a = rebuild(x[1], leaf)
                new["*"] = {**env.get("*", {}), **new.get("*", {}), a: rebuild(x[2], leaf)} if a[0] in ("v", "op") and weight(a) < 6 else new.get("*", env.get("*", {}))
        for n, e in new.items():
            env[n] = e if n == "*" or weight(e) <= 40 else ("v", f"?{n}{len(env)}{id(e)}", self.arch.size_of(n))

    def walk(self, start: int, stop: int) -> dict:
        """{address: Node} reached from start without leaving start..stop. An odd address is the second part of a step that is only done on a condition."""
        base, code = self._code(start)
        arch, w, nodes = self.arch, self.bits // 8, {}
        env = {"T9": k(start, w)} if self.cpu == "mips" else {}
        if self.cpu == "mips" and self.got and self.fixed_place:
            env["gp"] = k(self.got, w)
        ways = [(start, (self.thumb.get(start, False), ()) if self.cpu == "arm" else None, env, None, (), False)]
        while ways and len(nodes) < MAX_NODES:
            at, state, env, flags, seen, forced = ways.pop()
            env = dict(env)
            while start <= at < stop and at not in nodes and len(nodes) < MAX_NODES:
                real = at & ~1 if at & 1 else at
                step, after = arch.step(code, real - base, real, state)
                node = nodes[at] = Node(at, step)
                try:
                    way, effects = arch.way(step), arch.lift(step)
                except UNREAD:
                    way, effects = ("next",), [("asm", step)]
                    if step.name in ("bgezal", "bltzal", "jalx", "bl") or step.operands and step.operands[0] == "pc":
                        way, effects = ("stop",), [("asm", step)]
                leaf = self.path_leaf(env, real, flags)
                node.after = following = real + step.size
                # --- 32-bit ARM: a step with a condition
                if step.cond and not at & 1:
                    simple = way[0] == "next" and all(x[0] in ("set", "pair") and not self._loads(x[-1]) for x in effects) and effects
                    compare = way[0] == "next" and len(effects) == 1 and effects[0][0] == "flags"
                    if way[0] == "jump":
                        way, effects = ("if", ("cond", step.cond), way[1]), []
                    elif simple:
                        effects = [("set", x[1], ("if", ("cond", step.cond), x[2], ("v", x[1], size_of(x[2])), size_of(x[2]))) if x[0] == "set" else
                                   ("pair", x[1], x[2], ("if", ("cond", step.cond), x[3], joined(("v", x[1], 4), ("v", x[2], 4)), 8)) for x in effects]
                    elif compare:
                        effects = [("pick", ("cond", step.cond), effects[0][1:], "before")]
                    elif effects or way[0] != "next":
                        node.control = "if", ("cond", step.cond), at | 1
                        node.next = [at | 1, following]
                        c = rebuild(("cond", step.cond), leaf)
                        ways.append((following, after, env, flags, (*seen, (c, False)), False))
                        seen = (*seen, (c, True))
                        node.after = at
                        at |= 1
                        continue
                # --- MIPS: the step behind a jump is done first
                if arch.name == "MIPS" and arch.has_slot(step) and way[0] != "stop" and real + 4 < stop:
                    following = real + 8
                    slot, _ = arch.step(code, real + 4 - base, real + 4, None)
                    try:
                        if arch.has_slot(slot):
                            raise Unlifted
                        late = arch.lift(slot)
                    except UNREAD:
                        late = [("asm", slot)]
                    if way[0] == "if" and way[3]:                         # "likely": only when the jump is taken
                        second = real + 5
                        if second not in nodes:
                            extra = nodes[second] = Node(second, slot)
                            extra.effects, extra.control, extra.next, extra.after = late, ("jump", way[2]), [way[2]], way[2]
                        node.control, node.next = ("if", way[1], second), [second, following]
                        c = rebuild(way[1], leaf)
                        branch = dict(env)
                        self.run(branch, late, self.path_leaf(branch, real))
                        ways.append((way[2], after, branch, flags, (*seen, (c, True)), False))
                        seen, at = (*seen, (c, False)), following
                        continue
                    node.late = late
                node.effects, node.control, node.after = effects, way, following
                # --- where it goes
                target = None
                if way[0] in ("call", "go"):
                    target = rebuild(way[1], leaf)
                    node.pick = self.slot_of(target) or (target[1] if target[0] == "k" else None)
                cond = rebuild(way[1], leaf) if way[0] == "if" else None
                new_flags = self.flags_after(effects, leaf, flags)
                self.run(env, effects, leaf)
                if node.late:
                    self.run(env, node.late, self.path_leaf(env, real, flags))
                flags = new_flags
                if way[0] == "call":
                    for r in {arch.result, *arch.lost, *env} - arch.saved - {arch.sp, "*"}:
                        env[r] = "v", f"?{r}_{real:x}", arch.size_of(r)
                    flags = None
                    if self.called(node) in flow.NO_RETURN:
                        node.control = "call", way[1], True
                        break
                if way[0] in ("ret", "stop"):
                    break
                if way[0] == "go" and target[0] == "k" and start <= target[1] & ~1 < stop:
                    node.control = way = "jump", target[1] & ~1 if self.cpu == "arm" else target[1]
                    node.pick = None
                if way[0] == "jump" and not start <= way[1] < stop:       # leaves for another function
                    node.pick = way[1] | (after[0] if after else 0)
                    node.control = "go", k(node.pick, w)
                    break
                if way[0] == "jump":
                    node.next, at = [way[1]], way[1]
                    state = after
                    continue
                if way[0] == "if":
                    node.next = [way[2], following]
                    ways.append((way[2], after, env, flags, (*seen, (cond, True)), False))
                    seen, at, state = (*seen, (cond, False)), following, after
                    continue
                if way[0] == "go":
                    if node.pick is None:
                        node.arms = self.arms(target, seen, start, stop)
                        for a in set(node.arms[1]) if node.arms else ():
                            ways.append((a, (after[0], ()) if after else None, env, None, (), False))
                        node.next = list(dict.fromkeys(node.arms[1])) if node.arms else []
                    break
                node.next, at, state = [following], following, after
        return nodes

    @staticmethod
    def _loads(e) -> bool:
        return pseudo.has_load(e) if type(e) is tuple else False

    @staticmethod
    def flags_after(effects: list, leaf, flags):
        for x in effects:
            if x[0] == "flags":
                flags = (*x[1:3], rebuild(x[3], leaf), rebuild(x[4], leaf))
            elif x[0] == "pick":
                flags = "pick", rebuild(x[1], leaf), (*x[2][:2], rebuild(x[2][2], leaf), rebuild(x[2][3], leaf)), flags if x[3] == "before" else x[3]
            elif x[0] == "wide flags":
                flags = None
            elif x[0] in ("take fcmp", "asm"):
                flags = None
        return flags

    def arms(self, target, seen: tuple, start: int, stop: int) -> tuple | None:
        """(the row number as an expression, [addresses]) of a jump table, or None when it is not certain."""
        parts, todo = [], [target]
        while todo:
            e = todo.pop()
            parts.append(e)
            todo += [x for x in e[1:] if type(x) is tuple]

        def bare(e):
            while e[0] in ("zx", "cut", "sx") and size_of(e[1]) >= 4:
                e = e[1]
            return e
        rows = []
        for c, yes in reversed(seen[-12:]):
            if c[0] == "not":
                c, yes = c[1], not yes
            if c[0] != "rel" or c[3][0] != "k" or c[4]:
                continue
            sign = c[1] if yes else pseudo.NEGATE[c[1]]
            n = c[3][1] + (sign == "<=")
            if sign in ("<", "<=") and 0 < n <= MAX_ARMS:
                first = bare(c[2])
                if first[0] == "op" and first[1] in "+-" and first[3][0] == "k":         # the first row has another number than 0
                    rows.append((bare(first[2]), n, (first[3][1] if first[1] == "-" else -first[3][1])))
                rows.append((first, n, 0))
        for e in parts:                                                   # x & 7 has eight values
            if e[0] == "op" and e[1] == "&" and e[3][0] == "k" and 0 < e[3][1] < 256 and e[3][1] & e[3][1] + 1 == 0:
                rows.append((e, e[3][1] + 1, 0))
        for row, n, shift in rows:
            if row[0] == "k" or not any(p == row for p in parts):
                continue
            out = []
            for i in range(n):
                value = self._filled(target, row, k(i + shift, size_of(row)))
                value = value & ~1 if value is not None and self.cpu == "arm" else value
                if value is None or not start <= value < stop or value % (2 if self.cpu == "arm" else 4):
                    break
                out.append(value)
            if len(out) == n:
                return row, out, target, shift
        for e in parts:                                                   # no comparison (the compiler knew better): rows are read as long as they fit
            row = e[2] if e[0] == "op" and e[3][0] == "k" and (e[1] == "*" and e[3][1] in (2, 4, 8) or e[1] == "<<" and e[3][1] in (1, 2, 3)) else None
            if row is None or not self._loads(target):
                continue
            out = []
            while len(out) < MAX_ARMS:
                value = self._filled(target, row, k(len(out), size_of(row)))
                value = value & ~1 if value is not None and self.cpu == "arm" else value
                if value is None or not start < value < stop or value % (2 if self.cpu == "arm" else 4):
                    break
                out.append(value)
            if len(out) >= 2:
                return row, out, target, 0
        return None

    def _filled(self, e, row, value) -> int | None:
        """The number the formula gives for one row."""
        def fill(x):
            if x == row:
                return value
            return tuple(fill(y) if type(y) is tuple else y for y in x)
        out = rebuild(fill(e), self.path_leaf({}, 0))
        if out[0] in ("zx", "sx", "cut") or out[0] != "k":
            return None
        return out[1]

    def called(self, node) -> str:
        """The bare name of the function a call or jump reaches, as far as known."""
        if type(node.pick) is str:
            return node.pick
        if node.pick is None:
            return ""
        return self.name(node.pick).split(" (fits")[0]

    def blocks(self, nodes: dict, start: int) -> dict:
        """{start of a block: {"nodes": [...], "next": [...]}}"""
        into = {}
        for node in nodes.values():
            for n in node.next:
                into[n] = into.get(n, 0) + 1
        heads = {start} | {n for node in nodes.values() if len(node.next) != 1 or node.control[0] != "next" for n in node.next if n in nodes} | {n for n, c in into.items() if c > 1 and n in nodes}
        out = {}
        for first in sorted(heads):
            at, row = first, []
            while True:
                node = nodes[at]
                row.append(node)
                goal = node.next[0] if len(node.next) == 1 else None
                if goal is None or goal in heads or goal not in nodes or node.control[0] not in ("next", "call", "jump"):
                    break
                at = goal
            out[first] = {"nodes": row, "next": [n for n in node.next if n in nodes], "leaves": not node.next or any(n not in nodes for n in node.next)}
        return out

    # ---- text
    def text_at(self, address: int) -> str | None:
        found = self.image.text(address) if address > 0xFFF else None
        return '"' + found.replace("\\", "\\\\").replace('"', '\\"') + '"' if found and len(found) >= 4 else None

    def note(self, node) -> str:
        if node is None:
            return ""
        if node.control[0] in ("call", "go") and node.pick is not None:
            return self.called(node)
        step = node.step
        for o in step.operands:
            if type(o) is Target and node.control[0] == "jump" and o.value not in self.found.get(self._now, ({},))[0]:
                return self.name(o.value)
        for x in node.effects:
            if x[0] == "set" and x[2][0] == "k" and x[2][1] > 0xFFF:
                where = x[2][1]
                if where in self.names:
                    return self.names[where]
                found = self.image.text(where)
                if found and len(found) >= 4:
                    return '"' + found + '"'
        return ""

    def listing(self):
        c = self.counts
        for i, start in enumerate(self.starts):
            if c["instructions"] >= MAX_INSTRUCTIONS or c["functions"] >= MAX_FUNCTIONS or time.monotonic() > self.deadline:
                self.limits.append(f"{len(self.starts) - i} of {len(self.starts)} functions were not listed: the limit of "
                                   f"{MAX_INSTRUCTIONS:,} instructions, {MAX_FUNCTIONS:,} functions or {TIME_LIMIT:.0f} seconds was reached")
                return
            base, code = self._code(start)
            stop = min(self.starts[i + 1] if i + 1 < len(self.starts) else base + len(code), base + len(code))
            nodes = self.walk(start, stop)
            parts = self.blocks(nodes, start)
            self._now, self.found[start] = start, (nodes, parts)
            rounds = flow.loops({a: p["next"] for a, p in parts.items()}, start)
            c["blocks"] += len(parts)
            c["loops"] += len(rounds)
            c["functions"] += 1
            rows, goals = {}, set()
            for at, node in nodes.items():
                even = at & ~1
                if at & 1 and even in rows and node.step.address == even:
                    if node.control[0] != "next" or not rows[even][1]:
                        rows[even] = node.step, self.note(node), node
                elif node.step.address not in rows:
                    rows[node.step.address] = node.step, self.note(node), node
                if self.cpu == "mips" and self.arch.has_slot(node.step) and node.late is not None and node.after == node.address + 8:
                    slot = self.arch.step(code, at + 4 - base, at + 4, None)[0]
                    rows.setdefault(at + 4, (slot, "", None))
                if node.control[0] in ("if", "jump"):
                    goals.update(n & ~1 for n in node.next[:1] if n & ~1 != even)
                if node.arms:
                    goals.update(node.arms[1])
                    c["jump_tables"] += 1
                c["computed_jumps"] += node.control[0] == "go" and node.pick is None and not node.arms
            c["instructions"] += len(rows)
            mode = " (Thumb)" if self.cpu == "arm" and self.thumb.get(start) else ""
            yield f"{self.name(start)}:    // at {start:#x}{mode}, {len(parts)} blocks, {len(rounds)} loops"
            end = start
            for at in sorted(rows):
                step, note, node = rows[at]
                if at > end:
                    yield f"    // {at - end} bytes not reached from here"
                if at in goals and at != start:
                    yield f"  loc_{at:x}:" + ("    // a loop starts here" if at in rounds else "")
                line = step.text
                last = step.operands[-1] if step.operands else None
                if type(last) is Target and last.value in rows and (node is None or node.control[0] in ("if", "jump")):
                    line = line[:line.rindex(str(last))] + f"loc_{last.value:x}"
                c["not_decoded"] += step.name == "(bad)"
                if node is not None and node.arms:
                    arms = [f"loc_{a:x}" for a in node.arms[1]]
                    note = f"switch with {len(arms)} ways: " + ", ".join(arms[:40]) + (" ..." if len(arms) > 40 else "")
                yield f"    {at:x}  {line}" + (f"    // {note}" if note else "")
                end = at + step.size
            yield ""
        yield from self._short_listing()

    def _short_listing(self):
        """rx-16: functions in MIPS16e or microMIPS: a plain listing word by word, no blocks, loops or pseudo-C."""
        from . import micromips, mips16
        c = self.counts
        for start in self.short_starts:
            if c["instructions"] >= MAX_INSTRUCTIONS or time.monotonic() > self.deadline:
                self.limits.append("functions in MIPS16e or microMIPS were not all listed: the limit of instructions or time was reached")
                return
            base, code = self._code(start)
            later = [a for a in self.ends if a > start]
            stop = min(later[0] if later else base + len(code), base + len(code), start + 0x4000)
            isa = self.short_isa[start]
            reader = mips16 if isa == "MIPS16e" else micromips
            words = list(reader.sweep(code[start - base:stop - base], start, self.big, self.bits))
            c["functions"] += 1
            c["instructions"] += len(words)
            c["short_isa_functions"] = c.get("short_isa_functions", 0) + 1
            yield f"{self.name(start)}:    // at {start:#x} ({isa}), listing only: no blocks, loops or pseudo-C for this instruction set"
            cut = words.pop() if words and words[-1].name == "(bad)" and words[-1].text.endswith("end") else None
            for one in words:
                c["not_decoded"] += one.name == "(bad)"
                yield f"    {one.address:x}  {one.text}"
            if cut is not None:
                yield f"    // {stop - cut.address} bytes at the end not read: padding, or a word cut by the end of the function"
            yield ""

    def pseudo(self):
        """Lines of simple pseudo-C for the functions of the listing (call listing() first)."""
        c = self.counts
        c.update(pseudo_whole=0, pseudo_with_asm=0, pseudo_not=0)
        end, shapes, made = time.monotonic() + PSEUDO_LIMIT, {}, {}
        used = {start: {n.pick & ~1 if self.cpu == "arm" else n.pick for n in nodes.values() if type(n.pick) is int} | {g for n in nodes.values() for g in n.next if g not in nodes} for start, (nodes, _) in self.found.items()}
        before = {}
        for _turn in range(3):
            changed = {a for a in shapes if shapes[a] != before.get(a)}
            before = dict(shapes)
            for start, (nodes, parts) in self.found.items():
                if time.monotonic() > end:
                    break
                if start in made and not used[start] & changed:
                    continue
                try:
                    made[start] = f = Function(self, start, nodes, parts, shapes)
                    shapes[start] = f.signature, f.gives
                except NotRebuilt as exc:
                    made[start] = str(exc)
                except (KeyError, IndexError, ValueError, TypeError, RecursionError) as exc:
                    made[start] = f"unexpected code ({type(exc).__name__})"
            if before == shapes:
                break
        rows = []
        for start in self.found:
            f = made.get(start, "the time limit was reached")
            if type(f) is not str:
                try:
                    lines = f.lines(self.name(start))
                except (NotRebuilt, KeyError, IndexError, ValueError, TypeError, RecursionError) as exc:
                    f = str(exc) if type(exc) is NotRebuilt else f"unexpected code ({type(exc).__name__})"
            if type(f) is str:
                c["pseudo_not"] += 1
                rows.append(f"// {self.name(start)} at {start:#x}: not rebuilt: {f}")
            else:
                c["pseudo_with_asm" if f.asm else "pseudo_whole"] += 1
                rows.append(f"// at {start:#x}" + (f"; {f.asm} instructions or values were not rebuilt" if f.asm else ""))
                rows += lines
            rows.append("")
        body = "\n".join(rows)
        words = set(re.findall(r"\w+", body))
        yield pseudo.HEAD[0].replace("fs_base, gs_base:", "tp_base:")
        yield from pseudo.HEAD[1:]
        helpers = [t for n, t in HELPERS.items() if n in words]
        there = {w for w in words if vector_helpers.helpers({w}) or pseudo_more.helpers({w})}
        mine = "\n".join(risc_helpers.helpers(words, there))               # what these helpers need themselves comes first
        body += "\n " + " ".join(w for w in {*re.findall(r"\w+", mine)} - words if vector_helpers.helpers({w}))
        yield from vectors.head(body + ("\n b64 b32 f64_ f32_" if helpers or re.search(r"\bf(32|64)\b", body + mine) else ""))
        yield from helpers
        yield from mine.split("\n") if mine else ()
        yield ""
        yield from rows


# ------------------------------------------------------------------------------------------------ one function
class Function(pseudo.Function):
    """One function in pseudo-C. Blocks, nesting and text come from pseudo.Function; the meaning of each step from risc_lift.py."""

    def __init__(self, program: Program, start: int, nodes: dict, parts: dict, shapes: dict):
        if len(nodes) > pseudo.MAX_INSTRUCTIONS:
            raise NotRebuilt(f"more than {pseudo.MAX_INSTRUCTIONS} instructions")
        self.program, self.arch, self.start, self.nodes, self.shapes = program, program.arch, start, nodes, shapes
        self.w, self.new = program.bits // 8, True
        self.blocks = self.steps = parts
        self.graph = {a: b["next"] for a, b in parts.items()}
        self.above, self.line = flow.dominators(self.graph, start)
        self.place = {b: i for i, b in enumerate(self.line)}
        self.parents = {b: [] for b in self.line}
        for b in self.line:
            for n in self.graph[b]:
                self.parents[n].append(b)
        self.temps = self.asm = self.pops = 0
        self.given, self.sizes = (), {}
        self._heights()
        self._flag_readers()
        self.gives = self._gives_float()
        self.body, self.end = {}, {}
        for b in self.line:
            self._block(b)
        self._leave_out()

    def _spot_size(self, name: str) -> int:
        if self.arch.is_register(name):
            return self.arch.size_of(name)
        if name[:2] in ("fa", "fb") and name[2:].isdigit():
            return int(name[2:]) // 8
        spot = 0 if name == "ret" else int(name[2:], 16) * (-1 if name[0] == "s" else 1)
        return max(self.touched.get(spot, {self.w}))

    def named(self, reg: str):
        return "v", reg, self.arch.size_of(reg)

    def variable(self, spot: int, size: int) -> str | None:
        if spot in self.split or max(self.touched.get(spot, {size})) not in (1, 2, 4, 8):
            return None
        if self.escaped is not None and spot >= self.escaped and (spot < 0 or self.escaped >= 0) and spot not in self.saved:
            return None
        return f"s_{-spot:x}" if spot < 0 else f"a_{spot:x}"

    # ---- the stack, and registers with one fixed value
    def _heights(self):
        sp, w = self.arch.sp, self.w
        first = {"T9": self.start} if self.arch.name == "MIPS" else {}
        if first and self.program.got and self.program.fixed_place:
            first["gp"] = self.program.got
        state, again = {self.start: ({sp: 0}, first)}, True
        self.saved = set()
        while again:
            again, self.at, self.touched, self.taken, self.known, self.heights, self.changed = False, {}, {}, [], {}, {}, set()
            for b in self.line:
                where, fixed = dict(state[b][0]), dict(state[b][1])
                self.heights[b], self.known[b] = dict(where), dict(fixed)
                for node in self.blocks[b]["nodes"]:
                    self.at[node.address] = dict(where)
                    if node.control[0] in ("if", "call", "go"):
                        self._look(node.control[1], where)
                    for effects in (node.effects, node.late):
                        self._move(effects, where, fixed, b == self.start)
                    if node.control[0] == "call":
                        for r in {*where, *fixed} - self.arch.saved - {self.arch.sp}:
                            if type(r) is str:
                                where.pop(r, None)
                                fixed.pop(r, None)
                for n in self.graph[b]:
                    if n not in state:
                        state[n] = dict(where), dict(fixed)
                        continue
                    if state[n][0].get(sp) != where.get(sp):
                        raise NotRebuilt("its stack height differs between two ways to the same place")
                    both = tuple({r: v for r, v in old.items() if now.get(r) == v} for old, now in zip(state[n], (where, fixed)))
                    if both != state[n]:
                        state[n], again = both, True
        self.escaped, self.split, self.halved = min(self.taken, default=None), set(), set()
        reach, owner = None, None
        for s, n in sorted((s, n) for s, sizes in self.touched.items() for n in sizes):
            if reach is not None and s < reach and s != owner:
                self.split |= {owner, s}
            if reach is None or s + n > reach:
                reach, owner = s + n, s
        self.saved -= self.split

    def _look(self, e, where: dict, direct: bool = False):
        """Notes the stack places an expression reads, and stack addresses that are handed on."""
        if e[0] == "load":
            spot = offset_of(e[1], where)
            if spot is not None:
                self.touched.setdefault(spot, set()).add(e[2])
            else:
                self._look(e[1], where)
            return
        if e[0] in ("v", "op"):
            spot = offset_of(e, where)
            if spot is not None:
                if not direct:
                    self.taken.append(spot)
                return
        for x in e[1:]:
            if type(x) is tuple:
                self._look(x, where)

    def _move(self, effects: list, where: dict, fixed: dict, first: bool):
        sp, new, values = self.arch.sp, {}, {}

        def leaf(e):
            if e[0] == "v":
                return k(fixed[e[1]], e[2]) if e[1] in fixed and e[1] not in where else e
            if e[0] == "load":
                spot = offset_of(e[1], where)
                if spot is not None and ("spot", spot) in fixed:
                    return k(fixed["spot", spot], e[2])
                if e[1][0] == "k" and e[1][1] not in self.program.slots and (n := self.program.constant(e[1][1], e[2])) is not None:
                    return k(n, e[2])
            return e
        for x in effects:
            if x[0] == "asm":
                for r in self.arch.registers(x[1]):
                    if r in where and r != sp:
                        self.taken.append(where[r])
                if re.search(r"\bsp\b", x[1].text):
                    self._asm_stack(x[1], where)
                for r in self.arch.written(x[1]):
                    where.pop(r, None)
                    fixed.pop(r, None)
            elif x[0] == "store":
                spot = offset_of(x[1], where)
                if spot is not None:
                    self.touched.setdefault(spot, set()).add(size_of(x[2]))
                    e = rebuild(x[2], leaf)
                    values["spot", spot] = e[1] if e[0] == "k" and size_of(e) == self.w and e[1] == self.program.got else None       # MIPS keeps the table address there
                    if first and (kept := set(self._names(x[2]))) and kept <= self.arch.saved and not kept & self.changed:
                        self.saved.add(spot)
                else:
                    self._look(x[1], where)
                self._look(x[2], where)
            elif x[0] in ("set", "pair"):
                e = x[-1]
                spot = offset_of(e, where) if x[0] == "set" else None
                if x[0] == "set" and x[1] == sp and spot is None:
                    e2 = e
                    while e2[0] in ("zx", "cut"):
                        e2 = e2[1]
                    if e2[0] == "op" and e2[1] == "&" and e2[3][0] == "k" and (base := offset_of(e2[2], where)) is not None and -pseudo.signed(e2[3][1], self.w) in (8, 16, 32, 64):
                        grid = -pseudo.signed(e2[3][1], self.w)
                        spot = base // grid * grid
                    else:
                        raise NotRebuilt("its stack height can not be followed")
                self._look(e, where, True)
                if spot is not None:
                    if x[1] not in {sp} | self.arch.frame and e[0] != "v" or x[1] not in {sp} | self.arch.frame:
                        self.taken.append(spot)
                    new[x[1]] = spot
                    values[x[1]] = None
                else:
                    e = rebuild(e, leaf)
                    for i, r in enumerate(x[1:-1]):
                        part = cut(op(">>", e, k(32 * i, 1), 8), 4) if x[0] == "pair" else e
                        new[r], values[r] = None, part[1] if part[0] == "k" else None
            else:
                if x[0] == "ask":
                    new.update(dict.fromkeys(x[1]))
                    values.update(dict.fromkeys(x[1]))
                for y in x[1:]:
                    if type(y) is tuple:
                        for z in (y,) if y and y[0] in ("v", "k", "op", "zx", "sx", "cut", "cond", "if", "rel", "not", "un", "load") else y:
                            if type(z) is tuple:
                                self._look(z, where)
        if first:
            self.changed |= new.keys()
        for r, v in new.items():
            if v is None:
                where.pop(r, None)
            else:
                where[r] = v
        for r, v in values.items():
            if v is None:
                fixed.pop(r, None)
            else:
                fixed[r] = v

    def _asm_stack(self, step, where: dict):
        """An instruction that was not translated works on the stack: its place belongs to the memory block."""
        p = next((o for o in step.operands if type(o) is Place), None)
        if p is None or p.mode and p.base == self.arch.sp:
            raise NotRebuilt("its stack height can not be followed")
        self.taken.append(where[self.arch.sp] + (p.disp if not p.index else 0))

    def _flag_readers(self):
        self.wants, writes = set(), set()

        def reads(x) -> bool:
            return type(x) is tuple and (x[:1] == ("cond",) or any(reads(y) for y in x) or x[:1] == ("pick",) and x[3] == "before" or x[:1] == ("wide flags",))
        for b in self.line:
            for node in self.blocks[b]["nodes"]:
                if any(reads(x) for x in (*node.effects, *node.late)) or node.control[0] == "if" and reads(node.control[1]):
                    self.wants.add(b)
                    break
                if any(x[0] in ("flags", "take fcmp", "pick") for x in node.effects) or node.control[0] == "call":
                    writes.add(b)
                    break
        changed = True
        while changed:
            more = {b for b in self.line if b not in self.wants and b not in writes and any(n in self.wants for n in self.graph[b])}
            self.wants |= more
            changed = bool(more)

    def _callee(self, node) -> tuple | None:
        goal = node.pick & ~1 if type(node.pick) is int and self.program.cpu == "arm" else node.pick
        return self.shapes.get(goal) if type(goal) is int and not self.program.stub(goal) else None

    def _gives_float(self) -> bool:
        """Is the result in the floating point register? The one written last and not read any more decides."""
        votes, real, whole = [], self.arch.real[0], self.arch.result
        for b in self.line:
            last = self.blocks[b]["nodes"][-1]
            tail = last.control[0] == "go" or last.control[0] == "jump" and last.next and last.next[0] not in self.nodes
            if tail and (shape := self._callee(last) or self.shapes.get(last.next[0] if last.next else None)):
                votes.append(shape[1])
                continue
            if last.control[0] != "ret" and not (tail and self.program.called(last) in vectors.MATH):
                continue
            if tail:
                votes.append(True)
                continue
            found, read, seen, at, n = {}, {whole: False, real: False}, set(), b, 0
            while at is not None and at not in seen and len(found) < 2 and len(seen) < 30:
                seen.add(at)
                for node in reversed(self.blocks[at]["nodes"]):
                    n += 1
                    if node.control[0] == "call":
                        shape = self._callee(node)
                        gives = shape[1] if shape else self.program.called(node) in vectors.MATH
                        found.setdefault(real if gives else whole, (n, read[real if gives else whole]))
                        found.setdefault(whole if gives else real, None)
                        break
                    for x in reversed((*node.effects, *node.late)):
                        if x[0] == "asm":
                            sets, uses = self.arch.written(x[1]), self.arch.registers(x[1])
                        else:
                            sets, uses = x[1] if x[0] == "ask" else x[1:-1] if x[0] in ("set", "pair") else (), [r for y in x[1:] if type(y) is tuple for r in self._names(y)]
                        for r in (whole, real):
                            if r in sets and r not in found:
                                found[r] = n, read[r]
                            if r in uses:
                                read[r] = True
                    if node.control[0] in ("if", "go") and whole in self._names(node.control[1]):
                        read[whole] = True
                at = self.parents[at][0] if self.parents[at] else None
            a, f = found.get(whole), found.get(real)
            if a or f:
                votes.append(not a or bool(f) and (a[1] and not f[1] or a[1] == f[1] and f[0] < a[0]))
        return bool(votes) and sum(votes) * 2 > len(votes)

    @classmethod
    def _names(cls, e) -> list:
        return [e[1]] if e[:1] == ("v",) else [r for x in e if type(x) is tuple for r in cls._names(x)]

    # ---- values
    def full(self, reg: str):
        if reg in self.now:
            return op("+", ("v", "STACK", self.w), k(self.now[reg], self.w), self.w)
        return self.env.setdefault(reg, self.named(reg))

    def leaf(self, e):
        if e[0] == "v":
            return e if e[1] in ("tp_base", "STACK") else self.full(e[1])
        if e[0] == "cond":
            return self.condition(e[1])
        address, size = e[1], e[2]
        spot = self.stack_spot(address)
        name = self.variable(spot, size) if spot is not None else None
        if name:
            whole = self._spot_size(name)
            e = self.env.setdefault(name, ("v", name, whole))
            return cut(op(">>", e, k(8 * (whole - size), 1), whole) if self.arch.big and whole > size else e, size)
        if address[0] == "k" and address[1] not in self.program.slots and (n := self.program.constant(address[1], size)) is not None and (size == self.w or self.program.cpu == "mips"):
            return k(n, size)
        return self.temp(("load", address, size))

    def value(self, e):
        return rebuild(e, self.leaf)

    @staticmethod
    def stack_spot(address) -> int | None:
        """The place of STACK + number."""
        if address[0] == "v" and address[1] == "STACK":
            return 0
        if address[0] == "op" and address[1] == "+" and address[2][:2] == ("v", "STACK") and address[3][0] == "k":
            return pseudo.signed(address[3][1], address[3][2])
        return None

    def condition(self, cc: str):
        out = flag_condition(self.flags, cc)
        if out is None:
            self.asm += 1
            return "v", f"flag_{cc}", 1
        return out

    def _block(self, b: int):
        self.out, self.env, self.fresh, self.flags, self.compared = [], {}, set(), None, None
        ends = [self.end.get(p, {}).get("flags") for p in self.parents[b]]
        if b in self.wants and ends and all(ends) and len({f[:2] for f in ends}) == 1 and ends[0][0] != "pick":
            kind, size = ends[0][:2]
            self.flags = kind, size, ("v", f"fa{8 * size}", size), ("v", f"fb{8 * size}", size)
        for r, n in self.known[b].items():
            if type(r) is str:
                self.env[r] = k(n, self.arch.size_of(r))
            elif (name := self.variable(r[1], self.w)) and self._spot_size(name) == self.w:
                self.env[name] = k(n, self.w)
        start, last = dict(self.env), None
        nodes = self.blocks[b]["nodes"]
        for node in nodes:
            self.now = self.at[node.address]
            control, e = node.control, None
            if control[0] in ("if", "call", "go") and not (control[0] != "if" and node.pick is not None):
                e = self.value(control[1])
                e = self.small(e) if control[0] != "if" else e
            self.apply(node.effects, node)
            if node.late:
                after = dict(self.now)
                self._move(node.effects, after, {}, False)
                self.now = after
                self.apply(node.late, node)
            last = self.finish(node, control, e)
        if self.flags and any(n in self.wants for n in self.graph[b]) and self.flags[0] not in ("pick", "none"):
            _, size, x, y = self.flags
            self.env[f"fa{8 * size}"], self.env[f"fb{8 * size}"] = x, y
        elif self.flags and self.flags[0] in ("pick", "none"):
            self.flags = None
        last = last or {"kind": "next", "e": []}
        last["outside"] = {}
        goals = [last["yes"], last["no"]] if last["kind"] == "if" else nodes[-1].next[:1] if last["kind"] == "next" and not self.graph[b] else []
        self.now = self._after(nodes[-1])
        for goal in goals:
            if goal not in self.blocks:
                even = goal & ~1 if self.program.cpu == "arm" else goal
                row = self._arguments(self.sign(even, self.program.name(even).split(" (fits")[0])[0], 0)
                last["outside"][goal] = len(last["e"]), len(last["e"]) + len(row)
                last["e"] += row
        if last["kind"] == "next" and not self.graph[b] and not goals:
            self.out.append(["note", "the code goes on outside of what was read"])
            last["kind"] = "stop"
        self.body[b] = self.out
        self.end[b] = {"last": last, "set": {n: e for n, e in self.env.items() if e != ("v", n, size_of(e)) and (n not in start or e != start[n] or n in self.known[b] or ("spot", self._spot(n)) in self.known[b])}, "flags": self.flags}

    @staticmethod
    def _spot(name: str) -> int | None:
        m = re.fullmatch(r"([sa])_([0-9a-f]+)", name)
        return int(m[2], 16) * (-1 if m[1] == "s" else 1) if m else None

    def _after(self, node) -> dict:
        now = dict(self.at[node.address])
        keep = self.taken, self.touched, self.saved
        self.taken, self.touched, self.saved = [], {}, set()
        for effects in (node.effects, node.late):
            self._move(effects, now, {}, False)
        self.taken, self.touched, self.saved = keep
        return now

    def apply(self, effects: list, node):
        """Works out all values first, then changes the state."""
        ready = []
        for x in effects:
            if x[0] == "set":
                ready.append((x[0], x[1], self.value(x[2])))
            elif x[0] == "pair":
                ready.append(("pair", x[1], x[2], self.value(x[3])))
            elif x[0] == "store":
                ready.append(("store", self.value(x[1]), self.value(x[2])))
            elif x[0] == "ask":
                ready.append(("ask", x[1], x[2], [self.small(self.value(y)) for y in x[3]], x[4], x[5]))
            elif x[0] == "flags":
                ready.append(("flags", (*x[1:3], self.small(self.value(x[3])), self.small(self.value(x[4])))))
            elif x[0] == "fcmp":
                self.compared = "float", x[1], self.small(self.value(x[2])), self.small(self.value(x[3]))
            elif x[0] == "take fcmp":
                ready.append(("flags", self.compared))
            elif x[0] == "pick":
                old = self.flags if x[3] == "before" else x[3]
                new = (*x[2][:2], self.small(self.value(x[2][2])), self.small(self.value(x[2][3])))
                ready.append(("flags", ("pick", self.truth(self.value(x[1])), new, old) if old is not None else None))
            elif x[0] == "wide flags":                                    # the upper half of a comparison of 8 bytes
                old, a, b = self.flags, self.value(x[1]), self.value(x[2])
                ready.append(("flags", ("wide", 8, self.small(joined(old[2], a)), self.small(joined(old[3], b))) if old and old[:2] == ("sub", 4) else None))
            else:
                self.plain(x[1], node)
        for x in ready:
            if x[0] == "set":
                self.assign(x[1], x[2])
            elif x[0] == "pair":
                e = self.small(x[3])
                e = self.temp(e) if e[0] not in ("v", "k", "load") and weight(e) > 3 else e
                self.assign(x[1], cut(e, 4))
                self.assign(x[2], cut(op(">>", e, k(32, 1), 8), 4))
            elif x[0] == "store":
                self.put_away(x[1], x[2])
            elif x[0] == "ask":
                self.settle(x[2])
                self.temps += 1
                self.out.append(["call", f"t{self.temps}", x[2], x[3], f"u{8 * x[4]}"])
                for r, make in zip(x[1], x[5]):
                    self.assign(r, make(("v", f"t{self.temps}", x[4])))
            else:
                self.flags = x[1]

    def truth(self, c):
        """A condition that is used more than once gets a name."""
        if weight(c) <= 5:
            return c
        return "rel", "!=", self.temp(("if", c, k(1, 4), k(0, 4), 4)), k(0, 4), False

    def assign(self, reg: str, e):
        if reg == self.arch.sp:
            return
        self.env[reg] = self.small(e)
        self.fresh.add(reg)

    def put_away(self, address, e):
        spot, size = self.stack_spot(address), size_of(e)
        name = self.variable(spot, size) if spot is not None else None
        if not name:
            self.out.append(["store", address, e])
            return
        whole = self._spot_size(name)
        if whole > size and self.arch.big:                                # the first byte is the highest one
            old, low = self.env.get(name, ("v", name, whole)), 8 * (whole - size)
            self.env[name] = self.small(insert(old, zx(e, whole), low, 8 * size, whole))
            return
        self.env[name] = self.small(e if whole == size else ("ins", self.env.get(name, ("v", name, whole)), e, whole))

    def plain(self, step, node):
        self.asm += 1
        values = [(r, self.full(r)) for r in self.arch.registers(step)]
        self.out.append(["asm", step.text.replace("\\", "/").replace('"', "'"), values])
        for r in dict.fromkeys(self.arch.written(step)):
            self.env[r] = self.temp(("after", r, self.arch.size_of(r)))
            self.fresh.add(r)
        self.flags = None

    def real(self, regs: tuple):
        """The value of 8 bytes in one or two floating point registers."""
        p = [self.full(r) for r in regs]
        return joined(*p) if len(p) == 2 else p[0]

    def _arguments(self, signature: tuple, above: int) -> list:
        """The values for the arguments of a known function. above: the stack height at the call."""
        out = []
        for name, kind in signature:
            if kind == "f64":
                regs = (name,) if self.arch.float_size == 8 else (name, f"{name[0]}{int(name[1:]) + 1}")
                out.append(("real", self.real(regs), 8))
            elif kind == "f32":
                out.append(("real", cut(self.full(name), 4), 4))
            elif name.startswith("a_"):
                spot = above + int(name[2:], 16)
                out.append(self.leaf(("load", op("+", ("v", "STACK", self.w), k(spot, self.w), self.w), self.w)))
            else:
                out.append(self.full(name))
        return out

    def finish(self, node, control: tuple, e) -> dict | None:
        kind = control[0]
        if kind == "if":
            return {"kind": "if", "e": [e], "yes": node.next[0], "no": node.next[1]}
        if kind == "ret":
            if self._after(node).get(self.arch.sp) != 0:
                raise NotRebuilt("its stack height at the end does not fit")
            return {"kind": "return", "e": [self.real(self.arch.real) if self.gives else self.full(self.arch.result)]}
        if kind == "stop":
            self.out.append(["note", "bytes that could not be read as an instruction" if node.step.name == "(bad)" else node.step.text])
            return {"kind": "stop", "e": []}
        if kind == "go" and node.arms:
            return {"kind": "switch", "e": [self.row_of(node.arms, e)], "arms": node.arms[1]}
        if kind == "go" and node.pick is None and not (e[0] in ("v", "load") and self._after(node).get(self.arch.sp) == 0):
            self.out.append(["note", f"jump to a computed address, not followed: {node.step.text}"])
            self.asm += 1
            return {"kind": "stop", "e": []}
        if kind in ("call", "go"):
            return self.invoke(node, e, kind == "go")
        return None

    def row_of(self, arms: tuple, e):
        """The value a switch looks at: the place in the formula of the jump where the row number stands."""
        row, _, formula, first = arms
        values = {s[1]: s[2] for s in self.out if s[0] == "set"}

        def look(f, x):
            while x[0] == "v" and x[1] in values and f[0] != "v":
                x = values[x[1]]
            if f == row:
                return x
            if f[:2] == x[:2] == ("op", "+") and f[2] == row and f[3][0] == x[3][0] == "k":
                return op("+", x[2], op("-", x[3], f[3], size_of(x)), size_of(x))
            if f[0] == "op" and f[1] in "+-" and f[2] == row and f[3][0] == "k" and x[:2] != f[:2]:
                return op("-" if f[1] == "+" else "+", x, f[3], size_of(x))          # row + 5 already has a name
            if f[0] in ("zx", "cut", "sx") and x[0] != f[0]:
                return look(f[1], x)
            if x[0] in ("zx", "cut", "sx") and x[0] != f[0]:
                return look(f, x[1])
            if f[0] != x[0] or len(f) != len(x):
                return None
            for a, b in zip(f[1:], x[1:]):
                if type(a) is tuple and type(b) is tuple and (found := look(a, b)) is not None:
                    return found
            return None
        out = look(formula, e)
        if out is None:
            raise NotRebuilt("the value of a switch was not found")
        out = out if size_of(out) <= size_of(row) else cut(out, size_of(row))
        return self.small(op("-", out, k(first, size_of(out)), size_of(out)))

    def invoke(self, node, e, tail: bool) -> dict | None:
        pick, arch = node.pick, self.arch
        note = self.program.called(node)
        name = pseudo.c_name(note) if note else ("at", e)
        above = self._after(node).get(arch.sp, 0)
        self.now = self._after(node)
        if arch.name == "ARM" and note in DIVIDE:
            return self.divide(DIVIDE[note], tail)
        signature, real = self.sign(pick & ~1 if type(pick) is int and arch.name == "ARM" else pick, note)
        values = self._arguments(signature, above)
        self.temps += 1
        size = {True: 8, "f32": 4}.get(real, self.w)
        result = "v", f"t{self.temps}", size
        self.out.append(["call", result[1], name, values, real])
        stops = note in flow.NO_RETURN
        if tail and not stops:
            if real and not self.gives or self.gives and not real:
                return {"kind": "return", "e": [k(0, self.w) if not self.gives else k(0, 8)]}
            return {"kind": "return", "e": [zx(result, 8) if real == "f32" else result]}
        if real:
            if len(arch.real) == 2:
                self.env[arch.real[0]] = cut(result, 4)
                if size == 8:
                    self.env[arch.real[1]] = cut(op(">>", result, k(32, 1), 8), 4)
            else:
                self.env[arch.real[0]] = zx(result, 8)
        else:
            self.env[arch.result] = result
            for r in arch.real:                                           # perhaps the result is a number with a point: not known
                self.env[r] = self.temp(("after", r, arch.size_of(r)))
            second = arch.args[1] if arch.name == "ARM" else "v1" if arch.name == "MIPS" and self.w == 4 else None
            if second:                                                    # perhaps the upper half of a result of 8 bytes
                self.env[second] = self.temp(("after", second, self.w))
        self.fresh, self.flags, self.compared = set(), None, None
        return {"kind": "stop", "e": []} if stops else None

    def divide(self, how: str, tail: bool) -> dict | None:
        """32-bit ARM divides with functions of the compiler: both results are given back."""
        wide = how[0] == "8"
        if how[1:] == "*":
            self.assign_wide("r0", "r1", op("*", joined(self.full("r0"), self.full("r1")), joined(self.full("r2"), self.full("r3")), 8))
        elif wide:
            a, b = (self.small(joined(self.full(x), self.full(y))) for x, y in (("r0", "r1"), ("r2", "r3")))
            q, r = self.temp(op("/" + how[1:], a, b, 8)), self.temp(op("%" + how[1:], a, b, 8))
            self.assign_wide("r0", "r1", q)
            self.assign_wide("r2", "r3", r)
        else:
            a, b = self.full("r0"), self.full("r1")
            self.env["r0"], self.env["r1"] = self.temp(op("/" + how[1:], a, b, 4)), self.temp(op("%" + how[1:], a, b, 4))
        self.fresh, self.flags, self.compared = set(), None, None
        return {"kind": "return", "e": [self.full("r0")]} if tail else None

    def assign_wide(self, low: str, high: str, e):
        self.env[low], self.env[high] = self.small(cut(e, 4)), self.small(cut(op(">>", e, k(32, 1), 8), 4))

    def sign(self, goal, note: str) -> tuple:
        """(the places of the arguments, does it give a number with a point?) of a called function, as far as known."""
        arch, fresh, count, real = self.arch, self.fresh, COUNTS.get(note), False
        if type(goal) is int and goal in self.shapes and not self.program.stub(goal):
            return self.shapes[goal]
        if note in vectors.MATH:
            n = vectors.MATH[note]
            single = note.endswith("f") and note[:-1] in vectors.MATH
            step = 1 if arch.float_size == 8 or single else 2
            floats = arch.floats if arch.name != "MIPS" or self.w == 8 else ("F12", "F14")
            step = 1 if floats == ("F12", "F14") else step
            signature, real = tuple((floats[i * step], "f32" if single else "f64") for i in range(n)), "f32" if single else True
        elif count is not None:
            signature = tuple((r, "u") for r in arch.args[:count]) + tuple((f"a_{arch.stack_args + i * self.w:x}", "u") for i in range(count - len(arch.args)))
        else:
            def told(r):
                return r in fresh and not (self.env.get(r, ("", ""))[0] == "v" and any(s[0] == "set" and s[1] == self.env[r][1] and s[2][0] == "after" for s in self.out))
            if goal in self.program.found:                                # it is read later, or it is this function itself
                n = next((i for i, r in enumerate(arch.args) if not told(r)), len(arch.args))
            else:
                n = max((i for i, r in enumerate(arch.args) if told(r)), default=-1) + 1
            signature = tuple((r, "u") for r in arch.args[:n])
            if arch.float_size == 8 and arch.name != "MIPS":
                signature += tuple((r, "f64") for r in arch.floats[:next((i for i, r in enumerate(arch.floats) if r not in fresh), len(arch.floats))])
        return signature, real

    # ---- arguments
    def _leave_out(self):
        _, behind = self._alive(names)
        first = self._alive(pseudo.used_names)[0][self.start]
        for b in self.line:
            self._tidy(b, behind[b])
        arch = self.arch
        if self.escaped is not None and self.escaped >= 0:
            raise NotRebuilt("the address of an argument on the stack is used")
        if any(s >= self.arch.stack_args for s in self.split):            # below that, MIPS keeps four free places for the called function
            raise NotRebuilt("its arguments on the stack overlap")
        spots = [int(n[2:], 16) for n in first if n.startswith("a_")]
        ints = arch.args[:max((i for i, r in enumerate(arch.args) if r in first), default=-1) + 1]
        row = []
        if arch.name == "MIPS" and self.w == 8:                           # argument number n stands in the n-th register of one kind or the other
            last = max([i for i, r in enumerate(arch.args) if r in first] + [i for i, r in enumerate(arch.floats) if r in first], default=-1)
            row = [(arch.floats[i], "f64") if arch.floats[i] in first and arch.args[i] not in first else (arch.args[i], "u") for i in range(last + 1)]
        elif arch.name == "MIPS":
            used, at = [r for r in arch.floats if r in first], 0
            for lead, up in (("F12", "F13"), ("F14", "F15")):
                if lead in used or up in used:
                    row.append((lead, "f64" if up in used else "f32"))
                    at += 2 if up in used else 1
                elif lead == "F12" and "F14" in used:
                    row.append(("F12", "f64" if "F15" in used else "f32"))
                    at += 2 if "F15" in used else 1
            row += [(r, "u") for r in ints[at:]]
        else:
            row = [(r, "u") for r in ints]
            reals = [i for i, r in enumerate(arch.floats) if r in first]
            if reals and arch.float_size == 8:
                row += [(r, "f64") for r in arch.floats[:reals[-1] + 1]]
            elif reals:
                row += [(f"S{i}", "f64") for i in range(0, reals[-1] + 1, 2)]
        if spots:
            if any(s % self.w or max(self.touched.get(s, {self.w})) > self.w for s in range(arch.stack_args, max(spots) + 1, self.w)):
                raise NotRebuilt("its arguments on the stack have unusual sizes")
            row += [(f"a_{s:x}", "u") for s in range(arch.stack_args, max(spots) + 1, self.w)]
        self.signature = tuple(row)

    # ---- text
    def lines(self, name: str) -> list:
        out = super().lines(name)
        self.asm += sum(line.count("AFTER(") for line in out) if not self.asm else 0
        return out

    def _frame(self, name: str, body: str) -> list:
        bare = re.sub(r'"(?:[^"\\]|\\.)*"', '""', body)
        takes = {n for n, kind in self.signature if kind == "u"}
        real, split = [(n, kind) for n, kind in self.signature if kind != "u"], []
        for n, kind in real:
            if kind == "f64" and self.arch.float_size == 4:
                up = f"{n[0]}{int(n[1:]) + 1}"
                split += [f"    {n} = (u32)b64({n}_);", f"    {up} = (u32)(b64({n}_) >> 32);"]
            else:
                split.append(f"    {n} = {'b64' if kind == 'f64' else 'b32'}({n}_);")
        lead = "\n".join(split) + "\n" if split else ""
        groups = {}
        for n in sorted(set(re.findall(r"[A-Za-z_]\w*", lead + bare)) - takes, key=lambda x: (len(x), x)):
            if self.arch.is_register(n) or re.fullmatch(r"[sa]_[0-9a-f]+|f[ab](8|16|32|64)", n):
                groups.setdefault(self._spot_size(n), []).append(n)
            elif n.startswith("flag_"):
                groups.setdefault(1, []).append(n)
        shown = [f"{kind_of(self.w)} {n}" if kind == "u" else f"{kind} {n}_" for n, kind in self.signature]
        head = [f"{'f64' if self.gives else kind_of(self.w)} {pseudo.c_name(name)}({', '.join(shown) or 'void'})", "{"]
        head += [f"    {kind_of(size)} {', '.join(ns)};" for size, ns in sorted(groups.items(), reverse=True)]
        if "STACK" in bare:
            low = max([-s for s in self.touched] + [-(self.escaped or 0), 0])
            zero = (low + 15) // 16 * 16
            head.append(f"    _Alignas(16) u8 stack[{zero + 64}];")

            def spot(m):
                step = int(m[2], 0) * (1 if m[1] == "+" else -1) if m[1] else 0
                return f"({kind_of(self.w)})&stack[{zero + step}]"
            body = re.sub(r"\(STACK(?: ([+-]) (0x[0-9a-f]+|\d+))\)", spot, body)
            body = re.sub(r"\bSTACK(?: ([+-]) (0x[0-9a-f]+|\d+)\b)?", spot, body)
        return head + (lead + body).split("\n") + ["}"]

    def _statement(self, s) -> list:
        if s[0] == "asm":
            given = [f"{r} = {text(e, True)}" for r, e in s[2] if e != self.named(r)]
            return [f'ASM("{s[1]}");' + (f"    /* with {', '.join(given)} */" if given else "")]
        if s[0] == "set" and s[2][0] == "after":
            return [f"{kind_of(s[2][2])} {s[1]} = AFTER({s[2][1]});"]
        if s[0] == "call" and s[4] and str(s[4])[0] != "u":
            called = s[2] if type(s[2]) is str else f"((f64 (*)()){text(s[2][1])})"
            shown = ", ".join(vectors.number(e[1], text) if e[0] == "real" else text(e, True) for e in s[3])
            return [f"u32 {s[1]} = b32({called}({shown}));" if s[4] == "f32" else f"u64 {s[1]} = b64({called}({shown}));"]
        return super()._statement(s)
