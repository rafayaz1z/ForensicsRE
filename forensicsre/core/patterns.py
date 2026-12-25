"""Own small pattern matcher that cannot freeze (branch find-01).

Python's re tries possibilities one after another and goes back when one fails; a pattern like (a+)+b can then take years
on a short text. This matcher walks all possibilities at the same time, one step per byte (a lazily built state table), so
one try costs at most MAX_MATCH steps whatever the pattern looks like, and `check` is asked regularly for the time limit.

Understood: letters, . [abc] [a-z] [^a] \\d \\w \\s \\D \\W \\S \\n \\r \\t \\xHH \\. ( ) (?: ) | * + ? {2} {2,} {2,5}
Refused with a reason: ^ $ \\b, look-around, back references, lazy forms (+?), patterns that can match nothing.
Like grep -o: the leftmost match, and there the longest. "." and "[^..]" never match a line end or a zero byte.
"""
from __future__ import annotations

import re

MAX_MATCH = 1024
MAX_PATTERN = 1000
MAX_NODES = 5000
MAX_DEPTH = 50
MAX_TABLE = 2000
PREFIX = 8
DIGIT = frozenset(b"0123456789")
WORD = DIGIT | frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")
SPACE = frozenset(b" \t\n\r\f\v")
EVERY = frozenset(range(256))
NOT_ANY = frozenset(b"\n\0")
SHORT = {"d": DIGIT, "w": WORD, "s": SPACE, "D": EVERY - DIGIT - NOT_ANY, "W": EVERY - WORD - NOT_ANY, "S": EVERY - SPACE - NOT_ANY}
CONTROL = {"n": 10, "r": 13, "t": 9}


class PatternRefused(ValueError):
    """The pattern is not understood here; the text says why."""


class _Parser:
    def __init__(self, text: str):
        if not text:
            raise PatternRefused("the pattern is empty")
        if len(text) > MAX_PATTERN:
            raise PatternRefused(f"the pattern is longer than {MAX_PATTERN} characters")
        self.t, self.i, self.depth = text, 0, 0

    def fail(self, why):
        raise PatternRefused(f"{why} (at character {self.i + 1} of the pattern)")

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else ""

    def whole(self):
        node = self.either()
        if self.i < len(self.t):
            self.fail("a ) without its (")
        return node

    def either(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            self.fail(f"more than {MAX_DEPTH} groups inside each other")
        options = [self.row()]
        while self.peek() == "|":
            self.i += 1
            options.append(self.row())
        self.depth -= 1
        return options[0] if len(options) == 1 else ("alt", options)

    def row(self):
        out = []
        while self.peek() not in ("", "|", ")"):
            node = self.one()
            times = self.times()
            if times:
                node = ("rep", node, *times)
                if self.peek() in ("*", "+", "?") and self.peek():
                    self.fail("two repeat signs after each other (lazy and possessive forms are not supported)")
            out.append(node)
        return ("cat", out)

    def times(self):
        c = self.peek()
        if c and c in "*+?":
            self.i += 1
            return {"*": (0, None), "+": (1, None), "?": (0, 1)}[c]
        if c != "{":
            return None
        m = re.compile(r"\{(\d{1,5})(?:(,)(\d{1,5})?)?\}").match(self.t, self.i)
        if not m:
            self.fail("{ needs a number: {2}, {2,} or {2,5}; write \\{ for the character")
        low = int(m[1])
        high = low if not m[2] else int(m[3]) if m[3] else None
        if high is not None and (high < low or high == 0) or max(low, high or 0) > MAX_MATCH:
            self.fail(f"impossible repeat {m[0]} (the numbers must rise and stay at or below {MAX_MATCH})")
        self.i = m.end()
        return low, high

    def escape(self):
        """After a backslash: a set of bytes, or one character."""
        c = self.peek()
        self.i += 1
        if c in SHORT:
            return SHORT[c]
        if c in CONTROL:
            return chr(CONTROL[c])
        if c == "x":
            digits = self.t[self.i:self.i + 2]
            if not re.fullmatch("[0-9a-fA-F]{2}", digits):
                self.fail("\\x needs two hexadecimal digits")
            self.i += 2
            return frozenset([int(digits, 16)])
        if not c or c.isalnum():
            self.fail(f"\\{c} is not supported" if c else "the pattern ends with a backslash")
        return c

    def one(self):
        c = self.peek()
        if c == "(":
            self.i += 1
            if self.peek() == "?":
                if self.t[self.i:self.i + 2] != "?:":
                    self.fail("(?...) forms are not supported, only (?: )")
                self.i += 2
            node = self.either()
            if self.peek() != ")":
                self.fail("a ( without its )")
            self.i += 1
            return node
        if c == "[":
            return ("set", self.bracket())
        if c in "*+?{":
            self.fail(f"{c} has nothing to repeat")
        if c in "^$":
            self.fail(f"{c} (line start and end) is not supported; write \\{c} for the character")
        self.i += 1
        if c == ".":
            return ("set", EVERY - NOT_ANY)
        got = self.escape() if c == "\\" else c
        return ("set", got) if isinstance(got, frozenset) else ("char", got)

    def bracket(self):
        self.i += 1
        negative = self.peek() == "^"
        self.i += negative
        out, first = set(), True

        def item():
            c = self.peek()
            if not c:
                self.fail("a [ without its ]")
            self.i += 1
            got = self.escape() if c == "\\" else c
            if isinstance(got, str):
                if ord(got) > 127:
                    self.fail("only ASCII characters can stand in [ ]; use (ä|ö)")
                got = ord(got)
            return got
        while first or self.peek() != "]":
            if self.t[self.i:self.i + 2] in ("[:", "[.", "[="):
                self.fail("[: :] classes are not supported; use \\d, \\w, \\s or a range")
            first = False
            a = item()
            if self.peek() == "-" and self.t[self.i + 1:self.i + 2] not in ("]", ""):
                self.i += 1
                b = item()
                a, b = (next(iter(x)) if isinstance(x, frozenset) and len(x) == 1 else x for x in (a, b))
                if not (isinstance(a, int) and isinstance(b, int)) or b < a:
                    self.fail("impossible range in [ ]")
                out.update(range(a, b + 1))
            else:
                out |= a if isinstance(a, frozenset) else {a}
        self.i += 1
        return EVERY - out - NOT_ANY if negative else frozenset(out)


def _both_cases(s: frozenset) -> frozenset:
    return s | {b ^ 32 for b in s if 65 <= b <= 90 or 97 <= b <= 122}


def spellings(char: str, ignore_case: bool) -> list:
    """The character itself, and with ignore_case its upper and lower form."""
    forms = {char} | ({char.lower(), char.upper()} if ignore_case else set())
    return sorted(f for f in forms if len(f) == 1)


class _State:
    __slots__ = ("members", "final", "to")

    def __init__(self, members, final):
        self.members, self.final, self.to = members, final, {}


class Pattern:
    """find(data, at) gives (start, end, cut) of the next match or None. cut: longer than MAX_MATCH, shortened."""

    def __init__(self, text: str, ignore_case: bool = False, encoding: str = "utf-8", check=None):
        self.wide, self.encoding, self.fold = encoding == "utf-16-le", encoding, ignore_case
        self.check = check or (lambda: None)
        tree = _Parser(text).whole()
        self.sets, self.free, self.next = [], [], []        # per node: byte set or None, free moves, node after a byte
        self.end = self.node()
        self.begin = self.build(tree, self.end)
        self.closed = {}
        self.table = {}
        self.first = self.state(self.closure([self.begin]))
        if self.first.final:
            raise PatternRefused("the pattern can match nothing at all, so it would match everywhere")
        self.quick = self.prefilter()

    # building: every part is made back to front, in front of the node that follows it
    def node(self, byte_set=None, after=None, free=()):
        if len(self.sets) >= MAX_NODES:
            raise PatternRefused(f"the pattern is too big when its repeats are written out (more than {MAX_NODES:,} parts)")
        self.sets.append(byte_set)
        self.next.append(after)
        self.free.append(list(free))
        return len(self.sets) - 1

    def build(self, tree, after):
        kind = tree[0]
        if kind == "set":
            if not tree[1]:
                raise PatternRefused("a [ ] that no byte can match")
            if self.wide:
                after = self.node(frozenset([0]), after)
            return self.node(_both_cases(tree[1]) if self.fold else tree[1], after)
        if kind == "char":
            starts = []
            for form in spellings(tree[1], self.fold):
                at = after
                for byte in reversed(form.encode(self.encoding)):
                    at = self.node(frozenset([byte]), at)
                starts.append(at)
            return starts[0] if len(starts) == 1 else self.node(free=starts)
        if kind == "cat":
            for part in reversed(tree[1]):
                after = self.build(part, after)
            return after
        if kind == "alt":
            return self.node(free=[self.build(part, after) for part in tree[1]])
        _, part, low, high = tree
        if high is None:
            loop = self.node()
            self.free[loop] = [self.build(part, loop), after]
            after = loop
        else:
            leave = after
            for _ in range(high - low):
                after = self.node(free=[self.build(part, after), leave])
        for _ in range(low):
            after = self.build(part, after)
        return after

    def closure(self, nodes) -> frozenset:
        out, todo = set(), list(nodes)
        while todo:
            n = todo.pop()
            if n not in out:
                out.add(n)
                todo += self.free[n]
        return frozenset(n for n in out if self.sets[n] is not None or n == self.end)

    def state(self, members):
        found = self.table.get(members)
        if found is None:
            if len(self.table) >= MAX_TABLE:                 # start again; costs time, never memory
                self.table.clear()
            found = self.table[members] = _State(members, self.end in members)
        return found

    def step(self, state, byte):
        after = {self.next[n] for n in state.members if self.sets[n] is not None and byte in self.sets[n]}
        found = self.state(self.closure(after)) if after else None
        state.to[byte] = found
        return found

    def prefilter(self):
        """A plain chain of byte classes that every match must begin with, for a fast first look. No repeats in it, so re
        cannot go back and forth."""
        members, parts = self.first.members, []
        while len(parts) < PREFIX and self.end not in members:
            allowed = frozenset().union(*(self.sets[n] for n in members))
            parts.append(b"[" + b"".join(b"\\x%02x" % b for b in sorted(allowed)) + b"]")
            members = self.closure({self.next[n] for n in members})
        return re.compile(b"".join(parts), re.DOTALL)

    def find(self, data, at: int = 0, stop: int | None = None):
        """The next match that starts at or after `at` and before `stop`."""
        search, first, size, work = self.quick.search, self.first, len(data), 0
        while True:
            hit = search(data, at)
            if hit is None or stop is not None and hit.start() >= stop:
                return None
            start = i = hit.start()
            state, last, limit = first, -1, min(size, start + MAX_MATCH)
            while i < limit:
                byte = data[i]
                state = state.to[byte] if byte in state.to else self.step(state, byte)
                if state is None:
                    break
                i += 1
                if state.final:
                    last = i
            work += i - start + 20
            if work > 20_000:
                self.check()
                work = 0
            if last > 0:
                return start, last, state is not None and i == start + MAX_MATCH
            at = start + 1


class Text:
    """A plain text in one encoding, with the same find()."""

    def __init__(self, text: str, ignore_case: bool, encoding: str):
        parts = []
        for char in text:
            forms = [re.escape(f.encode(encoding)) for f in spellings(char, ignore_case) if _fits(f, encoding)]
            parts.append(forms[0] if len(forms) == 1 else b"(?:" + b"|".join(forms) + b")")
        self.rx = re.compile(b"".join(parts), re.DOTALL)

    def find(self, data, at: int = 0, stop: int | None = None):
        hit = self.rx.search(data, at)
        return None if hit is None or stop is not None and hit.start() >= stop else (hit.start(), hit.end(), False)


def _fits(text: str, encoding: str) -> bool:
    try:
        text.encode(encoding)
        return True
    except UnicodeEncodeError:
        return False
