"""Our own reader and matcher for the text patterns (regular expressions) of rule packs (reva-final-09, gaps G11 and G22).

Before: Python's private parser (re._parser) checked the patterns, and Python's re searched them; a badly written pattern could not be stopped.
Now: read() turns a pattern into a small tree and refuses, with a reason, what is not understood. Every pattern gets a cost: the most steps one try can take.

  * small cost: Python's re searches, piece by piece; one piece takes well below a second, and between two pieces the time limit is checked.
  * large or unknown cost ("a+b", "\\s+", long jumps): our own matcher. It follows all possibilities at the same time, one step per byte, so it never goes back,
    and it asks for the time limit regularly.

Analogy: re walks through a maze one path at a time; our matcher sends a walker down every path at once. Both come out at the same door: the walkers keep their
order, and when a walker reaches a door, those behind it are sent home. So start and end of every match are those of re (tests/test_final09_regex.py).

Understood: characters, . [ ] with ranges, \\d \\w \\s \\D \\W \\S, \\n \\r \\t \\f \\v \\a \\0 \\xHH, ( ) (?: ), |, * + ? {n} {n,} {,m} {n,m} and their lazy forms (*? ...),
look-ahead and look-behind, ^ $ \\b \\B \\A \\Z.
Refused: back references, inline flags, named and atomic groups, possessive repeats; look-around and ^ $ \\b in a pattern of unknown cost.
"""
from __future__ import annotations

import re

DIGIT = frozenset(b"0123456789")
WORD = DIGIT | frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")
SPACE = frozenset(b" \t\n\r\f\v")
EVERY = frozenset(range(256))
SHORT = {"d": DIGIT, "w": WORD, "s": SPACE, "D": EVERY - DIGIT, "W": EVERY - WORD, "S": EVERY - SPACE}
CONTROL = {"n": 10, "r": 13, "t": 9, "f": 12, "v": 11, "a": 7, "0": 0}
MAX_REPEAT = 4096
MAX_NODES = 20_000
MAX_DEPTH = 50
MAX_TABLE = 4000
CHEAP = 20_000                     # most steps of one try that are left to re
BUDGET = 100_000_000               # most steps between two looks at the clock
PREFIX = 8
FAR = 10 ** 9


class RegexRefused(ValueError):
    """The pattern is not understood or not allowed; the text says why."""


class TimeOver(Exception):
    """The time limit was reached in the middle of a search."""


def both_cases(s: frozenset) -> frozenset:
    return s | {b ^ 32 for b in s if 65 <= b <= 90 or 97 <= b <= 122}


class _Reader:
    """The tree: ("char", byte), ("set", bytes, plain?), ("any",), ("cat", parts), ("alt", options), ("group", node), ("rep", node, low, high or None, lazy?),
    ("look", ahead?, negative?, node), ("at", kind)."""

    def __init__(self, pattern: bytes):
        self.t, self.i, self.depth = pattern.decode("latin-1"), 0, 0

    def fail(self, why):
        raise RegexRefused(f"{why} (at position {self.i} of the pattern)")

    def peek(self, n: int = 1) -> str:
        return self.t[self.i:self.i + n]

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
        return options[0] if len(options) == 1 else ("cat", [("alt", options)])

    def row(self):
        out = []
        while self.peek() not in ("", "|", ")"):
            node = self.one()
            if times := self.times():
                if node[0] in ("at", "look"):
                    self.fail("a repeat sign after something that takes no characters")
                lazy = self.peek() == "?"
                self.i += lazy
                if self.peek() == "+" and not lazy:
                    self.fail("possessive repeats such as a++ are not supported")
                if self.times():
                    self.fail("two repeat signs after each other")
                if times[1] is None and width(node)[0] == 0:
                    self.fail("an endless repeat of something that can be empty")
                node = ("rep", node, *times, lazy)
            out.append(node)
        return ("cat", out)

    def times(self):
        c = self.peek()
        if c and c in "*+?":
            self.i += 1
            return {"*": (0, None), "+": (1, None), "?": (0, 1)}[c]
        m = re.compile(r"\{(\d*)(?:(,)(\d*))?\}").match(self.t, self.i) if c == "{" else None
        if not m or m[0] == "{}":
            return None                                                    # a { that is only a character
        low = int(m[1] or 0)
        high = low if not m[2] else int(m[3]) if m[3] else None
        if high is not None and high < low:
            self.fail(f"the numbers of {m[0]} must rise")
        if max(low, high or 0) > MAX_REPEAT:
            self.fail(f"a repeat above {MAX_REPEAT}")
        self.i = m.end()
        return low, high

    def escape(self, inside: bool):
        """After a backslash: ("char", n), ("set", ...) or ("at", ...)."""
        c = self.peek()
        self.i += 1
        if c in SHORT and c:
            return "set", SHORT[c], False
        if c == "0" and self.peek().isdigit() or c.isdigit() and c != "0":
            self.fail("back references and octal numbers are not supported; use \\xHH")
        if c == "b" and inside:
            return "char", 8
        if c in CONTROL and c:
            return "char", CONTROL[c]
        if c == "x":
            digits = self.peek(2)
            if not re.fullmatch("[0-9a-fA-F]{2}", digits):
                self.fail("\\x needs two hexadecimal digits")
            self.i += 2
            return "char", int(digits, 16)
        if c in ("b", "B", "A", "Z") and not inside:
            return "at", "\\" + c
        if not c or c.isascii() and c.isalnum():
            self.fail(f"\\{c} is not supported" if c else "the pattern ends with a backslash")
        return "char", ord(c)

    def one(self):
        c = self.peek()
        if c == "(":
            return self.group()
        if c == "[":
            return self.bracket()
        if c in "*+?":
            self.fail(f"{c} has nothing to repeat")
        if c == "{" and self.times():
            self.fail("{ } has nothing to repeat")
        self.i += 1
        if c == ".":
            return ("any",)
        if c in "^$":
            return "at", c
        return self.escape(False) if c == "\\" else ("char", ord(c))

    def group(self):
        self.i += 1
        kind = None
        if self.peek() == "?":
            for sign, kind in (("?:", ()), ("?=", (True, False)), ("?!", (True, True)), ("?<=", (False, False)), ("?<!", (False, True))):
                if self.peek(len(sign)) == sign:
                    self.i += len(sign)
                    break
            else:
                self.fail("only (?: ), (?= ), (?! ), (?<= ) and (?<! ) are supported of the (? ) forms")
        node = self.either()
        if self.peek() != ")":
            self.fail("a ( without its )")
        self.i += 1
        if not kind:
            return "group", node
        if not kind[0] and len(set(width(node))) != 1:
            self.fail("a look-behind needs a fixed length")
        return "look", *kind, node

    def bracket(self):
        self.i += 1
        negative = self.peek() == "^"
        self.i += negative
        out, first, plain = set(), True, True

        def item():
            c = self.peek()
            if not c:
                self.fail("a [ without its ]")
            self.i += 1
            return self.escape(True) if c == "\\" else ("char", ord(c))
        while first or self.peek() != "]":
            first = False
            a = item()
            if self.peek() == "-" and self.peek(2) not in ("-]", "-"):
                self.i += 1
                b = item()
                if a[0] != "char" or b[0] != "char" or b[1] < a[1]:
                    self.fail("impossible range in [ ]")
                out.update(range(a[1], b[1] + 1))
            elif a[0] == "char":
                out.add(a[1])
            else:
                out |= a[1]
                plain = False
        self.i += 1
        return ("not" if negative else "set"), frozenset(out), plain


def read(pattern: bytes):
    """The tree of a pattern, or RegexRefused."""
    return _Reader(pattern).whole()


def members(node, flags: int) -> frozenset:
    """The bytes one character of the pattern can be."""
    kind = node[0]
    if kind == "any":
        return EVERY if flags & re.DOTALL else EVERY - {10}
    s = frozenset([node[1]]) if kind == "char" else node[1]
    s = both_cases(s) if flags & re.IGNORECASE else s
    return EVERY - s if kind == "not" else s


def width(node) -> tuple:
    """(shortest, longest) length of what the node takes; FAR: no end."""
    kind = node[0]
    if kind in ("look", "at"):
        return 0, 0
    if kind == "group":
        return width(node[1])
    if kind == "cat":
        both = [width(x) for x in node[1]]
        return min(FAR, sum(x for x, _ in both)), min(FAR, sum(x for _, x in both))
    if kind == "alt":
        both = [width(x) for x in node[1]]
        return min(x for x, _ in both), max(x for _, x in both)
    if kind == "rep":
        low, high = width(node[1])
        return min(FAR, low * node[2]), FAR if node[3] is None and high else min(FAR, high * (node[3] or 0))
    return 1, 1


def cost(node) -> tuple:
    """(ways, steps): in how many ways the node can match at one place, and the most steps to try them all. At most FAR."""
    kind = node[0]
    if kind == "group":
        return cost(node[1])
    if kind == "look":
        return 1, cost(node[3])[1] + 1
    if kind == "cat":
        ways, steps = 1, 0
        for part in node[1]:
            w, s = cost(part)
            ways, steps = min(FAR, ways * w), min(FAR, steps + ways * s)
        return ways, steps
    if kind == "alt":
        both = [cost(x) for x in node[1]]
        return min(FAR, sum(w for w, _ in both)), min(FAR, sum(s + 1 for _, s in both))
    if kind == "rep":
        if node[3] is None:
            return FAR, FAR
        w, s = cost(node[1])
        ways, steps, now = 0, 0, 1
        for i in range(node[3] + 1):
            ways += now if i >= node[2] else 0
            steps += now * (s + 1)
            now *= w
            if steps >= FAR or ways >= FAR:
                return FAR, FAR
        return max(1, ways), steps
    return 1, 1


def ahead(node) -> int:
    """How far the pattern can look past the end of a match."""
    kind = node[0]
    if kind == "at":
        return 1
    if kind == "look":
        return (width(node[3])[1] if node[1] else 0) + ahead(node[3])
    if kind in ("group", "rep"):
        return ahead(node[1])
    return max((ahead(x) for x in node[1]), default=0) if kind in ("cat", "alt") else 0


def has(node, kinds: tuple) -> bool:
    """Is one of these kinds of node anywhere in the pattern?"""
    if node[0] in kinds:
        return True
    if node[0] in ("cat", "alt"):
        return any(has(x, kinds) for x in node[1])
    return has(node[1], kinds) if node[0] in ("group", "rep") else has(node[3], kinds) if node[0] == "look" else False


class _State:
    __slots__ = ("nodes", "final", "to")

    def __init__(self, nodes, final):
        self.nodes, self.final, self.to = nodes, final, {}


class _Walkers:
    """All possibilities at once, in the order in which re would try them."""

    def __init__(self, tree, flags: int):
        self.flags = flags
        self.sets, self.free, self.next = [], [], []
        self.end = self.node()
        begin = self.build(tree, self.end)
        self.table = {}
        self.first = self.state([begin])
        if self.first.final:
            raise RegexRefused("the pattern can match nothing at all, so it would match everywhere")
        self.quick = self.prefilter()

    def node(self, byte_set=None, after=None, free=()):
        if len(self.sets) >= MAX_NODES:
            raise RegexRefused(f"the pattern is too big when its repeats are written out (more than {MAX_NODES:,} parts)")
        self.sets.append(byte_set)
        self.next.append(after)
        self.free.append(list(free))
        return len(self.sets) - 1

    def build(self, tree, after):
        kind = tree[0]
        if kind == "group":
            return self.build(tree[1], after)
        if kind == "cat":
            for part in reversed(tree[1]):
                after = self.build(part, after)
            return after
        if kind == "alt":
            return self.node(free=[self.build(x, after) for x in tree[1]])
        if kind != "rep":
            return self.node(members(tree, self.flags), after)
        _, part, low, high, lazy = tree
        if high is None:
            loop = self.node()
            self.free[loop] = [after, self.build(part, loop)] if lazy else [self.build(part, loop), after]
            after = loop
        else:
            leave = after
            for _ in range(high - low):
                more = self.build(part, after)
                after = self.node(free=[leave, more] if lazy else [more, leave])
        for _ in range(low):
            after = self.build(part, after)
        return after

    def state(self, starts) -> _State | None:
        """The places that can be reached without a byte, best first. What stands behind a finished match is dropped."""
        seen, out, final, todo = set(), [], False, list(reversed(starts))
        while todo:
            n = todo.pop()
            if n in seen:
                continue
            seen.add(n)
            if n == self.end:
                final = True
                break
            if self.sets[n] is not None:
                out.append(n)
            else:
                todo += reversed(self.free[n])
        if not out and not final:
            return None
        key = tuple(out), final
        found = self.table.get(key)
        if found is None:
            if len(self.table) >= MAX_TABLE:                               # start again; costs time, never memory
                self.table.clear()
                self.first.to.clear()
            found = self.table[key] = _State(key[0], final)
        return found

    def step(self, state, byte):
        after = [self.next[n] for n in state.nodes if byte in self.sets[n]]
        found = state.to[byte] = self.state(after) if after else None
        return found

    def prefilter(self):
        """A plain chain of byte classes with which every match begins, for a fast first look."""
        nodes, parts = self.first.nodes, []
        while nodes and len(parts) < PREFIX:
            allowed = frozenset().union(*(self.sets[n] for n in nodes))
            parts.append(b"[" + b"".join(b"\\x%02x" % b for b in sorted(allowed)) + b"]" if allowed else b"(?!)")
            seen, todo, nodes, done = set(), [self.next[n] for n in nodes], [], False
            while todo:
                n = todo.pop()
                if n not in seen:
                    seen.add(n)
                    done |= n == self.end
                    nodes += [n] if self.sets[n] is not None else []
                    todo += self.free[n]
            if done:
                break
        return re.compile(b"".join(parts), re.DOTALL)

    def find(self, data, at: int, stop: int, check, only_here: bool = False):
        """(start, end) of the next match that starts in at..stop, or None."""
        size, work = len(data), 0
        while at < stop:
            piece = min(stop, at + (BUDGET >> 5))
            hit = self.quick.match(data, at) if only_here else self.quick.search(data, at, min(size, piece + PREFIX - 1))
            check()
            if hit is None or hit.start() >= piece:
                if only_here:
                    return None
                at = piece
                continue
            start = i = hit.start()
            state, last = self.first, -1
            while state is not None and i < size:
                slow = min(size, i + 50_000)
                begun = i
                while i < slow:
                    byte = data[i]
                    state = state.to[byte] if byte in state.to else self.step(state, byte)
                    if state is None:
                        break
                    i += 1
                    if state.final:
                        last = i
                        if not state.nodes:
                            state = None
                            break
                work += i - begun + 20
                if work > 50_000:
                    check()
                    work = 0
            if last > 0:
                return start, last
            if only_here:
                return None
            at = start + 1
        return None


class Matcher:
    """One pattern, ready to search. search() finds the same matches as re."""

    def __init__(self, pattern: bytes, flags: int = 0):
        self.pattern, self.flags = pattern, flags
        tree = read(pattern)
        try:
            self.rx = re.compile(pattern, flags)
        except (re.error, OverflowError) as exc:
            raise RegexRefused(str(exc)) from None
        self.width = width(tree)
        self.steps = cost(tree)[1]
        self.own = None
        if self.width[0] == 0:
            raise RegexRefused("the pattern can match nothing at all, so it would match everywhere")
        if self.steps > CHEAP or self.width[1] >= FAR:
            if has(tree, ("look", "at")):
                raise RegexRefused("look-around, ^, $ and \\b are allowed only in patterns with a known small size (use {n,m} instead of + or *)")
            self.own = _Walkers(tree, flags)
        else:
            self.piece = max(256, BUDGET // (self.steps + 1))
            self.margin = self.width[1] + ahead(tree) + 2

    def search(self, data, at: int = 0, stop: int | None = None, check=lambda: None):
        """(start, end) of the first match that starts at or after `at` and before `stop`; None: there is none. check() is asked regularly and may raise TimeOver."""
        stop = len(data) if stop is None else min(stop, len(data))
        if self.own:
            return self.own.find(data, at, stop, check)
        while at < stop:
            piece = min(stop, at + self.piece)
            hit = self.rx.search(data, at, piece + self.margin)            # a border that no match of this piece can reach
            if hit and hit.start() < piece:
                return hit.span()
            at = piece
            check()
        return None

    def match(self, data, at: int, check=lambda: None):
        """(start, end) of the match that starts exactly at `at`."""
        if self.own:
            return self.own.find(data, at, at + 1, check, True)
        hit = self.rx.match(data, at)
        return hit and hit.span()

    def scan(self, data, most: int, at: int = 0, stop: int | None = None, check=lambda: None):
        """The spans of the matches from left to right, none over another, at most `most`."""
        out = []
        while len(out) < most and (hit := self.search(data, at, stop, check)):
            out.append(hit)
            at = hit[1]
        return out
