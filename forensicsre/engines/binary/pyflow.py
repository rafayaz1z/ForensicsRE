"""The ways through one Python function (rx-12): instructions become a graph, and what the compiler copied is put together again.

Analogy: a street map where the builder made the same side street several times. Before we describe the route, the copies become one street.
Put together are: loop tests written at the top and at the bottom (3.10 to 3.13), "finally" parts copied to every way out (3.9 and later),
and small "return" tails. The errors of a "try" are kept as regions: which instructions are watched, and where an error goes on.
"""
from __future__ import annotations

from .pycode import NotRead, common, table_of
from .pymatch import case_at

ENDS = {"RETURN_VALUE", "RAISE_VARARGS", "RERAISE", "LEAVE"}       # LEAVE (rx-25): the way out of a try whose finally part never ends
CONDS = {"IF_FALSE", "IF_TRUE", "IF_NONE", "IF_NOT_NONE", "OR_POP_FALSE", "OR_POP_TRUE", "FITS"}       # FITS: one case of a match statement
EMPTY = {"NOP", "JUMP", "POP_BLOCK", "SETUP"}


NEVER = object()


def said(arg):
    """An argument as text, to compare two steps. Two functions with the same name (<lambda>, <listcomp>) are not the same function."""
    return id(arg) if hasattr(arg, "consts") else repr(arg)


class Node:
    """One instruction. next: the way on (for a test: the way when it does not jump); to: the way of a jump."""

    __slots__ = ("op", "arg", "at", "line", "next", "to", "cover", "i", "trail")

    def __init__(self, i, ins):
        self.i, self.op, self.arg, self.at, self.line, self.next, self.to, self.cover, self.trail = i, ins.op, ins.arg, ins.at, ins.line, None, None, (), {}

    def __repr__(self):
        return f"#{self.i}@{self.at} {self.op} {self.arg!r}"


class Flow:
    """entry: first node; kinds: {first node of a handler: "except", "finally" or "with"}; swallow: {with handler: node after an error it took}."""

    def __init__(self, code, version):
        self.version = version
        ins, _ = common(code, version)
        if not ins:
            raise NotRead("a function without instructions")
        self.nodes = nodes = [Node(i, x) for i, x in enumerate(ins)]
        first = {}
        for n in nodes:
            first.setdefault(n.at, n)
        for n, x in zip(nodes, ins):
            if x.to is not None:
                n.to = first.get(x.to)
                if n.to is None:
                    raise NotRead("a jump leads into the middle of an instruction")
            if n.op == "JUMP":
                n.next, n.to = n.to, None
            elif n.op not in ENDS and n.i + 1 < len(nodes):
                n.next = nodes[n.i + 1]
        self.kinds, self.swallow = {}, {}
        (self._table if version >= (3, 11) else self._blocks)(code, first)
        if version == (3, 8):
            self._old_finally()
        self._thread()
        self._double_jumps()
        self._patterns()
        self._thread()
        self.stars = set()                                                # handlers of except*
        if version >= (3, 11) and any(n.op == "CHECK_EG_MATCH" for n in nodes):
            self._stars()
            self._thread()
        self.renewed = set()                                              # names that get a value in the middle of a test
        if version >= (3, 10):
            self._cases()
        self._covers()
        if (3, 10) <= version <= (3, 13):
            self._loops()
        self._finally_copies()
        self._tails()

    # ---------------------------------------------------------------------------------------- what is watched
    def _table(self, code, first):
        rows = table_of(code)
        handler = {}
        for start, end, target, _, _ in rows:
            if target not in first:
                raise NotRead("the exception table leads nowhere")
            for n in self.nodes:
                if start <= n.at < end:
                    handler[n.i] = first[target]
        last = None
        for n in self.nodes:                                              # 3.14 leaves tests and the hint "not taken" out of the ranges
            if n.op in CONDS and n.i not in handler and n.i and n.i - 1 in handler:
                handler[n.i] = handler[n.i - 1]
            if n.op == "NOP" and n.i not in handler and last is not None and n.i and self.nodes[n.i - 1].op in CONDS:
                handler[n.i] = last
            last = handler.get(n.i)
        i = 1                                                             # reva-final-01: nor steps that cannot fail (copy, test) between two watched ones
        while i < len(self.nodes):
            j = i
            while j < len(self.nodes) and j not in handler and (self.nodes[j].op in CONDS or self.nodes[j].op in ("NOP", "COPY", "SWAP", "POP_TOP", "CONST", "JUMP", "UNARY")):
                j += 1
            if j > i and i - 1 in handler and handler.get(j) is handler[i - 1]:
                handler.update(dict.fromkeys(range(i, j), handler[j]))
            i = j + 1
        self.handler = handler

    def _blocks(self, code, first):
        """3.8 to 3.10: the blocks set up and left on the way through the function."""
        self.handler, seen, todo = {}, {}, [(self.nodes[0], ())]
        while todo:
            n, stack = todo.pop()
            while n is not None and n.i not in seen:
                seen[n.i] = stack
                if stack:
                    self.handler[n.i] = stack[-1]
                if n.op == "SETUP":
                    todo.append((n.to, stack))
                    stack = stack + (n.to,)
                elif n.op == "POP_BLOCK":
                    stack = stack[:-1]
                elif n.to is not None:
                    todo.append((n.to, stack))
                n = n.next
        self.blockstack = seen

    def _kind(self, h):
        """What a handler is for."""
        ops, n = [], h
        while n is not None and len(ops) < 400:
            if n.op not in EMPTY:
                ops.append(n)
            n = n.next
        names = [x.op for x in ops]
        if not names:
            return "clean"
        if self.version >= (3, 11):
            if names[0] != "PUSH_EXC_INFO":
                return "clean"
            names, ops = names[1:], ops[1:]
            if not names:
                return "clean"
        if names[0] in ("WITH_EXCEPT_START", "WITH_CLEANUP_START"):
            return "with"
        if names[0] == "END_ASYNC_FOR" or names[:3] == ["CONST", "STORE", "DELETE"] and ops[0].arg is None and ops[1].arg == ops[2].arg and names[3:4] in (["RERAISE"], ["END_FINALLY"]):
            return "clean"
        if names[0] == "POP_TOP":
            return "except"
        for name in names:
            if name == "EXC_MATCH":
                return "except"
            if name in ENDS or name.startswith(("STORE", "DELETE")) or name in ("POP_TOP", "END_FINALLY", "IMPORT_NAME", "FOR_ITER", "ENTER"):
                return "finally"
        return "finally"

    def _covers(self):
        """For every node the handlers around it, outermost first; handlers that only clean up are left out."""
        kinds, chain = {}, {}

        def around(h):
            if h.i in chain:
                return chain[h.i]
            chain[h.i] = ()
            up = self.handler.get(h.i)
            if h.i not in kinds:
                kinds[h.i] = self._kind(h)
            chain[h.i] = (around(up) if up is not None and up is not h else ()) + (() if kinds[h.i] == "clean" else (h,))
            if len(chain[h.i]) > 60:
                raise NotRead("too many try blocks inside each other")
            return chain[h.i]
        if self.version < (3, 11):
            for n in self.nodes:
                for h in self.blockstack.get(n.i, ()):
                    if h.i not in kinds:
                        kinds[h.i] = self._kind(h)
                n.cover = tuple(h for h in self.blockstack.get(n.i, ()) if kinds[h.i] != "clean")
        else:
            for n in self.nodes:
                h = self.handler.get(n.i)
                n.cover = around(h) if h is not None else ()
        self.kinds = {self.nodes[i]: k for i, k in kinds.items() if k != "clean"}
        for h, kind in self.kinds.items():
            if kind == "with":
                n, steps = h, 0
                while n is not None and n.op not in ("IF_TRUE", "WITH_END") and steps < 40:
                    n, steps = n.next, steps + 1
                n = None if n is None else n.to if n.op == "IF_TRUE" else n.next
                for _ in range(0 if self.version == (3, 8) else 4 if (3, 11) <= self.version <= (3, 13) else 5):
                    if n is None or n.op not in ("POP_TOP", "POP_EXCEPT"):
                        raise NotRead("the end of a with statement does not fit")
                    n = n.next
                self.swallow[h] = n

    # ---------------------------------------------------------------------------------------- 3.8
    def _old_finally(self):
        """3.8 calls the one "finally" part; the way back is written into the graph."""
        nodes = self.nodes
        for n in nodes:
            if n.op in ("END_FINALLY", "POP_FINALLY") and n.i and nodes[n.i - 1].op == "WITH_CLEANUP_FINISH":
                n.op = "WITH_END"

        def after(h):
            """The node behind the END_FINALLY that belongs to h."""
            todo, seen = [(h, 0)], set()
            while todo:
                n, deep = todo.pop()
                while n is not None and (n.i, deep) not in seen and deep < 40:
                    seen.add((n.i, deep))
                    if n.op == "BEGIN_FINALLY":
                        deep += 1
                    elif n.op == "WITH_END":
                        deep -= 1
                    elif n.op == "END_FINALLY":
                        if deep <= 0:
                            return n
                        deep -= 1
                    if n.op == "POP_EXCEPT":
                        deep = max(deep - 1, 0)
                    if n.to is not None and n.op != "CALL_FINALLY":       # an error inside may be taken there: the way goes on in the inner handler
                        todo.append((n.to, deep + (n.op == "SETUP")))
                    n = n.next
            return None
        goals = {n.to for n in nodes if n.op == "SETUP" and n.arg == "finally"}
        self.called = set()
        ends = {h: after(h) for h in goals}
        for n in nodes:
            if n.op == "CALL_FINALLY":
                self.called.add(n.to)
                n.op, n.to = "NOP", None
            elif n.op == "BEGIN_FINALLY":
                h = n.next
                while h is not None and h.op in EMPTY and h not in goals:
                    h = h.next
                if h in goals and ends[h] is None:                        # reva-final-01: the finally part never ends by itself, so nothing stands behind the try
                    self.called.add(h)
                    n.op, n.arg, n.next = "LEAVE", None, None
                    self.blockstack[n.i] = self.blockstack.get(n.i, ()) + (h,)
                elif h in goals:
                    self.called.add(h)
                    n.op, n.next = "NOP", ends[h].next if ends[h] is not None else None
        for n in nodes:
            if n.op == "END_FINALLY":
                n.op, n.next = "RERAISE", None

    # ---------------------------------------------------------------------------------------- jumps and patterns
    def _thread(self):
        """Empty steps are skipped."""
        done = {}

        def real(n, src=None, way=""):
            trail = []
            while src is not None and n is not None and n.op in EMPTY:    # the empty steps on the way are remembered: do they leave a try and enter it again?
                if n in src.trail.setdefault(way, []):
                    break
                src.trail[way].append(n)
                n = n.next
            if src is not None:
                n = src.next if way == "next" else src.to
            while n is not None and n.op in EMPTY and n.i not in done:
                if n in trail:
                    n.op, n.arg, n.next = "PASS", None, n                  # while True: pass
                    break
                trail.append(n)
                n = n.next
            out = done.get(n.i, n) if n is not None else None
            for t in trail:
                if t.op in EMPTY:
                    done[t.i] = out
            return out
        for n in self.nodes:
            if n.op not in EMPTY:
                n.next, n.to = real(n.next, n, "next"), real(n.to, n, "to")
                if n.op == "PASS":
                    n.next = n
        self.entry = real(self.nodes[0])

    def _double_jumps(self):
        """reva-more-01: a and (b and c) or d written over several lines (3.10, 3.11): a jump that keeps its value leads to the next test of the same value.
        The answer is known there, so the way goes on at once, as the compiler does it itself when all stands on one line."""
        for n in reversed(self.nodes):
            m, steps = n.to, 0
            while n.op.startswith("OR_POP") and m is not None and m is not n and m.op in ("IF_FALSE", "IF_TRUE", "OR_POP_FALSE", "OR_POP_TRUE") and self.handler.get(m.i) is self.handler.get(n.i) and steps < 50:
                goes = m.op.split("_")[-1] == n.op.split("_")[-1]
                if m.op.startswith("IF") or not goes:                     # the value is dropped there
                    n.op = "IF_" + n.op.split("_")[-1]
                m, steps = m.to if goes else m.next, steps + 1
                n.to = m

    def _patterns(self):
        """Several instructions that mean one thing become one."""
        def ahead(n, count):
            out = [n]
            while len(out) < count and out[-1] is not None:
                out.append(out[-1].next)
            return out if out[-1] is not None else [None] * count
        def empty(n):
            n.op, n.arg, n.to = "NOP", None, None
        for n in self.nodes:
            if n.op == "POP_EXCEPT":
                _, a, b, c = ahead(n, 4)
                if a is not None and a.op == "CONST" and a.arg is None and b.op == "STORE" and c.op == "DELETE" and b.arg == c.arg:
                    n.next = c.next
            elif n.op in ("GET_AWAITABLE", "GET_YIELD_FROM_ITER", "GET_ANEXT"):
                _, a, b = ahead(n, 3)
                if a is None or a.op != "CONST" or b.op not in ("YIELD_FROM", "SEND"):
                    raise NotRead(f"the instruction {n.op} stands in an unusual place")
                go = b.next if b.op == "YIELD_FROM" else b.to
                if n.op == "GET_ANEXT":
                    h = self.handler.get(n.i)
                    while h is not None and h.op in EMPTY:
                        h = h.next
                    if h is None or h.op != "END_ASYNC_FOR":
                        raise NotRead("an async for without its end")
                    n.op, n.arg, n.next, n.to = "FOR_ITER", "async", go, h.next
                else:
                    n.op, n.next = "AWAIT" if n.op == "GET_AWAITABLE" else "YIELD_FROM", go
            elif n.op == "COPY" and n.next is not None and n.next.op == "LOAD" and n.next.arg[1] == "global" and self.version >= (3, 14) and self.nodes[n.next.i].at - n.at == 2:
                row = ahead(n, 4)                                         # 3.14 writes any(...) and all(...) out as a loop too: the call says the same
                if row[0] is not None and row[2].op == "COMPARE" and row[2].arg == "is" and row[3].op == "IF_FALSE":
                    empty(n)
                    n.next = row[3].to
            elif n.op == "COPY" and n.next is not None and n.next.op == "LOAD_SPECIAL":
                row = ahead(n, 6)
                if row[0] is None or row[5].op != "CALL" or row[4].op != "LOAD_SPECIAL":
                    raise NotRead("a with statement of an unusual form")
                n.op, n.arg, n.next = "ENTER", row[1].arg == 3, row[5].next
        self._handlers_moved = True

    def _stars(self):
        """except* T: every part looks at what the parts before it left. The steps that keep the books (a list of what was raised again) are taken
        out, so that the same graph is left as for plain except parts; the handler is noted in self.stars."""
        again = lambda n: n.op == "PREP_RERAISE_STAR" or n.op == "CALL_INTRINSIC_2" and n.arg == 1
        books = ("LIST_APPEND", "POP_TOP") + tuple(EMPTY)

        def skip(n, ops=("LIST_APPEND",) + tuple(EMPTY)):
            steps = 0
            while n is not None and n.op in ops and steps < 30:
                n, steps = n.next, steps + 1
            return n
        for h in [n for n in self.nodes if n.op == "PUSH_EXC_INFO"]:
            n, first = h.next, []
            while n is not None and (n.op in EMPTY or n.op in ("COPY", "SWAP", "BUILD_LIST")) and len(first) < 8:
                first.append(n)
                n = n.next
            if not any(x.op == "BUILD_LIST" for x in first) or n is None:
                continue
            part, parts, steps = n, [], 0
            while part is not None and not again(part):                   # one round for each part
                n = part
                while n is not None and n.op != "CHECK_EG_MATCH" and n.op not in ENDS and steps < 5000:
                    n, steps = n.next, steps + 1
                if n is None or n.op != "CHECK_EG_MATCH" or n.next.op != "COPY" or n.next.next.op != "IF_NONE":
                    raise NotRead("except* of an unusual form")
                test = n.next.next
                parts.append((n, test))
                part = skip(test.to, books)
            if part is None or not parts:
                raise NotRead("except* of an unusual form")
            n, ask = part.next, None
            while n is not None and (n.op in EMPTY or n.op == "COPY"):
                n = n.next
            if n is None or n.op != "IF_NOT_NONE" or n.next is None:
                raise NotRead("except* of an unusual form")
            ask, away = n, skip(n.next, books)
            fail = ask.to
            while fail is not None and fail.op in ("SWAP", "POP_EXCEPT", "NOP", "JUMP"):
                fail = fail.next
            if away is None or away.op != "POP_EXCEPT" or fail is None or fail.op != "RERAISE":
                raise NotRead("except* of an unusual form")
            goals = [skip(t.to, books) for _, t in parts]
            behind, seen, todo = set(goals), set(), [(t.next, g) for (_, t), g in zip(parts, goals)]
            while todo:                                                   # a part that is done leaves; it does not go on to the next part
                n, goal = todo.pop()
                if n is None or n in seen or n in behind:
                    continue
                seen.add(n)
                w = self.handler.get(n.i)
                if w is not None and w not in seen:
                    todo.append((w, goal))
                for way in ("next", "to"):
                    m = getattr(n, way)
                    if m is not None and skip(m) is goal:
                        setattr(n, way, away)
                    elif m is not None:
                        todo.append((m, goal))
            for n in self.nodes:                                          # an error in a part: the plain form has nothing there, or only the end of the name
                w = self.handler.get(n.i)
                if n in seen and w is not None and w.op == "LIST_APPEND":
                    out = self.handler.get(w.i)
                    if out is None:
                        self.handler.pop(n.i)
                    else:
                        self.handler[n.i] = out
            for n in seen:
                if n.op == "DELETE" and n.next is not None and n.next.op == "LIST_APPEND" and n.next.arg == 3:
                    n.next.op, n.next.arg, n.next.next = "RERAISE", 1, None
            named = {t.next.arg for _, t in parts if t.next.op == "STORE"}
            for n in seen:                                                # e = None; del e at the end of a part: written by the compiler
                if n.op == "CONST" and n.arg is None and n.next is not None and n.next.op == "STORE" and n.next.arg in named and n.next.next.op == "DELETE" \
                        and n.next.next.arg == n.next.arg and n.next.next.next is away:
                    n.op = n.next.op = n.next.next.op = "NOP"
            for i, (n, test) in enumerate(parts):
                n.op = "EXC_MATCH"
                n.next.op = "NOP"
                test.op, test.to = "IF_FALSE", goals[i] if i + 1 < len(parts) else fail
            for x in first:
                x.op = "NOP"
            self.stars.add(h)

    def _cases(self):
        """The many steps that decide about one case of a match statement become one test (pymatch.py)."""
        looks = ("MATCH_CLASS", "MATCH_SEQUENCE", "MATCH_MAPPING")
        used, last = set(), []
        for n in self.nodes:
            if n in used or n.op not in ("COPY", "MATCH_SEQUENCE", "MATCH_MAPPING", "LOAD") or n.op == "COPY" and n.arg != 1:
                continue
            if n.op == "LOAD" and n not in last:                          # the only case of a class: LOAD x, LOAD P, .. MATCH_CLASS
                m, steps = n.next, 0
                while m is not None and m.op in ("ATTR", "CONST") and steps < 12:
                    m, steps = m.next, steps + 1
                if m is None or m.op != "MATCH_CLASS":
                    continue
            if n.op == "COPY" and n.next is not None and n.next.op == "STORE":              # case z if ...: only a name
                continue
            found = case_at(n, self.version, self._equal_tail)
            if found is None:
                continue
            what, end, miss, steps = found
            used |= steps
            n.op, n.arg, n.next, n.to = "FITS", what, end, miss
            last.append(miss)
            self.renewed.update(x[0] for x in what[1])
        for n in self.nodes:                                              # case 0 if (x := 1): the subject needs a name of its own
            if n.op == "COPY" and n.arg == 1 and n.next is not None and n.next.op == "STORE":
                self.renewed.add(n.next.arg[0])

    # ---------------------------------------------------------------------------------------- copies of the compiler
    @staticmethod
    def _ways(n):
        """(kind, way when true, way when false) for a test, with one form for both directions."""
        if n.op == "FITS":
            return n.arg, n.next, n.to
        if n.op in ("IF_TRUE", "OR_POP_TRUE"):
            return n.op[:2], n.to, n.next
        if n.op in ("IF_FALSE", "OR_POP_FALSE"):
            return n.op[:2], n.next, n.to
        return ("NONE", n.to, n.next) if n.op == "IF_NONE" else ("NONE", n.next, n.to)

    def _same(self, a, b, ends, limit=3000, deep=True):
        """Walks both ways in step. {node of a: node of b} when they say the same until the ends (a pair of nodes or an end operation)."""
        pairs, todo, steps = {}, [(a, b)], 0
        while todo:
            x, y = todo.pop()
            steps += 1
            if steps > limit:
                return None
            if x is None or y is None:
                if x is not y:
                    return None
                continue
            if x in pairs:
                if pairs[x] is not y and not (deep and self._equal_tail(pairs[x], y)):
                    return None
                continue
            pairs[x] = y
            if ends(x, y):
                continue
            if x is y:
                continue
            if x.op in CONDS and y.op in CONDS:
                (k, t, f), (k2, t2, f2) = self._ways(x), self._ways(y)
                if k != k2:
                    return None
                todo += [(t, t2), (f, f2)]
                continue
            if x.op != y.op or not (x.arg is y.arg or type(x.arg) is type(y.arg) and x.arg == y.arg and said(x.arg) == said(y.arg)):
                return None
            if x.op in ENDS:
                continue
            todo.append((x.next, y.next))
            if x.to is not None or y.to is not None:
                todo.append((x.to, y.to))
        return pairs

    def _equal_tail(self, a, b):
        return a is b or self._same(a, b, lambda x, y: False, 60, False) is not None

    def _loops(self):
        """while tests: the copy at the bottom leads to the one at the top again."""
        before = {}
        for n in self.nodes:
            if n.next is not None and n.op not in EMPTY:
                before.setdefault(n.next, []).append(n)

        def back(n):
            """The node written just before n, when the way goes from it to n."""
            i = n.i - 1
            while i >= 0 and self.nodes[i].op in EMPTY:
                if self.nodes[i].op == "JUMP":
                    return None
                i -= 1
            return self.nodes[i] if i >= 0 and self.nodes[i].next is n else None
        for q in self.nodes:
            if q.op not in CONDS or q.to is None:
                continue
            for top in {q.to, q.next} - {None}:
                if top.i > q.i:
                    continue
                cands = [p for p in self.nodes[max(0, top.i - 60):top.i] if p.op in CONDS and (p.next is top or p.to is top)]
                for p in reversed(cands):
                    (k, t, f), (k2, t2, f2) = self._ways(p), self._ways(q)
                    if k != k2 or not (t is top and t2 is top or f is top and f2 is top):
                        continue
                    x, y = p, q
                    while True:
                        u, v = back(x), back(y)
                        if u is None or v is None or u is y or u.line != v.line or u.op.split("_")[0] != v.op.split("_")[0] or (u.op not in CONDS and said(u.arg) != said(v.arg)):
                            break
                        x, y = u, v
                    # reva-final-01: first the whole line of the test, which may hold ways that part and meet again
                    if any(self._one_test(x1, p, y1, q) for x1, y1 in sorted(((self._line_start(p), self._line_start(q)), (x, y)), key=lambda r: r[0].i)):
                        break

    def _line_start(self, n):
        """The first instruction written for the line of n, without a gap."""
        first, i = n, n.i - 1
        while i >= 0 and (self.nodes[i].op in EMPTY or self.nodes[i].line == n.line):
            first, i = self.nodes[i] if self.nodes[i].op not in EMPTY else first, i - 1
        return first

    def _one_test(self, x, p, y, q):
        """x to p at the top and y to q at the bottom are the same test: every way to the bottom one leads to the top one."""
        low, high = (x.i, p.i), (y.i, q.i)
        if high[0] <= low[1]:
            return False

        def inside(m, r):
            return m is not None and r[0] <= m.i <= r[1]
        pairs = self._same(x, y, lambda m, o: not inside(m, low) or not inside(o, high))
        if pairs is None or not all(m is o or inside(m, low) and inside(o, high) or self._equal_tail(m, o) for m, o in pairs.items()):
            return False
        for n in self.nodes:
            if not inside(n, high) and n.op not in EMPTY:
                n.next, n.to = x if n.next is y else n.next, x if n.to is y else n.to
        for h, v in self.swallow.items():
            if v is y:
                self.swallow[h] = x
        return True

    def _alive(self):
        """Nodes that can be reached, in the order of the file."""
        seen, todo = set(), [self.entry]
        while todo:
            n = todo.pop()
            if n is None or n in seen:
                continue
            seen.add(n)
            todo += [n.next, n.to]
            for h in n.cover:
                if h not in seen:
                    todo.append(self.swallow.get(h) if self.kinds[h] == "with" else self._start(h))
        return sorted(seen, key=lambda n: n.i)

    def _start(self, h):
        while h is not None and h.op in EMPTY:
            h = h.next
        return h

    def _finally_copies(self):
        """The copies of a "finally" part on the ways out of its region are taken away; what stands behind them stays."""
        mine = sorted((h for h, k in self.kinds.items() if k == "finally"), key=lambda h: -len(h.cover))
        if self.version == (3, 8):
            watched = {h for n in self._alive() if n.op not in EMPTY for h in n.cover}
            if any(h in self.kinds and h not in watched for h in self.called):
                raise NotRead("a finally part stands around nothing that could be shown")
        if not mine or self.version == (3, 8):
            return
        self.thrown = {}
        for h in mine:
            self._own_ends(h)
        for h in mine:
            start = self._first(h)
            found = {}
            for n in self._alive():
                if h not in n.cover:
                    continue
                for way in ("next", "to"):
                    v = getattr(n, way)
                    if v is not None and h not in v.cover and n.op not in ENDS:
                        if v not in found:
                            found[v] = self._behind(start, v, h)
                        if found[v] is NEVER:                             # rx-25: the finally part never ends by itself (it raises or returns):
                            found[v] = self._leave(n, v, h)                 # the compiler dropped the return, break or continue in front of its copy
                        if found[v] is not v:                             # rx-25: the way ran through a copy of the finally part: it left the try
                            n.trail.setdefault(way, []).append(v)
                        setattr(n, way, found[v])
            for w, v in self.swallow.items():
                if h in w.cover and v is not None and h not in v.cover:
                    if v not in found:
                        found[v] = self._behind(start, v, h)
                    self.swallow[w] = found[v] if found[v] is not NEVER else self._leave(w, v, h)

    def _first(self, h):
        start = self._start(h)
        return start.next if start is not None and start.op == "PUSH_EXC_INFO" else start

    def _inner(self, n, h, level):
        """[(where a try or with inside the finally part h goes on after an error, how many errors are held there)] for the node n."""
        out = []
        for x in n.cover[len(h.cover):]:
            out.append((self.swallow.get(x), level) if self.kinds[x] == "with" else (self._start(x), level + 1))
        return [r for r in out if r[0] is not None]

    def _own_ends(self, h):
        """reva-final-01: the finally part h is entered with an error in hand. A return in it first throws that error away (its copy on the way without
        an error has nothing to throw away): these steps are noted, so that the comparison can pass over them. All its ways to the end lead to one end."""
        level, todo, gone, ends = {}, [(self._first(h), 0)], [], []
        while todo:
            n, d = todo.pop()
            if n is None or n in level:
                continue
            level[n] = d
            todo += self._inner(n, h, d)
            if n.op == "POP_EXCEPT":
                if d == 0:                                                # what stands behind it is outside the finally part
                    gone.append(n)
                    continue
                d -= 1
            if n.op == "RERAISE" and d == 0:
                ends.append(n)
            todo += [(m, d) for m in (n.next, n.to) if n.op not in ENDS]
        swap = {n: ends[0] for n in ends[1:] if n.cover == ends[0].cover}
        pops = 1 if self.version >= (3, 11) else 3
        move = "SWAP" if self.version >= (3, 11) else "ROT"
        for n in gone:
            row, i = [n], n.i - 1
            while i >= 0 and len(row) < pops + 3 and self.nodes[i].op in ("POP_TOP", move) and self.nodes[i] in level:
                row.insert(0, self.nodes[i])
                i -= 1
            kinds = [x.op for x in row]
            if kinds[-pops - 3:] == [move] + ["POP_TOP"] * pops + [move, "POP_EXCEPT"]:
                self.thrown[row[-pops - 3]] = n.next
            elif kinds[-pops - 1:] == ["POP_TOP"] * pops + ["POP_EXCEPT"]:
                self.thrown[row[-pops - 1]] = n.next
        if swap:
            for n in self.nodes:
                n.next, n.to = swap.get(n.next, n.next), swap.get(n.to, n.to)
            for x, v in self.swallow.items():
                self.swallow[x] = swap.get(v, v)

    def _behind(self, start, copy, h):
        """What stands behind a copy of the finally part h."""
        if start.op == "RERAISE":
            return copy
        for lead in range(3):                                             # the value of a return, or a loop left, may be moved first
            out = self._walk(start, copy, h)
            if out is not None or copy.op not in ("ROT", "SWAP", "POP_TOP") or copy.next is None:
                break
            copy = copy.next
        if out is None:
            raise NotRead("a finally part and its copy differ")
        if not out:
            return NEVER                                                  # the finally part never ends by itself
        if any(not self._equal_tail(out[0], o) for o in out[1:]):
            raise NotRead("a finally part goes on in two places")
        return out[0]

    def _walk(self, start, copy, h):
        """Walks the finally part and a copy of it in step, also through the try and with parts inside. The nodes behind the copy; None when they differ."""
        pairs, tries, todo, out, steps = {}, set(), [(start, copy, 0)], [], 0
        while todo:
            x, y, d = todo.pop()
            steps += 1
            if steps > 3000 or x is None or y is None:
                if x is y:
                    continue
                return None
            if x.op == "RERAISE" and d == 0:                              # the end of the finally part itself
                out += [y] if y not in out else []
                continue
            if x in pairs:
                if pairs[x] is not y and not self._equal_tail(pairs[x], y):
                    return None
                continue
            pairs[x] = y
            if x is y:
                continue
            if x in self.thrown and d == 0:                               # a return: the copy may have an earlier return value to throw away
                goal = self.thrown[x]
                if y.op in ("SWAP", "ROT") and y.arg == 2 and y.next is not None and y.next.op == "POP_TOP" and (goal is None or goal.op != y.op):
                    y = y.next.next
                elif y.op == "POP_TOP" and (goal is None or goal.op != "POP_TOP"):
                    y = y.next
                todo.append((goal, y, -1))
                continue
            inner = list(zip(x.cover[len(h.cover):], y.cover[len(h.cover):]))
            for (hx, hy), a, b in zip(inner, self._inner(x, h, d), self._inner(y, h, d)) if (len(self._inner(x, h, d)) == len(inner) == len(self._inner(y, h, d))) else ():
                if (hx, hy) not in tries:
                    tries.add((hx, hy))
                    if self.kinds[hx] != self.kinds[hy]:
                        return None
                    todo.append((a[0], b[0], a[1]))
            if x.op in CONDS and y.op in CONDS:
                (k, t, f), (k2, t2, f2) = self._ways(x), self._ways(y)
                if k != k2:
                    return None
                todo += [(t, t2, d), (f, f2, d)]
                continue
            if x.op != y.op or not (x.arg is y.arg or type(x.arg) is type(y.arg) and x.arg == y.arg and said(x.arg) == said(y.arg)):
                return None
            if x.op in ENDS:
                continue
            d -= x.op == "POP_EXCEPT" and d > 0
            todo.append((x.next, y.next, d))
            if x.to is not None or y.to is not None:
                todo.append((x.to, y.to, d))
        return out

    def _leave(self, n, copy, h):
        """A made-up end step inside the try where the copy began: what stood behind the try is never reached, whichever way it left."""
        x = Node(copy.i, copy)
        x.op, x.arg, x.cover, x.line = "LEAVE", None, n.cover[:n.cover.index(h) + 1], copy.line     # inner with and except parts are left
        return x

    def _tails(self):
        """Equal ends that belong to the same line ("return" copied to several places) become one."""
        alive, self.shared = self._alive(), set()                         # shared: may be the middle of f(a, 4) and f(b, 4); the builder parts them again
        for _ in range(9):
            groups, swap = {}, {}
            for n in alive:
                if n.op in ("RETURN_VALUE", "RAISE_VARARGS") or n.next is not None and n.to is None and n.op not in CONDS and n.op not in ("FOR_ITER", "PASS", "ENTER", "PUSH_EXC_INFO", "YIELD_VALUE", "AWAIT", "YIELD_FROM") and n.line is not None:
                    key = (n.op, said(n.arg), n.line, n.cover, n.next, type(n.arg).__name__)
                    if n.op not in ENDS and not self._short(n):
                        continue
                    if key in groups:
                        swap[n] = groups[key]
                        self.shared.add(groups[key])
                    else:
                        groups[key] = n
            if not swap:
                return
            for n in alive:
                n.next, n.to = swap.get(n.next, n.next), swap.get(n.to, n.to)
            for h, v in self.swallow.items():
                self.swallow[h] = swap.get(v, v)
            alive = [n for n in alive if n not in swap]

    @staticmethod
    def _short(n):
        for _ in range(10):
            if n is None or n.to is not None:
                return False
            if n.op in ENDS:
                return True
            n = n.next
        return False
