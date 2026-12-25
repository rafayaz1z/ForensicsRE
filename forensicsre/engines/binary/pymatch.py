"""match statements of compiled Python (3.10 to 3.14), reva-final-01, gap G69. Own code; nothing is run.

Analogy: a customs form filled in box by box. The compiler checks one box after the other (is it a list? how long? is the first entry a 1?) and
leaves at the first box that does not fit. Here the boxes are followed in the same order and the form, the pattern of the case, is drawn again.

case_at() follows the steps that decide about one case. It gives the pattern, the place after a hit and the place after a miss, or None when the steps
are something else. pattern() writes it as Python's own ast. Cases (a visitor) puts the cases of one subject together to one match statement.
"""
from __future__ import annotations

import ast
from collections import namedtuple

from .pymarshal import NotRead

MAX_STEPS = 1500
Step = namedtuple("Step", "op arg")                                      # the node itself is written over later
TESTS = {"IF_FALSE", "IF_TRUE", "IF_NONE", "IF_NOT_NONE"}


class Place:
    """One value that a pattern looks at. what: None (not looked at) or ("value", steps), ("is", constant), ("list", ...), ("class", ...), ("map", ...)."""

    def __init__(self):
        self.what, self.names, self.other, self.twin, self.alias = None, [], [], None, None


class _Stop(Exception):
    pass


class _Case:
    def __init__(self, base):
        self.base, self.steps, self.names, self.seen = base, 0, [], set()

    # ---------------------------------------------------------------- one step
    def step(self, n, st):
        """Does the work of a step that is no test. True when it could be done."""
        op, arg = n.op, n.arg
        if op == "COPY":
            st.append(st[-arg])
        elif op == "SWAP":
            st[-1], st[-arg] = st[-arg], st[-1]
        elif op == "ROT":
            st.insert(len(st) - arg, st.pop())
        elif op in ("LOAD", "CONST"):
            st.append(("steps", [Step(op, arg)]))
        elif op == "ATTR" and st[-1][0] == "steps":
            st.append(("steps", st.pop()[1] + [Step(op, arg)]))
        elif op == "BUILD_TUPLE" and all(type(x) is tuple and x[0] == "steps" for x in st[len(st) - arg:]):
            rows = [st.pop() for _ in range(arg)][::-1]
            st.append(("tuple", [r[1] for r in rows]))
        elif op == "POP_TOP":
            st.pop()
        elif op == "MATCH_SEQUENCE":
            st.append(("isa", self.fresh(st[-1]), ["list", None, None, {}, {}]))       # how the length is compared, the length, entries from the front, from the end
        elif op == "MATCH_MAPPING":
            st.append(("isa", self.fresh(st[-1]), ["map", [], {}, None]))              # keys, entries, what ** takes
        elif op == "GET_LEN":
            st.append(("length", st[-1]))
        elif op == "MATCH_CLASS":
            names, kind, p = st.pop(), st.pop(), self.fresh(st.pop())
            if names[0] != "steps" or kind[0] != "steps" or type(names[1][0].arg) is not tuple:
                raise _Stop
            what = ["class", kind[1], arg, names[1][0].arg, {}]
            st.append(("found", p, what))
            if self.version == (3, 10):
                st.append(("isa", p, what))
        elif op == "MATCH_KEYS":
            keys, p = st[-1], st[-2]
            if p.what is None or p.what[0] != "map":
                raise _Stop
            p.what[1] = [("const", k) for k in keys[1][0].arg] if keys[0] == "steps" and type(keys[1][0].arg) is tuple else [("steps", r) for r in keys[1]]
            st.append(("found", p, p.what))
            if self.version == (3, 10):
                st.append(("isa", p, p.what))
        elif op == "BINARY" and arg == "-" and type(st[-2]) is tuple and st[-2][0] == "length":
            k = st.pop()
            st.append(("back", st.pop()[1], k[1][0].arg))
        elif op == "BINARY_SUBSCR":
            k, p = st.pop(), st.pop()
            q = Place()
            if type(p) is Place and p.what is not None and p.what[0] == "list":
                (p.what[4] if k[0] == "back" else p.what[3])[k[2] if k[0] == "back" else k[1][0].arg] = q
            elif type(p) is tuple and p[0] == "found":
                p[2][4 if p[2][0] == "class" else 2][k[1][0].arg] = q
            else:
                raise _Stop
            st.append(q)
        elif op == "UNPACK_SEQUENCE":
            p = st.pop()
            rows = [Place() for _ in range(arg)]
            if type(p) is Place and p.what is not None and p.what[0] == "list":
                p.what[3].update(enumerate(rows))
            elif type(p) is tuple and p[0] == "found":
                p[2][4 if p[2][0] == "class" else 2].update(enumerate(rows))
            elif type(p) is tuple and p[0] in ("steps", "tuple"):                     # the keys, to be taken out of the rest
                rows = [("key",)] * arg
            else:
                raise _Stop
            st += rows[::-1]
        elif op == "UNPACK_EX":
            p, front, back = st.pop(), arg & 255, arg >> 8
            if type(p) is not Place or p.what is None or p.what[0] != "list":
                raise _Stop
            rows, star, last = [Place() for _ in range(front)], Place(), [Place() for _ in range(back)]
            p.what[3].update(enumerate(rows))
            p.what[4].update({back - i: q for i, q in enumerate(last)})
            p.what[4]["star"] = star
            st += (rows + [star] + last)[::-1]
        elif op == "BUILD_MAP" and arg == 0:
            st.append(Place())                                            # the entries that are left: **name
        elif op == "DICT_UPDATE" and type(st[-1 - arg]) is Place:
            p = st.pop()
            if p.what is None or p.what[0] != "map":
                raise _Stop
            p.what[3] = st[-arg]
        elif op == "COPY_DICT_WITHOUT_KEYS":                              # 3.10
            st.pop()
            st[-1].what[3] = left = Place()
            st.append(left)
        elif op == "DELETE_SUBSCR" and st[-1] == ("key",) and type(st[-2]) is Place:
            del st[-2:]
        elif op == "COMPARE":
            b, a = st.pop(), st.pop()
            if type(a) is tuple and a[0] == "length" and b[0] == "steps" and arg in ("==", ">="):
                st.append(("size", a[1], arg, b[1][0].arg))
            elif type(a) is Place and type(b) is tuple and b[0] == "steps" and arg == "==":
                st.append(("isa", self.fresh(a), ["value", b[1]]))
            elif type(a) is Place and type(b) is tuple and b[0] == "steps" and arg == "is" and len(b[1]) == 1 and b[1][0].op == "CONST":
                st.append(("isa", self.fresh(a), ["is", b[1][0].arg]))
            else:
                raise _Stop
        elif op == "STORE":
            p = st.pop()
            self.fresh(p).names.append(arg[0])
            self.names.append(arg)
        else:
            raise _Stop

    @staticmethod
    def fresh(p):
        if type(p) is not Place:
            raise _Stop
        return p

    def test(self, n, st):
        """(the way on, the way after a miss) of a test."""
        x = st.pop()
        good, miss = (n.next, n.to) if n.op in ("IF_FALSE", "IF_NONE") else (n.to, n.next)
        if type(x) is Place and n.op in ("IF_NONE", "IF_NOT_NONE"):       # case None
            good, miss = miss, good
            self.set(x, ["is", None])
            return (n.to, n.next) if n.op == "IF_NONE" else (n.next, n.to)
        if type(x) is tuple and x[0] == "found" and n.op in ("IF_NONE", "IF_NOT_NONE"):
            self.set(x[1], x[2])
        elif type(x) is tuple and x[0] == "isa" and n.op in ("IF_FALSE", "IF_TRUE"):
            self.set(x[1], x[2])
        elif type(x) is tuple and x[0] == "size" and type(x[1]) is Place and x[1].what is not None and n.op in ("IF_FALSE", "IF_TRUE"):
            if x[1].what[0] == "list":
                x[1].what[1:3] = [x[2], x[3]]
        else:
            raise _Stop
        return good, miss

    @staticmethod
    def set(p, what):
        if p.what is not None and p.what is not what:
            raise _Stop
        p.what = what

    # ---------------------------------------------------------------- the ways through one case
    def follow(self, n, st, known):
        """From n on until the case is decided, or until a place another alternative went through. (rows of (node, stack), [(miss, stack)])"""
        rows, missed = [], []
        while True:
            self.steps += 1
            if n is None or self.steps > MAX_STEPS:
                raise _Stop
            if n in known:
                return rows, missed, n, st
            if rows and len(st) == self.base:
                return rows, missed, n, st
            rows.append((n, list(st)))
            self.seen.add(n)
            if n.op in TESTS:
                good, miss = self.test(n, st)
                missed.append((miss, list(st)))
                n = good
                continue
            if n.to is not None or n.op in ("RETURN_VALUE", "RAISE_VARARGS", "RERAISE"):
                raise _Stop
            self.step(n, st)
            if len(st) < self.base:
                raise _Stop
            n = n.next

    def run(self, start, subject):
        st = [subject] if self.base == 0 else ["subject", subject]
        if self.base:                                                     # the COPY itself is done
            begin = start.next
        else:
            begin = start
        known, end, miss, queue = {}, None, None, []
        rows, missed, end, last = self.follow(begin, st, known)
        if len(last) != self.base or self.base and last != ["subject"]:
            raise _Stop
        known, bound = {n: s for n, s in rows}, set(self.names)
        queue = [(rows, missed)]
        seen = set()
        while queue:
            rows, missed = queue.pop()
            goals = []
            for m, s in missed:
                s = list(s)
                steps = 0
                while m is not None and m.op == "POP_TOP" and len(s) > self.base and steps < 40:
                    s.pop()
                    m, steps = m.next, steps + 1
                goals.append((m, s))
            for m, s in goals:
                if len(s) == self.base:
                    if self.base and s != ["subject"]:
                        raise _Stop
                    if miss is None:
                        miss = m
                    if m is not miss and not self.alike(m, miss):        # the compiler copied a short end
                        raise _Stop
                    continue
                if m in seen:
                    continue
                seen.add(m)
                p = s[-1]                                                 # the next alternative looks at the same place
                if type(p) is not Place or p.what is None:
                    raise _Stop
                done = Place()
                done.what, done.names = p.what, []
                p.other.append(done)
                p.what = None
                before = len(self.names)
                more, lost, meet, at = self.follow(m, list(s), known)
                if meet not in known:
                    if len(at) != self.base or meet is not end or set(self.names[before:]) != bound:       # two cases with the same end, not one with |
                        raise _Stop
                    there = at
                else:
                    there = known[meet]
                if len(there) != len(at):
                    raise _Stop
                for x, y in zip(there, at):
                    if type(x) is Place and type(y) is Place and x is not y and x is not p and y is not p:
                        y.twin = x
                    elif type(x) is Place and y is p and x is not p:
                        p.alias = x                                       # [x] | x: the last alternative is only a name
                    elif x is not y and (type(x) is Place or type(y) is Place):
                        raise _Stop
                known.update({n: s2 for n, s2 in more})
                queue.append((more, lost))
        if miss is None and subject.alias is not None:                    # it fits always
            miss = end
        if miss is None:
            raise _Stop
        return end, miss


class Found(tuple):
    """(pattern, names, the subject stays). The same case in the copy of a finally part is equal."""

    def key(self):
        if not hasattr(self, "text"):
            try:
                self.text = ast.dump(pattern(self[0], lambda x, plain=False: ast.Constant(repr(x)))), str(self[1]), self[2]
            except NotRead as exc:
                self.text = str(exc)
        return self.text

    def __eq__(self, other):
        return isinstance(other, Found) and self.key() == other.key()

    def __repr__(self):
        return repr(self.key())

    def __ne__(self, other):
        return not self == other

    def __hash__(self):
        return hash(self.key())


def case_at(start, version, alike):
    """(Found, node after a hit, node after a miss, the steps read) of the case that begins at start; or None."""
    for turn, base in enumerate((0, 1, 0) if start.op == "COPY" and start.arg == 1 else (0,)):       # first: the last case, when it has alternatives
        case, subject = _Case(base), Place()
        case.version, case.alike = version, alike
        try:
            end, miss = case.run(start, subject)
        except (_Stop, IndexError, TypeError, AttributeError, KeyError):
            continue
        if subject.what is None and not subject.other or turn == 0 and start.op == "COPY" and not subject.other:
            continue
        return Found((subject, case.names, bool(base))), end, miss, case.seen
    return None


# -------------------------------------------------------------------- the pattern as text
def pattern(p, value):
    """The ast of a pattern. value(steps or constant) gives the ast of a value."""
    rows = [_one(q, value) for q in p.other]
    if p.what is not None:
        rows.append(_one(p, value))
    elif p.alias is not None:
        rows.append(ast.MatchAs(None, (_names(p.alias) or [None])[0]))
    names = _names(p)
    if not rows:
        rows, names = [ast.MatchAs(None, names[0] if names else None)], names[1:]
    out = rows[0] if len(rows) == 1 else ast.MatchOr(rows)
    for name in names:
        out = ast.MatchAs(out, name)
    return out


def _names(p):
    out, seen = [], 0
    while p is not None and seen < 20:
        out, p, seen = out + p.names, p.twin, seen + 1
    return list(dict.fromkeys(out))


def _one(p, value):
    kind = p.what[0]
    if kind == "value":
        return ast.MatchValue(value(p.what[1]))
    if kind == "is":
        if p.what[1] not in (None, True, False):
            raise NotRead("a match pattern of an unusual form")
        return ast.MatchSingleton(p.what[1])
    if kind == "list":
        _, how, size, front, back = p.what
        star = back.get("star")
        rest = {k: q for k, q in back.items() if k != "star"}
        if how == "==":
            if rest or star:
                raise NotRead("a match pattern of an unusual form")
            return ast.MatchSequence([pattern(front.get(i, Place()), value) for i in range(size)])
        size = size or 0
        last = max(rest, default=0)
        first = [pattern(front.get(i, Place()), value) for i in range(size - last)]
        name = _names(star) if star is not None else []
        return ast.MatchSequence(first + [ast.MatchStar(name[0] if name else None)] + [pattern(rest.get(k, Place()), value) for k in range(last, 0, -1)])
    if kind == "class":
        _, steps, count, names, rows = p.what
        parts = [pattern(rows.get(i, Place()), value) for i in range(count + len(names))]
        return ast.MatchClass(value(steps), parts[:count], list(names), parts[count:])
    _, keys, rows, left = p.what
    name = (_names(left) or [None])[0] if left is not None else None
    return ast.MatchMapping([value(k[1]) if k[0] == "steps" else value(k[1], True) for k in keys], [pattern(rows.get(i, Place()), value) for i in range(len(keys))], name)


# -------------------------------------------------------------------- one statement from many tests
class Fits(ast.expr):
    """The test "does the subject fit this pattern"."""
    _fields = ("subject", "pattern")


def holds(e):
    return any(isinstance(x, Fits) for x in ast.walk(e))


def leads(e):
    """A pattern, or a pattern and more tests behind it."""
    return isinstance(e, Fits) or isinstance(e, ast.BoolOp) and isinstance(e.op, ast.And) and isinstance(e.values[0], Fits) and not any(map(holds, e.values[1:]))


def _other(e):
    return isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.Not)


class Cases(ast.NodeTransformer):
    """if fits(x, P): .. else: ..  ->  match x: case P: .. ; the cases of one subject become one statement."""

    def __init__(self, invented, stopped):
        self.invented, self.stopped = invented, stopped

    def generic_visit(self, node):
        super().generic_visit(node)
        for k in ("body", "orelse", "finalbody"):
            rows = getattr(node, k, None)
            if isinstance(rows, list) and rows and isinstance(rows[0], ast.stmt):
                setattr(node, k, self.together(rows))
        return node

    def visit_Fits(self, n):
        raise NotRead("a match pattern in an unusual place")

    def visit_If(self, n):
        test, yes, no = n.test, n.body, n.orelse
        if not holds(test):
            return self.generic_visit(n)
        for _ in range(4):
            if _other(test):
                test, yes, no = test.operand, no, yes
            elif isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or) and _other(test.values[0]) and leads(test.values[0].operand):
                more = [x.operand if _other(x) else ast.UnaryOp(ast.Not(), x) for x in test.values[1:]]
                first = test.values[0].operand
                test, yes, no = ast.BoolOp(ast.And(), (first.values if isinstance(first, ast.BoolOp) else [first]) + more), no, yes
        if not leads(test):
            raise NotRead("a match pattern in an unusual place")
        fits, guard = (test, None) if isinstance(test, Fits) else (test.values[0], test.values[1] if len(test.values) == 2 else ast.BoolOp(ast.And(), test.values[1:]))
        box = ast.If(ast.Constant(True), yes or [ast.Pass()], no)
        self.generic_visit(box)
        cases = [ast.match_case(fits.pattern, None if guard is None else self.visit(guard), box.body)]
        if box.orelse:
            cases.append(ast.match_case(ast.MatchAs(None, None), None, box.orelse))
        out = ast.Match(self.visit(fits.subject), cases)
        out.lineno = getattr(n, "lineno", 0)
        return self.flat(out)

    def flat(self, m):
        """case _: match the same subject  ->  its cases follow directly."""
        last = m.cases[-1]
        while self.rest(last) and len(last.body) == 1:
            more = self.as_match(last.body[0], m.subject)
            if more is None:
                break
            m.cases[-1:] = more.cases
            last = m.cases[-1]
        return m

    @staticmethod
    def rest(c):
        return isinstance(c.pattern, ast.MatchAs) and c.pattern.pattern is None and c.pattern.name is None and c.guard is None

    def as_match(self, s, subject):
        """s as a match on the subject, also when it is written if subject == 3."""
        same = lambda e: isinstance(e, ast.Name) and ast.dump(ast.Name(e.id, ast.Load())) == ast.dump(subject)
        if isinstance(s, ast.Match) and same(s.subject):
            return s
        if not isinstance(s, ast.If) or not isinstance(subject, ast.Name) or subject.id not in self.invented:
            return None
        t = s.test
        if not (isinstance(t, ast.Compare) and len(t.ops) == 1 and same(t.left)):
            return None
        right = t.comparators[0]
        if isinstance(t.ops[0], ast.Eq) and (isinstance(right, ast.Attribute) or isinstance(right, ast.Constant) and right.value not in (None, True, False)):
            p = ast.MatchValue(right)
        elif isinstance(t.ops[0], ast.Is) and isinstance(right, ast.Constant) and right.value in (None, True, False):
            p = ast.MatchSingleton(right.value)
        else:
            return None
        return self.flat(ast.Match(subject, [ast.match_case(p, None, s.body)] + ([ast.match_case(ast.MatchAs(None, None), None, s.orelse)] if s.orelse else [])))

    def together(self, rows):
        """A case that ends with return, and the next test behind it: also two cases of one statement."""
        out = []
        for s in rows:
            last = out[-1] if out else None
            if isinstance(last, ast.Match) and not self.rest(last.cases[-1]) and all(self.stopped(c.body) for c in last.cases):
                more = self.as_match(s, last.subject)
                if more is not None:
                    last.cases += more.cases
                    continue
            out.append(s)
        for i in range(len(out) - 1, 0, -1):                              # _subject = f(x); match _subject:
            a, m = out[i - 1], out[i]
            if isinstance(a, ast.Assign) and isinstance(m, ast.Match) and len(a.targets) == 1 and isinstance(a.targets[0], ast.Name) and a.targets[0].id in self.invented \
                    and isinstance(m.subject, ast.Name) and m.subject.id == a.targets[0].id \
                    and sum(isinstance(x, ast.Name) and x.id == a.targets[0].id for s in out for x in ast.walk(s)) == 2:
                m.subject = a.value
                del out[i - 1]
        return out
