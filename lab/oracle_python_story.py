"""LAB ONLY (rx-12): random small functions, the original against our rebuilt source, compared by what they DO.

Each function calls helpers that give a value, nothing or one of two errors; every call, every value handed over and the way the function ends is written down.
The same story for every set of answers means: the rebuilt source does the same. Our own generator, no foreign code.

  make N SEED OUT.pkl          (the Python of the version)   functions and their compiled code
  rebuild IN.pkl OUT.pkl       (3.14, project folder)        our source
  compare IN.pkl OUT.pkl N     (the Python of the version)   run both
"""
import contextlib
import copy
import itertools
import marshal
import pickle
import random
import sys
import warnings


class Maker:
    def __init__(self, rng, more=0):                                      # more 1: also match statements (3.10), 2: also except* (3.11)
        self.r, self.n, self.more = rng, 0, more

    def pattern(self, deep=0, plain=False):
        """A pattern; without names when it stands next to others with |."""
        r = self.r
        one = lambda: self.pattern(deep + 1, plain)
        kind = r.randrange(13 if deep < 2 else 5)
        if kind in (3, 4) and plain or kind == 10 and plain:
            kind = 0
        return [lambda: str(r.randrange(4)), lambda: "None", lambda: r.choice(("A.x", "A.y", "'q'", "-1")), lambda: r.choice("abcde") if deep else f"{r.choice('de')} if {self.expr(1)}",
                lambda: "_" if deep else "[_, _]", lambda: f"[{one()}, {one()}]", lambda: f"[{one()}, *_]", lambda: f"[*_, {one()}]" if plain else f"[{one()}, *{r.choice('de')}]",
                lambda: "{'q': %s}" % one(), lambda: f"P({one()}, y={one()})", lambda: "{'q': %s, **e}" % one(), lambda: f"P(x={one()})",
                lambda: f"({self.pattern(deep + 1, True)} | {self.pattern(deep + 1, True)})" + ("" if plain else r.choice(("", " as d", " as a")))][kind]()

    def cases(self, pad, body):
        r = self.r
        what = r.choice(("a", "b", "c", "[a, b]", "g(a)", "P(a, b)", "{'q': b, 'r': c}", "[h(a), c]", "P(1, [a, 2])"))
        rows = [f"{pad}match {what}:\n"]
        for _ in range(r.choice((1, 2, 2, 3, 4))):
            p = self.pattern()
            rows.append(f"{pad}    case {p}{f' if {self.expr(1)}' if ' if ' not in p and r.random() < .25 else ''}:\n{body(pad + '        ')}")
        return "".join(rows) + (f"{pad}    case {r.choice('__d')}:\n{body(pad + '        ')}" if r.random() < .4 else "")

    def expr(self, deep=0):
        r = self.r
        kind = r.randrange(12 if deep < 2 else 4)
        a = lambda: self.expr(deep + 1)
        return [lambda: r.choice("abc"), lambda: str(r.randrange(4)), lambda: f"{r.choice('ghkm')}({r.choice('abc')})", lambda: f"{r.choice('ghkm')}({r.choice('abc')}, {r.randrange(9)})",
                lambda: f"({a()} and {a()})", lambda: f"({a()} or {a()})", lambda: f"(not {a()})", lambda: f"({a()} if {a()} else {a()})",
                lambda: f"({a()} == {a()})", lambda: f"{r.choice('ghkm')}({a()})", lambda: f"({a()} is None)", lambda: f"[{a()} for a in range({r.randrange(3)}) if {a()}]"][kind]()

    def block(self, pad, deep, loop, handler):
        return "".join(self.stmt(pad, deep, loop, handler) for _ in range(self.r.choice((1, 1, 2, 2, 3))))

    def stmt(self, pad, deep, loop, handler):
        r, more = self.r, pad + "    "
        self.n += 1
        kind = r.randrange(20) if deep < 4 and self.n < 26 else r.randrange(8)
        body = lambda l=loop, h=handler: self.block(more, deep + 1, l, h)
        if self.more == 1 and kind > 7 and r.random() < .4:
            return self.cases(pad, lambda p: self.block(p, deep + 2, loop, handler))
        if kind < 3:
            return f"{pad}{r.choice('abc')} = {self.expr()}\n"
        if kind < 5:
            return f"{pad}{r.choice('ghkm')}({self.expr()})\n"
        if kind == 5:
            return f"{pad}return {self.expr()}\n" if r.random() < .6 else f"{pad}return\n"
        if kind == 6:
            return f"{pad}{r.choice(('break', 'continue'))}\n" if loop else f"{pad}k(b)\n"
        if kind == 7:
            return pad + r.choice(["raise E(1)\n", "raise F(2)\n"] + (["raise\n"] if handler else []))
        if kind < 12:
            out = f"{pad}if {self.expr()}:\n{body()}"
            if r.random() < .25:
                out += f"{pad}elif {self.expr()}:\n{body()}"
            return out + (f"{pad}else:\n{body()}" if r.random() < .5 else "")
        if kind < 14:
            head = f"for {r.choice('abc')} in range({r.randrange(4)})" if r.random() < .6 else f"while g({r.choice('abc')}) and {self.expr()}"
            return f"{pad}{head}:\n{body(True)}" + (f"{pad}else:\n{body()}" if r.random() < .3 else "")
        if kind < 16:
            return f"{pad}with w({r.choice('abc')}){r.choice(('', ' as a', ' as c'))}:\n{body()}"
        out = f"{pad}try:\n{body()}"
        form = r.randrange(4)
        if self.more == 2 and form < 3 and r.random() < .7:
            body = lambda: self.block(more, deep + 1, False, True)
            out += "".join(f"{pad}except* {t}{r.choice(('', ' as e'))}:\n{body()}" for t in r.choice((("E",), ("F",), ("E", "F"), ("(E, F)",), ("F", "Exception"))))
            return out + (f"{pad}else:\n{body()}" if r.random() < .3 else "") + (f"{pad}finally:\n{self.block(more, deep + 1, False, False)}" if form == 2 else "")
        if form < 3:
            out += f"{pad}except {r.choice(('E', 'F', '(E, F)'))}{r.choice(('', ' as e'))}:\n{body(loop, True)}"
            if r.random() < .3:
                out += f"{pad}except {r.choice(('F', 'Exception'))}:\n{body(loop, True)}"
            if r.random() < .3:
                out += f"{pad}else:\n{body()}"
        if form > 1:
            out += f"{pad}finally:\n{self.block(more, deep + 1, False, False)}"
        return out

    def function(self):
        self.n = 0
        return "def f(a, b=1, c=None):\n" + "".join(self.stmt("    ", 0, False, False) for _ in range(self.r.randrange(2, 6)))


class Stop(BaseException):
    pass


class A:
    x, y = 1, 2


class P:
    __match_args__ = ("x", "y")

    def __init__(self, x, y):
        self.x, self.y = x, y

    def __eq__(self, other):
        return type(other) is P and (self.x, self.y) == (other.x, other.y)


def story(text, ways):
    class E(Exception):
        pass

    class F(Exception):
        pass
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        made = compile(text, "t.py", "exec", dont_inherit=True)
    rows = []
    for way in ways:
        steps, answers = [], itertools.cycle(way)

        def note(x):
            if len(steps) > 60:
                raise Stop
            steps.append(x)

        def helper(name):
            def do(*args):
                got = next(answers)
                note((name, [type(x).__name__ if isinstance(x, Exception) else copy.copy(x) for x in args], got))
                if got in ("E", "F"):
                    raise (E if got == "E" else F)(name)
                return got
            return do

        @contextlib.contextmanager
        def w(x):
            note(("in", x))
            try:
                yield 2
            except F as exc:
                note(("out", type(exc).__name__))
            else:
                note("out")
        box = {k: helper(k) for k in "ghkm"}
        box.update({"E": E, "F": F, "w": w, "A": A, "P": P})
        try:
            exec(made, box)
            out = box["f"](way[0])
            note(("gives", out))
        except Stop:
            steps.append("long")
        except Exception as exc:
            steps.append(("error", type(exc).__name__, type(exc.__context__).__name__))
        rows.append(steps)
    return rows


if __name__ == "__main__":
    what = sys.argv[1]
    if what == "make":
        rng, rows = random.Random(int(sys.argv[3])), []
        while len(rows) < int(sys.argv[2]):
            text = Maker(rng, int(sys.argv[3]) // 1000).function()
            try:
                rows.append((text, marshal.dumps(compile(text, "t.py", "exec", dont_inherit=True))))
            except SyntaxError:                                           # break in a finally part, a second star and so on
                pass
        pickle.dump((sys.version_info[:2], rows), open(sys.argv[4], "wb"))
        print(sys.version_info[:2], len(rows), "functions")
    elif what == "rebuild":
        sys.path.insert(0, ".")
        from forensicsre.engines.binary import pymarshal, pysource
        version, rows = pickle.load(open(sys.argv[2], "rb"))
        out, why = [], {}
        for text, data in rows:
            got, _, failed = pysource.rebuild(pymarshal.load(data, version), version)
            for _, w in failed:
                why[w] = why.get(w, 0) + 1
            if sum(why.values()) == 1 and len(sys.argv) > 4 and failed:
                print(failed[0][1], text, sep='\n')
            out.append(None if failed else got)
        pickle.dump(out, open(sys.argv[3], "wb"))
        print(version, "rebuilt", sum(x is not None for x in out), "of", len(out), "; not:", sorted(why.items(), key=lambda x: -x[1]))
    else:
        rows, ours = pickle.load(open(sys.argv[2], "rb"))[1], pickle.load(open(sys.argv[3], "rb"))
        rng = random.Random(5)
        ways = [tuple(rng.choice((0, 1, 1, None, 2, "E", "F")) for _ in range(rng.randrange(1, 9))) for _ in range(60)]
        same, note, bad = 0, 0, []
        for (text, _), new in zip(rows, ours):
            if new is None:
                continue
            try:
                one, two = story(text, ways), story(new, ways)
                ok = one == two
                if not ok and [r[:-1] + [r[-1][:2]] for r in one] == [r[:-1] + [r[-1][:2]] for r in two]:
                    note += 1                                             # only the remark "during handling of another error" differs
                    continue
            except SyntaxError as exc:
                ok, new = False, f"NOT VALID {exc}\n{new}"
            same += ok
            if not ok:
                bad.append((len(text), text, new))
        print("%d.%d" % sys.version_info[:2], "same story", same, "same but for the earlier error named in an error", note, "different", len(bad))
        for _, text, new in sorted(bad)[:int(sys.argv[4])]:
            print("--- was\n" + text + "--- ours\n" + new)
