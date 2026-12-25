"""rx-25 (G69): the open causes of rx-23, shrunk from lab/oracle_python_story.py (3.14 run of 2026-12-22f).
A: a while loop inside try/finally came out as "while True: try: if test: continue / finally" (the finally part then ran every round),
   because the jumps back to the loop head are left out of the try's range by the compiler (a jump cannot fail).
Each case is compiled by the running Python (3.12 or newer), rebuilt, and must tell the same story (every call, value and ending)."""
import importlib.util
import marshal
import sys
import unittest
import warnings
from pathlib import Path

from forensicsre.engines.binary import pymarshal, pysource

_spec = importlib.util.spec_from_file_location("story", Path(__file__).resolve().parent.parent / "lab" / "oracle_python_story.py")
story_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(story_mod)

A = [
    "def f(a, b=1, c=None):\n    try:\n        while g(b):\n            if m(a):\n                c = 1\n    finally:\n        k(a)\n",
    # 3.14 case 0
    "def f(a, b=1, c=None):\n    try:\n        while g(b) and h(a, 3):\n            try:\n                try:\n                    pass\n                finally:\n"
    "                    pass\n            finally:\n                pass\n    finally:\n        k((g(b) or a))\n",
    # 3.14 case 2
    "def f(a, b=1, c=None):\n    try:\n        while g(b) and 1:\n            while g(b) and (m(a) or (not c)):\n                pass\n"
    "        try:\n            pass\n        except Exception:\n            pass\n    finally:\n        h(((m(a) == 1) or (k(a) or 2)))\n",
    # 3.14 case 4
    "def f(a, b=1, c=None):\n    with w(a) as c:\n        try:\n            while g(c) and ((h(b, 5) == g(a, 0)) if (not g(b)) else (0 if 1 else 1)):\n"
    "                if (m(m(c)) or b):\n                    c = ((3 == a) == (not 3))\n        finally:\n            raise F(2)\n",
]
# B2: the finally part never ends by itself (it raises or returns); the compiler drops the return in front of its copy (3.11 cases 1 to 8)
NEVER = [
    "def f(a, b=1, c=None):\n    for c in range(2):\n        try:\n            k(k(a))\n        except F:\n            with w(a) as a:\n                return\n"
    "        finally:\n            raise E(1)\n",
    "def f(a, b=1, c=None):\n    try:\n        for c in range(3):\n            try:\n                if [h(h(a)) for a in range(1) if g(a, 7)]:\n"
    "                    return\n            except Exception:\n                pass\n    finally:\n        raise E(1)\n",
    "def f(a, b=1, c=None):\n    try:\n        raise F(2)\n    except Exception:\n        try:\n            for a in range(2):\n"
    "                if (b if k(a, 2) else 0):\n                    pass\n                else:\n                    return\n        except (E, F):\n"
    "            k(b)\n        finally:\n            raise F(2)\n",
    "def f(a):\n    try:\n        return g(a)\n    finally:\n        raise E(1)\n",
]
# a finally part that returns after a return in the try: rebuilt since reva-final-01 (before: refused with a reason)
FINALLY_RETURNS = "def f(a):\n    try:\n        if g(a):\n            return k(a)\n        h(a)\n    finally:\n        return m(a)\n"
# C: a bare raise behind a try whose else part returns belongs to the outer except part, not into the inner one (3.14 case 0 of run b)
BARE_RAISE = [
    "def f(a, b=1, c=None):\n    try:\n        k([(g(b) is None) for a in range(0) if (h(a, 6) and h(b))])\n    except (E, F) as e:\n"
    "        try:\n            h(((3 and m(c)) and g(a, 4)))\n        except Exception:\n            pass\n        else:\n            return g(a)\n        raise\n",
    "def f(a):\n    try:\n        g(a)\n    except E:\n        try:\n            h(a)\n        except F:\n            pass\n        else:\n            return 1\n        raise\n",
    # the earlier error named in an error (G69 point 5): raise F(2) stands behind the except part, not in it
    "def f(a, b=1, c=None):\n    try:\n        with w(c):\n            try:\n                g(a)\n            except E:\n                pass\n"
    "            else:\n                return\n            raise F(2)\n    finally:\n        b = k(c)\n",
]
# D: the way on after a with statement that takes the error leaves the try/finally; what follows stays behind the finally part
SWALLOW = [
    "def f(a, b=1, c=None):\n    try:\n        with w(c):\n            if g(a):\n                return\n            raise F(2)\n    finally:\n"
    "        b = k(c)\n    return [2 for a in range(1) if m(a, 1)]\n",
    # 3.14 case 1 of run b
    "def f(a, b=1, c=None):\n    try:\n        with w(c):\n            try:\n                try:\n                    g((h(2) or (g(b) is None)))\n"
    "                except E as e:\n                    pass\n                else:\n                    return\n                try:\n                    pass\n"
    "                except F as e:\n                    pass\n            except (E, F):\n                try:\n                    pass\n"
    "                except (E, F) as e:\n                    pass\n            raise F(2)\n    finally:\n        b = (k(c) is None)\n"
    "    return [(2 is None) for a in range(1) if (c if m(a, 1) else 0)]\n",
]
# D2: return c inside a loop: the value is taken before the finally part runs (which changes c); it is no break with a return behind the loop
LOOP_RETURN = [
    "def f(a, b=1, c=None):\n    for c in range(3):\n        try:\n            g(a)\n        except E:\n            if c:\n                return 3\n"
    "            else:\n                return c\n        finally:\n            c = h(b)\n",
    "def f(a, b=1, c=None):\n    for c in range(3):\n        try:\n            raise E(1)\n        except (E, F) as e:\n            with w(c) as a:\n"
    "                if ((not 3) or c):\n                    return 3\n                else:\n                    return c\n        finally:\n            try:\n"
    "                try:\n                    pass\n                finally:\n                    c = (not h(k(b, 0)))\n            except (E, F) as e:\n                pass\n",
]
# what must stay as it is: the try inside the loop
INSIDE = [
    "def f(a):\n    while True:\n        try:\n            g(a)\n        finally:\n            k(a)\n",
    "def f(a):\n    while g(a):\n        try:\n            if m(a):\n                continue\n        finally:\n            k(a)\n",
    "def f(a):\n    while True:\n        try:\n            g(a)\n        except E:\n            pass\n",
]


def ways():
    import random
    rng = random.Random(5)
    return [tuple(rng.choice((0, 1, 1, None, 2, "E", "F")) for _ in range(rng.randrange(1, 9))) for _ in range(60)]


def rebuilt(text):
    version = sys.version_info[:2]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        code = compile(text, "t.py", "exec", dont_inherit=True)
    got, _, failed = pysource.rebuild(pymarshal.load(marshal.dumps(code), version), version)
    return got, failed


class TryOrderTests(unittest.TestCase):
    def check(self, cases):
        for text in cases:
            got, failed = rebuilt(text)
            self.assertEqual(failed, [], text)
            self.assertEqual(story_mod.story(text, ways()), story_mod.story(got, ways()), got)

    def test_a_while_inside_try_finally(self):
        self.check(A)
        for text in A:
            got = rebuilt(text)[0]
            self.assertNotIn("while True", got, got)

    def test_finally_that_never_ends(self):
        self.check(NEVER)
        for text in NEVER:
            got = rebuilt(text)[0]
            body = got.split("finally:")[0]
            self.assertNotIn("raise E(1)", body.replace("    raise E(1)\n    finally", ""), got) if "raise E(1)" in text and text.count("raise E(1)") == 1 else None

    def test_bare_raise_stays_behind_the_inner_try(self):
        self.check(BARE_RAISE)

    def test_after_a_with_that_takes_the_error(self):
        self.check(SWALLOW)
        for text in SWALLOW:
            got = rebuilt(text)[0]
            self.assertLess(got.index("finally:"), got.index("return ["), got)

    def test_return_of_a_value_taken_in_a_loop(self):
        self.check(LOOP_RETURN)
        for text in LOOP_RETURN:
            self.assertNotIn("break", rebuilt(text)[0])

    def test_finally_with_return(self):
        self.check([FINALLY_RETURNS])

    def test_loops_around_a_try_stay(self):
        self.check(INSIDE)
        for text in INSIDE:
            got = rebuilt(text)[0]
            self.assertLess(got.index("while"), got.index("try"), got)


if __name__ == "__main__":
    unittest.main()
