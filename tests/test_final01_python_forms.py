"""reva-final-01 (G69): shapes and forms of compiled Python that were not rebuilt, or whose calls came in another order, for 3.8 to 3.14.
tests/data/python_code/shapes.zip holds small functions of our own (lab/python_shapes.py) as each version compiled them.
The rebuilt source must tell the same story as the original: every call, every value and the way the function ends, for 60 sets of answers."""
import importlib.util
import json
import random
import sys
import unittest
import zipfile
from pathlib import Path

from forensicsre.engines.binary import pymarshal, pysource

ROOT = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("story", ROOT.parent / "lab" / "oracle_python_story.py")
story_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(story_mod)
_rng = random.Random(5)
WAYS = [tuple(_rng.choice((0, 1, 1, None, 2, "E", "F")) for _ in range(_rng.randrange(1, 9))) for _ in range(60)]
# refused with a named reason, never written wrong
REFUSED = {(v, "a test between the two sides of ==") for v in ("3.8", "3.9", "3.10", "3.11", "3.12", "3.13", "3.14")} | {
    ("3.8", "finally returns, in a with"), ("3.8", "finally returns, try returns"), ("3.8", "finally returns nothing, the call in the try stays inside")}
# the same calls, values and errors; only the remark "during handling of another error" of an error differs
REMARK = {("3.8", "finally breaks")}


def shapes():
    with zipfile.ZipFile(ROOT / "data" / "python_code" / "shapes.zip") as z:
        return json.loads(z.read("shapes.json"))


def rebuilt(data, version):
    return pysource.rebuild(pymarshal.load(bytes.fromhex(data), version), version)


class ShapeTests(unittest.TestCase):
    def test_same_story_on_every_version(self):
        for v, rows in shapes().items():
            version = tuple(map(int, v.split(".")))
            for name, (text, data) in rows.items():
                with self.subTest(version=v, shape=name):
                    got, _, failed = rebuilt(data, version)
                    if (v, name) in REFUSED:
                        self.assertTrue(failed)
                        continue
                    self.assertEqual([w for _, w in failed], [], text)
                    try:
                        old = story_mod.story(text, WAYS)
                    except SyntaxError:                                   # a form younger than the Python that runs the tests
                        continue
                    new = story_mod.story(got, WAYS)
                    if (v, name) in REMARK:
                        old, new = [[r[:-1] + [r[-1][:2]] for r in x] for x in (old, new)]
                    self.assertEqual(old, new, got)

    def test_seven_versions_are_there(self):
        rows = shapes()
        self.assertEqual(sorted(rows), sorted(["3.8", "3.9", "3.10", "3.11", "3.12", "3.13", "3.14"]))
        self.assertGreater(min(map(len, rows.values())), 20)


if __name__ == "__main__":
    unittest.main()


class FormTests(unittest.TestCase):
    """What the source looks like, not only what it does."""
    LOOKS = {
        "match: lists": ["match [g(a), h(a)]:", "case [1, x]:", "case [None, *_]:", "case [x, 0 | 2 as y] if m(x):"],
        "match: dicts": ["case {'q': 1, **rest}:", "case {'q': None, 'r': [x, _]} if h(x):", "case {}:"],
        "match: classes": ["case P(1, y=P(x=1, y=z)):", "case P(0 | None) | P(x=2, y=P(y=1)):"],
        "except* with two parts": ["except* E as e:", "except* (F, TypeError):"],
        "def name[T]": ["def q[T: int, *Ts, **S](x: T, y=g(a), *, z=h(b)) -> T:"],
        "class name[T]": ["class Q[T: (int, str)](P):", "def n[U](self, u: U) -> T:"],
        "type name = ...": ["type X = int | X", "type Y[T] = list[T]"],
        "def name[T = kind]": ["def q[T = int](x: T):"],
        "t-string": ["x = t'a{g(a)!r:>{b}}b{a+1}'"],
        "class name(*bases, **words)": ["class Q(*q, **{}):", "class R(Q, *(), metaclass=type):"],
    }

    def test_written_as_in_the_original(self):
        for v, rows in shapes().items():
            for name, lines in self.LOOKS.items():
                if name not in rows or (v, name) == ("3.8", "class name(*bases, **words)"):      # 3.8 leaves empty *() and **{} out
                    continue
                with self.subTest(version=v, shape=name):
                    got = rebuilt(rows[name][1], tuple(map(int, v.split("."))))[0]
                    for line in lines:
                        self.assertIn(line, got)
