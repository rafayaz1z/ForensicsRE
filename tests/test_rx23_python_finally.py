"""rx-23 (G69): a finally part that holds a try of its own, where the way out of the finally part goes through that try's except part.
Before rx-23 its copy on the normal way was not recognised and stood a second time behind the try statement (another behaviour).
The functions are the shrunk cases of lab/oracle_python_story.py (lab/python_story_shrink.py), compiled by the running Python
(3.12 or newer); the story of lab/oracle_python_story.py (every call, value and ending, for 60 sets of answers) must be the same."""
import importlib.util
import sys
import unittest
import warnings
from pathlib import Path

from forensicsre.engines.binary import pymarshal, pysource

_spec = importlib.util.spec_from_file_location("story", Path(__file__).resolve().parent.parent / "lab" / "oracle_python_story.py")
story_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(story_mod)

CASES = [
    # 3.14 case 6 of the run of 2026-12-22: the copy came out a second time behind the try
    "def f(a, b=1, c=None):\n    try:\n        if (a is None):\n            try:\n                c = (1 or (b or g(a)))\n            finally:\n"
    "                try:\n                    raise F(2)\n                except F:\n                    k(b)\n    except (E, F):\n        pass\n",
    # 3.14 case 4
    "def f(a, b=1, c=None):\n    if h(a):\n        pass\n    else:\n        try:\n            try:\n                a = b\n            finally:\n"
    "                try:\n                    raise F(2)\n                except (E, F) as e:\n                    b = ((m(b) or m(c, 6)) is None)\n"
    "        except Exception:\n            pass\n",
    # inside a loop, with more after the try
    "def f(a, b=1, c=None):\n    for a in range(3):\n        try:\n            k(a)\n        finally:\n            try:\n                g(b)\n"
    "            except E:\n                m(c)\n        h(a)\n    return a\n",
]


def ways():
    import random
    rng = random.Random(5)
    return [tuple(rng.choice((0, 1, 1, None, 2, "E", "F")) for _ in range(rng.randrange(1, 9))) for _ in range(60)]


class FinallyWithInnerTryTests(unittest.TestCase):
    def test_same_story_and_no_second_copy(self):
        version = sys.version_info[:2]
        for text in CASES:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                code = compile(text, "t.py", "exec", dont_inherit=True)
            import marshal
            got, _, failed = pysource.rebuild(pymarshal.load(marshal.dumps(code), version), version)
            self.assertEqual(failed, [], text)
            self.assertEqual(story_mod.story(text, ways()), story_mod.story(got, ways()), got)
            inner = "raise F(2)" if "raise F(2)" in text else "g(b)"
            self.assertEqual(got.count(inner), text.count(inner), got)


if __name__ == "__main__":
    unittest.main()
