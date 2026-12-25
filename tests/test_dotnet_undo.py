"""rx-08 (gap G55): lambdas, iterators, async, filters and pointers in the rebuilt C#. The programs are lab/roundtrip_state.cs and
lab/roundtrip_unsafe.cs (our own, harmless). lab/dotnet_roundtrip2.py compiled the .cs.txt files again: the new programs printed the same lines."""
import random
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_dotnet_listing import AddonTests as _Addon, load  # noqa: E402

from forensicsre.engines.binary import dotnet, dotnet_source, dotnet_undo as undo, pe  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "dotnet_source"
NAMES = ("state-framework-opt", "state-roslyn-debug", "unsafe-roslyn-opt")
COMPILER = ("<>", "CS$", "d__", "b__", "g__", "MoveNext()\n", undo.STATE, undo.CURRENT, undo.BUILDER, undo.CLOSURE, undo.UNPIN)
E = dotnet_source.E


def rebuilt(data):
    program = load(data)
    return "\n".join(dotnet_source.source(program)), program


def body(text, start):
    part = text[text.index(start):]
    return part[:part.index("\n    }\n")]


class UndoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.texts = {n: rebuilt((DATA / f"{n}.bin").read_bytes()) for n in NAMES}

    def test_the_texts_that_were_compiled_again(self):
        for name, (text, program) in self.texts.items():
            with self.subTest(name):
                self.assertEqual(text.splitlines(), (DATA / f"{name}.cs.txt").read_text(encoding="utf-8").splitlines())
                self.assertEqual(program.rebuilt["not_rebuilt"], 0)
                self.assertEqual(program.rebuilt["helpers_left"], 0)
                for word in COMPILER:
                    self.assertNotIn(word, text)
        self.assertGreater(self.texts["state-roslyn-debug"][1].rebuilt["helpers_undone"], 15)

    def test_lambdas(self):
        for name in NAMES[:2]:
            text = self.texts[name][0]
            self.assertIn("(a => new System.Func<int, int>(b => a * 100 + b))", body(text, " Curry()"))
            part = body(text, " Captured(")
            self.assertIn("x => sum = sum + x", part)
            self.assertIn("int copy = default(int);", part[part.index("while"):])       # a new one in every round
            self.assertIn("() => copy + start", part)

    def test_iterators(self):
        for name in NAMES[:2]:
            text = self.texts[name][0]
            part = body(text, " Cleaned(")
            self.assertLess(part.index('"open"'), part.index("try"))
            self.assertLess(part.index("yield return i * 10;"), part.index("finally"))
            self.assertIn("yield break;", part[:part.index("finally")])
            self.assertLess(part.index('"closed"'), part.index('"after"'))
            self.assertIn("yield return", body(text, " Twice<T>("))

    def test_async(self):
        for name in NAMES[:2]:
            text = self.texts[name][0]
            self.assertIn("public static async System.Threading.Tasks.Task<int> Caught(int x)", text)
            part = body(text, " Caught(")
            self.assertLess(part.index("await Asyncs.Slow(x)"), part.index("catch (System.InvalidOperationException"))
            self.assertIn('"finally " + x', part[part.index("finally\n"):])
            self.assertEqual(len(re.findall(r"\bawait ", body(text, " Two()"))), 3)
            self.assertIn("async x =>", body(text, " WithLambda("))

    def test_filters_pointers_and_references(self):
        text = self.texts[NAMES[2]][0]
        self.assertIn("catch (System.ArgumentException ex) when (k > 100)", text)
        self.assertIn('when (ex.Message == "abc")', text)
        self.assertIn("fixed (byte* pin1 = &a[at])", text)
        self.assertIn("*(V_0 + 1) = 7;", text)                                          # elements, not bytes
        self.assertIn("stackalloc byte[", text)
        self.assertRegex(body(text, " Local()"), r"ref int V_\d = ref Refs\.Find\(3\);")
        self.assertIn("int Fact(int k)", body(text, " Functions("))
        self.assertIn("public static unsafe int Sum(int* p, int n)", text)

    def test_a_changed_state_number_changes_the_text(self):
        """After "one" the number says 8, which nothing handles: the program would stop there, and the text says the same."""
        data = (DATA / "state-framework-opt.bin").read_bytes()
        program = load(data)
        item = next(m for t in program.types if "Words" in t["name"] for m in t["methods"] if m["name"] == "MoveNext")
        start, size, _ = program._body(item["rva"])
        steps = list(program.instructions(item))
        at = next(i for i, s in enumerate(steps) if "current" in s[2] and s[1] == "stfld")
        where = next(s for s in steps[at:] if s[1].startswith("ldc.i4"))[0] + start      # current = X; state = k
        changed = bytearray(data)
        changed[where] = 0x1E                                                            # ldc.i4.8: a state that nothing handles
        part = body(rebuilt(bytes(changed))[0], "> Words(")
        self.assertIn('yield return "one";', part)
        self.assertNotIn('"two"', part)

    def test_a_form_that_does_not_fit_stays_as_it_is_stored(self):
        """No guess: the stored form with the reason, and the helper class stays in the text."""
        with mock.patch.object(undo, "iterator", side_effect=undo.Unfit("a test")):
            text, program = rebuilt((DATA / "state-framework-opt.bin").read_bytes())
        self.assertIn("    // shown with the helper classes of the compiler: a test\n    public static System.Collections.Generic.IEnumerable<string> Words(bool more)", text)
        self.assertIn("this._1__state", text)                              # <>1__state, written so that C# accepts it
        self.assertEqual(program.rebuilt["not_rebuilt"], 0)
        self.assertGreater(program.rebuilt["helpers_left"], 5)

    def test_state_numbers(self):
        names = {"state__"}
        self.assertIs(undo._known("state__ == 3", names, 3), True)
        self.assertIs(undo._known("(uint)state__ <= 1", names, -1), False)               # -1 without a sign is a very large number
        self.assertEqual(undo._known("state__ - (-4)", names, -3), 1)
        self.assertIsNone(undo._known("other == 3", names, 3))

    def test_finally_must_close(self):
        items = [["s", "state__ = 1;"], ["s", "Work();"], ["if", E("x", "bool"), 5], ["s", "this.<>m__Finally1();"], ["label", 5], ["s", "return false;"]]
        with self.assertRaises(undo.Unfit):
            undo._regions(items, {"<>m__Finally1": [["s", "Close();"]]}, set())

    def test_damaged_programs_never_crash(self):
        rng = random.Random(8)
        for name in NAMES:
            data = (DATA / f"{name}.bin").read_bytes()
            for _ in range(25):
                broken = bytearray(data)
                for _ in range(8):
                    broken[rng.randrange(0x200, len(data))] = rng.randrange(256)
                try:
                    program = dotnet.read(bytes(broken), pe.parse(bytes(broken)))
                except dotnet.NotReadable:
                    continue
                list(dotnet_source.source(program))


class FindingTests(_Addon):
    def test_the_finding_says_what_was_undone(self):
        case, result, found = self.analyze((DATA / "state-roslyn-debug.bin").read_bytes())
        self.assertRegex(found[0].detail, r"helper classes of the compiler put back into their methods: \d+")
        self.assertTrue(any("helper classes" in n and "reading aid" in n for n in found[0].not_checked))


for _name in [n for n in dir(_Addon) if n.startswith("test_")]:          # only the new test of this class
    setattr(FindingTests, _name, None)
del _Addon

if __name__ == "__main__":
    unittest.main()
