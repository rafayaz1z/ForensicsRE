"""re-13 (gap G55): C#-like source rebuilt from IL. The two programs are lab/roundtrip.cs (our own, harmless), compiled with the
old and the new C# compiler. lab/dotnet_roundtrip.py compiled the .cs.txt files again: the new programs printed the same lines."""
import random
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_dotnet_listing import SAMPLE, AddonTests, load  # noqa: E402

from forensicsre.engines.binary import dotnet, dotnet_source, pe  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "dotnet_source"
BaseAddonTests = AddonTests
del AddonTests


def rebuilt(data):
    program = load(data)
    return "\n".join(dotnet_source.source(program)), program.rebuilt


def body(text, start):
    part = text[text.index(start):]
    return part[:part.index("\n    }\n")]


class SourceTests(unittest.TestCase):
    def test_the_texts_that_were_compiled_again(self):
        for name in ("framework-opt", "roslyn-debug"):
            with self.subTest(name):
                text, numbers = rebuilt((DATA / f"{name}.bin").read_bytes())
                self.assertEqual(text.splitlines(), (DATA / f"{name}.cs.txt").read_text(encoding="utf-8").splitlines())
                self.assertEqual(numbers["not_rebuilt"], 0)

    def test_login_sample(self):
        text, numbers = rebuilt(SAMPLE)
        self.assertIn('return password == "falcon-2026";', text)
        self.assertIn("while (V_3 < V_2.Length)", text)
        self.assertIn("catch (System.IndexOutOfRangeException ex)", text)
        self.assertIn('case 1:\n                return "student";', text)
        self.assertEqual((numbers["methods"], numbers["not_rebuilt"], numbers["with_goto"]), (9, 0, 0))

    def test_shapes(self):
        text, _ = rebuilt((DATA / "framework-opt.bin").read_bytes())
        self.assertIn("class Round : Shape", text)
        self.assertIn("public override double Area(double r)", text)
        self.assertIn('public Round(string n) : base(n + "-round")', text)
        self.assertIn("public static void Swap(ref int a, out int b)", text)
        self.assertIn("checked(a * 100000)", text)
        self.assertNotIn("goto", body(text, "public static int Loops("))

    def test_enums(self):                                  # found by the comparison with ILSpy (re-18): it was "if (l != null)"
        for name in ("framework-opt", "roslyn-debug"):
            text, _ = rebuilt((DATA / f"{name}.bin").read_bytes())
            self.assertIn("enum Level\n{\n    None = 0,\n    Low = 1,\n    High = 7,\n}\n", text)
            part = body(text, "string Rank(Level l, System.DayOfWeek d)")
            self.assertIn("l != 0", part)
            self.assertNotIn("null", part)
            self.assertIn("Program.Rank((Level)7, (System.DayOfWeek)5)", text)

    def test_unknown_parts_are_not_guessed(self):
        program = load()
        item = next(m for t in program.types for m in t["methods"] if m["name"] == "Sum")
        steps = list(program.instructions(item))
        for bad, why in (((0, "mkrefany", "", 0), "not rebuilt"), ((0, "calli", "", 0), "row 0 of metadata table 0x11"), ((0, "add", "", None), "stack is empty")):
            with mock.patch.object(program, "instructions", lambda _i, bad=bad: iter([bad, *steps[1:]])):
                lines, reason = dotnet_source.method(program, item)
            self.assertIsNone(lines)
            self.assertIn(why, reason)

    def test_time_limit_is_said(self):
        with mock.patch.object(dotnet_source, "TIME_LIMIT", -1):
            text, numbers = rebuilt(SAMPLE)
        self.assertIn("// not rebuilt: the time for this program was over", text)
        self.assertEqual(numbers["methods"], 0)

    def test_damaged_programs_never_crash(self):
        rng = random.Random(13)
        for data in (SAMPLE, (DATA / "roslyn-debug.bin").read_bytes()):
            for _ in range(60):
                broken = bytearray(data)
                for _ in range(6):
                    broken[rng.randrange(0x200, len(data))] = rng.randrange(256)
                try:
                    program = dotnet.read(bytes(broken), pe.parse(bytes(broken)))
                except dotnet.NotReadable:
                    continue
                list(dotnet_source.source(program))


class SourceFileTests(BaseAddonTests):
    def test_source_file_and_wording(self):
        case, result, found = self.analyze(SAMPLE)
        text = (case.dir / "work" / "E001-code_viewer-001-source.txt").read_text(encoding="utf-8")
        self.assertIn("Not the original source", text)
        self.assertIn("9 methods rebuilt, 0 not", found[0].detail)
        self.assertIn("not the original", result["summary_text"])
        self.assertTrue(any("reading aid" in n for n in found[0].not_checked))


if __name__ == "__main__":
    unittest.main()
