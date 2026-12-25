"""QUICKSTART.md (item l, 2026-12-19): short, and every command in it is one the program accepts."""
import re
import shlex
import unittest
from pathlib import Path

from forensicsre import cli

ROOT = Path(__file__).resolve().parent.parent


class QuickstartTests(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / "QUICKSTART.md").read_text(encoding="utf-8")
        blocks = re.findall(r"```\n(.*?)```", self.text, re.S)
        self.commands = [ln for b in blocks for ln in b.splitlines() if ln.strip()]

    def test_short(self):
        self.assertTrue(self.text.isascii())
        self.assertLessEqual(len(self.text.splitlines()), 90)              # 75 until 1.0; the second case (E01, recording, recovery) is new

    def test_every_command_is_accepted(self):
        runs = [c for c in self.commands if c.startswith("py -3.14 run.py ")]
        self.assertEqual(runs, self.commands)
        seen = {"QS-TEST-1": [], "QS-TEST-2": []}
        for c in runs:
            with self.subTest(command=c):
                args = shlex.split(c.replace("\\", "/"))[3:]
                if args == ["--version"]:
                    continue
                cli.build_parser().parse_args(args)
                case = next((a for a in args if a in seen), None)
                self.assertTrue(case or args[0] == "board" or args == ["serve", "--gui"])
                if case:
                    seen[case].append(" ".join(a for a in args[:2] if not a.startswith("-")))
        first = ["init", "evidence add", "analyze", "finding list", "report"]
        self.assertEqual([s for s in seen["QS-TEST-1"] if s in first], first)
        self.assertEqual(seen["QS-TEST-2"], ["init", "evidence add", "evidence add", "analyze", "analyze", "search", "timeline", "recover", "export"])

    def test_topics_of_1_0(self):
        for must in ("Unpack the zip first", "serve --gui", "workbench", "`search`", "`timeline`", "`recover`", "`extract`", "`export`", "network recording"):
            self.assertIn(must, self.text)

    def test_no_demo_case_name(self):
        self.assertNotIn("DEMO-", self.text)

    def test_honesty_rules(self):
        for must in ("never changed", "not proof", "does not mean", "Not checked", "permission", "Never run"):
            self.assertIn(must, self.text)


if __name__ == "__main__":
    unittest.main()
