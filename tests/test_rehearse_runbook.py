"""lab/rehearse_runbook.py: runs docs/DEMO_RUNBOOK.md exactly as written (owner request 2026-12-15).

Tested without running the demo: the table parser (scenario, step, the one command of each row, the expected
snippets), the snippet matcher (spaces collapsed; "..." stands for any text between the pieces, in order), and
the real runbook: every command cell is exactly one `py -3.14 run.py ...` command and every row has an expected
snippet, so nothing in it is left for the reader to guess.
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("rehearse", ROOT / "lab" / "rehearse_runbook.py")
rh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rh)

SAMPLE = """# Runbook

## Scenario 1: insider (about 35 s)

| # | Command | Time | Expected lines |
|---|---|---|---|
| 1 | `py -3.14 run.py init --case-id DEMO-A --authorized` | 0.2 s | `Case DEMO-A created ...`, `Authorization recorded` |
| 2 | `py -3.14 run.py evidence verify --case DEMO-A` | 7 s | `E001  OK  fingerprints match` |

## Scenario 2: ransomware

| # | Command | Time | Expected lines |
|---|---|---|---|
| 1 | `py -3.14 run.py serve --case DEMO-B` | stays running | a `http://127.0.0.1:...` address |
"""


class ParseTests(unittest.TestCase):
    def test_parse_sample(self):
        sc = rh.parse(SAMPLE)
        self.assertEqual(sorted(sc), [1, 2])
        self.assertEqual([s["step"] for s in sc[1]], ["1", "2"])
        self.assertEqual(sc[1][0]["command"], "py -3.14 run.py init --case-id DEMO-A --authorized")
        self.assertEqual(sc[1][0]["expected"], ["Case DEMO-A created ...", "Authorization recorded"])
        self.assertTrue(sc[2][0]["serve"])
        self.assertFalse(sc[1][0]["serve"])

    def test_match(self):
        out = "Case DEMO-A created at D:\\x\nE001  OK        fingerprints match\n"
        self.assertTrue(rh.matches("E001  OK  fingerprints match", out))
        self.assertTrue(rh.matches("Case DEMO-A created ...", out))
        self.assertTrue(rh.matches("sha256 3a3323bc...b8c761", "sha256 3a3323bc0000b8c761"))
        self.assertFalse(rh.matches("sha256 3a3323bc...b8c761", "sha256 b8c761 3a3323bc"))
        self.assertFalse(rh.matches("E002  OK", out))

    def test_case_suffix(self):
        self.assertEqual(rh.with_suffix("py -3.14 run.py x --case DEMO-A", "2"), "py -3.14 run.py x --case DEMO-A2")
        self.assertEqual(rh.with_suffix("Case DEMO-A created", ""), "Case DEMO-A created")
        self.assertEqual(rh.with_suffix("cases\\DEMO-A\\work", "2"), "cases\\DEMO-A2\\work")

    def test_case_suffix_of_scenarios_4_and_5(self):
        self.assertEqual(rh.with_suffix("--case DEMO-P4", "b"), "--case DEMO-P4b")
        self.assertEqual(rh.with_suffix("cases\\DEMO-P5\\work", "b"), "cases\\DEMO-P5b\\work")
        self.assertEqual(rh.with_suffix("cases\\DEMO-P6\\work", "b"), "cases\\DEMO-P6b\\work")
        self.assertEqual(rh.with_suffix("--case DEMO-P7F", "b"), "--case DEMO-P7Fb")

    def test_optional_scenario_4b(self):
        self.assertEqual(rh.with_suffix("--case DEMO-P4X", "b"), "--case DEMO-P4Xb")
        book = rh.parse((ROOT / "docs" / "DEMO_RUNBOOK.md").read_text(encoding="utf-8"))
        self.assertEqual(list(book), [1, 2, 3, 4, "4b", 5, 6, 7, "7-offline", "tour"])
        self.assertTrue(all("DEMO-P4X" in r["command"] for r in book["4b"]))
        self.assertFalse([r for r in book[4] if "DEMO-P4X" in r["command"]])

    def test_scenarios_4_and_5_in_the_owners_order(self):
        text = (ROOT / "docs" / "DEMO_RUNBOOK.md").read_text(encoding="utf-8")
        sc = rh.parse(text)
        for n, files in ((4, ["SYSTEM.hiv", "Security.evtx", "System.evtx", "History"]),
                         (5, ["program_signed.bin", "program_changed.bin", "DemoLogin.bin", "scan-20261217.xml"])):
            added = [s["command"].split("evidence add ")[1].split(" ")[0].split("\\")[-1] for s in sc[n] if "evidence add" in s["command"]]
            self.assertEqual(added, files)
            self.assertTrue(all(f"DEMO-P{n}" in s["command"] for s in sc[n]))
        four = text.split("## Scenario 4")[1].split("## Scenario 5")[0]
        for must in ("1129 earlier events are not in this file", "13 hours", "always check the source clock", "86 minutes after",
                     "2026-12-17 12:13:33", "2026-12-17 12:15:47", "2026-12-17 13:41:54", "Likely questions", "What to say"):
            self.assertIn(must, four)
        five = text.split("## Scenario 5")[1]
        for must in ("not tested on the target", "signer trust", "Likely questions", "What to say"):
            self.assertIn(must, five)
        for must in ("ec24cb1", "run on Windows"):
            self.assertIn(must, text)

    def test_real_runbook_is_runnable(self):
        sc = rh.parse((ROOT / "docs" / "DEMO_RUNBOOK.md").read_text(encoding="utf-8"))
        self.assertEqual(list(sc), [1, 2, 3, 4, "4b", 5, 6, 7, "7-offline", "tour"])
        for n, steps in sc.items():
            self.assertGreaterEqual(len(steps), 6)
            for s in steps:
                with self.subTest(scenario=n, step=s["step"]):
                    self.assertTrue(s["command"].startswith(("py -3.14 run.py ", "(Get-Content cases\\")), s["command"])
                    self.assertNotIn("`", s["command"])
                    self.assertTrue(s["expected"])
        self.assertTrue(any(s["serve"] for s in sc[1]))


if __name__ == "__main__":
    unittest.main()
