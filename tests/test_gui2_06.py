"""GUI v2 step 6 (branch gui2-06): the whole walkthrough driven through GUI v2 only (urllib, cookies, CSRF), with a
raw image and an E01 set of the same demo disk; every screen of docs/gui2/ answers; the findings equal run.py's.
Uses build() and screens() of lab/gui2_screenshots.py (the screenshot script), without a browser."""
import json
import re
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "lab"))
import gui2_screenshots as shots  # noqa: E402
from gui2test import V2Case, run_cli, titles  # noqa: E402


class Walkthrough(V2Case):
    def test_raw_and_e01_through_v2_equal_run_py_and_every_screen_answers(self):
        made = shots.build(self.root, self.c)
        files = made["files"]
        raw = [t for t in titles(self.root, "HARBOUR-01") if t[1] == "disk"]
        e01 = [t for t in titles(self.root, "HARBOUR-02") if t[1] == "disk"]
        self.assertTrue(raw)
        container = [x for x in e01 if x[2].startswith("E01 container:")]
        self.assertEqual(len(container), 1)                   # the E01 set adds exactly one finding about itself
        self.assertEqual(sorted(raw), sorted(x for x in e01 if x not in container))   # otherwise the same disk findings
        # run.py on the E01 set, in a case of its own
        run_cli(self.root, "init", "--case-id", "CLIONLY-2", "--examiner", "T", "--authorized")
        run_cli(self.root, "evidence", "add", str(files["e01"]), "--case", "CLIONLY-2")
        code, out = run_cli(self.root, "analyze", "--case", "CLIONLY-2", "--evidence", "E001", "--addon", "disk", "--carve")
        self.assertEqual(code, 0, out)
        self.assertEqual(sorted(e01), sorted(titles(self.root, "CLIONLY-2")))
        for name, rest, *_ in shots.screens(made):
            status, text = self.v2(rest)
            self.assertEqual(status, 200, name)
            self.assertIn('class="banner"', text, name)
            self.assertFalse(re.search(r"Traceback|could not read the work file", text), name)
        status, v = self.v2_json("c/HARBOUR-01/api/view?node=cat%3Adeleted")
        self.assertEqual(status, 200)
        self.assertIn("gone plan.txt", json.dumps(v["rows"]))


if __name__ == "__main__":
    unittest.main()
