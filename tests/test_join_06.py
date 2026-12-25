"""join-06: in the workbench the details (and their Recover button) always belong to the chosen row.

Seen while joining 1.2: a late answer showed another row's details, and the end of a job moved the choice to the first row. This test
reads the page's script; that it works was checked by clicks in a real browser (docs/HISTORY.md, 2026-12-25d)."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class ChosenRow(unittest.TestCase):
    def setUp(self):
        self.js = (ROOT / "forensicsre/web/v2/app.js").read_text(encoding="utf-8")

    def part(self, start, end):
        return self.js[self.js.index(start):self.js.index(end)]

    def test_a_late_answer_is_dropped(self):
        detail = self.part("async function detail()", "/* --- the Finding tab")
        self.assertIn("const mine = state.asked = (state.asked || 0) + 1;", detail)
        asked = detail.split("await getJSON")[1:]
        self.assertEqual(len(asked), 2)
        for after in asked:                                     # the first thing after each answer
            self.assertRegex(after.split("\n")[1], r"^\s*if \(mine !== state\.asked\) return;")
        self.assertRegex(detail, r"catch \(e\) \{ if \(mine !== state\.asked\) return;")

    def test_a_new_table_keeps_the_chosen_row(self):
        load = self.part("async function load()", "function viewActions")
        self.assertIn("if (mine !== state.loads) return;", load)
        self.assertIn("r.dataset.row === state.row", load)
        self.assertLess(load.index("r.dataset.row === state.row"), load.index("pick(want || rows[0], false)"))


if __name__ == "__main__":
    unittest.main()
