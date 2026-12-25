"""GUI step 6 (branch gui-06): Ask, the Coverage Board and the finished page list."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guitest import GuiCase, run_cli  # noqa: E402

from forensicsre.core import coverage  # noqa: E402
from forensicsre.web.gui import CASE_PAGES  # noqa: E402


class AskTests(GuiCase):
    def test_same_answer_as_run_py_and_the_question_is_not_repeated(self):
        self.make_case("GUI-Q")
        question = "-what should I do next? <script>x</script> SECRET-WORD-123"
        job, page = self.c.job("c/GUI-Q/do/ask", {"question": question})
        self.assertEqual(job.status, "done", job.output())
        code, out = run_cli(self.root, "ask", "--case", "GUI-Q", "--", question)
        self.assertEqual((job.exit_code, job.output()), (code, out))
        self.assertNotIn("SECRET-WORD-123", page)
        self.assertIn("&lt;your question&gt;", page)
        log = (self.root / "cases" / "GUI-Q" / "custody.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("SECRET-WORD-123", log)
        self.assertEqual(log.count('"ask_answered"'), 2)
        self.assertEqual(self.c.post("c/GUI-Q/do/ask", {"question": "  "})[0], 400)

    def test_ask_page_keeps_ai_off(self):
        self.make_case("GUI-Q")
        page = self.c.get("c/GUI-Q/ask")[1]
        self.assertIn("AI answers are not on this page", page)
        self.assertNotIn("--ai-chat\"", page)


class BoardAndPagesTests(GuiCase):
    def test_board_has_every_row_of_run_py_board(self):
        page = self.c.get("board")[1]
        rows = coverage.build_board(self.root)
        self.assertEqual(page.count("<tr>") - 1, len(rows))
        counts = coverage.summary(rows)
        self.assertIn(", ".join(f"{coverage.LABEL[k]} {counts[k]}" for k in coverage.ORDER), page)

    def test_every_case_page_is_in_the_gui(self):
        self.make_case("GUI-P")
        home = self.c.get()[1]
        self.assertNotIn("not in the GUI yet", home)
        for rest, label in CASE_PAGES:
            status, page = self.c.get(f"c/GUI-P/{rest}")
            self.assertEqual(status, 200, rest)
            self.assertNotIn("Not in the GUI yet", page, rest)
            self.assertIn("Limits of this page", page, f"page {rest!r} has no limits box")
            self.assertIn("Honesty rules", page, rest)
            self.assertIn('aria-current="page"', page, rest)


if __name__ == "__main__":
    unittest.main()
