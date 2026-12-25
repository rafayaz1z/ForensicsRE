"""Stage 3 task 4 (session b) and checkpoint 3k (session c): the Coverage Board and the manifests say what the evidence
supports, no more; docs/REPORT_FORMAT.md explains every honesty rule the code uses.
3k: the chat helper has the local web page (run.py serve) and the optional AI wording (run.py ask --ai); the AI
Connector add-on is partial (built, tested only against a fake local server, model name still to fill in); Report
Styles stays planned."""
import io
import json
import re
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def components():
    data = json.loads((ROOT / "forensicsre" / "data" / "core_components.json").read_text(encoding="utf-8"))
    return {c["name"]: c for c in data}


class BoardTests(unittest.TestCase):
    def test_report_maker_is_partial_with_its_limits(self):
        c = components()["Report maker"]
        self.assertEqual(c["status"], "partial")
        for word in ("run.py report", "HTML", "PDF", "honesty", "--share", "G29", "run.py serve"):
            self.assertIn(word, c["note"])

    def test_chat_helper_is_partial_with_web_page_and_optional_ai(self):
        c = components()["Chat helper"]
        self.assertEqual(c["status"], "partial")
        for word in ("run.py ask", "run.py serve", "--ai", "off by default", "G34", "G36", "G37"):
            self.assertIn(word, c["note"])
        self.assertNotIn("no web page", c["note"])

    def test_coverage_board_note_names_the_web_page(self):
        self.assertIn("run.py serve", components()["Coverage Board"]["note"])

    def test_ai_connector_is_partial_and_says_how_little_was_tested(self):
        m = json.loads((ROOT / "addons" / "ai_connector" / "addon.json").read_text(encoding="utf-8"))
        self.assertEqual(m["status"], "partial")
        for word in ("run.py ask --ai", "fake", "model name", "G37", "off by default"):
            self.assertIn(word, m["note"])

    def test_not_overstated(self):
        complete = {n for n, c in components().items() if c["status"] == "complete"}
        self.assertEqual(complete, {"Fingerprints (hashing)", "Chain of custody log"})
        m = json.loads((ROOT / "addons" / "report_styles" / "addon.json").read_text(encoding="utf-8"))
        self.assertEqual(m["status"], "planned")
        self.assertIn("note", m)

    def test_board_markdown_matches_the_data(self):
        from forensicsre import cli
        out = io.StringIO()
        with redirect_stdout(out):
            cli.main(["board"])
        self.assertRegex(out.getvalue(), r"Report maker\s+Partial")
        self.assertRegex(out.getvalue(), r"Chat helper\s+Partial")
        board = (ROOT / "docs" / "COVERAGE_BOARD.md").read_text(encoding="utf-8")
        line = next(l for l in board.split("\n") if "Report maker" in l)
        self.assertIn("partial", line.lower())
        line = next(l for l in board.split("\n") if "Chat helper" in l)
        self.assertIn("partial", line.lower())
        line = next(l for l in board.split("\n") if "AI Connector" in l)
        self.assertIn("partial", line.lower())


class ReportFormatDocTests(unittest.TestCase):
    def test_every_honesty_rule_is_explained(self):
        doc = (ROOT / "docs" / "REPORT_FORMAT.md").read_text(encoding="utf-8")
        code = (ROOT / "forensicsre" / "report" / "honesty.py").read_text(encoding="utf-8")
        rules = sorted(set(re.findall(r'bad\("([A-Z][0-9]+)"', code)))
        self.assertIn("R10", rules)
        for rule in rules:
            self.assertRegex(doc, rf"\*\*{rule}\*\*", rule)
        for word in ("Not checked", "Limits", "Warnings", "[U+XXXX]", "--share", "report_created", "report_refused"):
            self.assertIn(word, doc)


if __name__ == "__main__":
    unittest.main()
