"""Stage 2 close (session d task 4): the Coverage Board shows the Pictures add-on as Partial, the saved board file
(docs/COVERAGE_BOARD.md) matches, the core note of the Evidence identifier names the picture readers, and the plain
format document docs/PICTURES_FORMAT.md exists and states the limits that matter."""
import json
import unittest
from pathlib import Path

from forensicsre.core import coverage

ROOT = Path(__file__).resolve().parent.parent


class BoardTests(unittest.TestCase):
    def test_pictures_partial_on_the_board(self):
        row = next(r for r in coverage.build_board(ROOT) if r["name"] == "Pictures")
        self.assertEqual(row["status"], "partial")

    def test_saved_board_file_is_current(self):
        text = (ROOT / "docs" / "COVERAGE_BOARD.md").read_text(encoding="utf-8")
        line = next(ln for ln in text.splitlines() if "| Pictures |" in ln)
        self.assertIn("Partial", line)

    def test_evidence_identifier_note_names_the_picture_readers(self):
        data = json.loads((ROOT / "forensicsre" / "data" / "core_components.json").read_text(encoding="utf-8"))
        rows = data if isinstance(data, list) else data.get("components", [])
        row = next(r for r in rows if r["name"] == "Evidence identifier")
        self.assertIn("picture", row["note"].lower())
        self.assertIn("G38", row["note"])


class FormatDocTests(unittest.TestCase):
    def test_pictures_format_doc(self):
        text = (ROOT / "docs" / "PICTURES_FORMAT.md").read_text(encoding="utf-8")
        for must in ("not proof", "a missing indicator does not mean", "pixels", "G38", "run.py analyze",
                     "--addon pictures", "attention"):
            with self.subTest(must=must):
                self.assertIn(must, text.lower() if must.islower() else text)


if __name__ == "__main__":
    unittest.main()
