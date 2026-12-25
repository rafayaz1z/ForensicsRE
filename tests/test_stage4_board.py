"""Stage 4a/4b close (session 2026-12-13b task 3): the Coverage Board shows the File and disk explorer and the Disk
images add-on as Partial (only what the tests and oracles support), the saved board file matches, Timeline and the
Evidence copier stay Planned, and docs/DISK_FORMAT.md states what is read, what is never claimed and what is not
covered."""
import json
import unittest
from pathlib import Path

from forensicsre.core import coverage

ROOT = Path(__file__).resolve().parent.parent


def core_row(name):
    data = json.loads((ROOT / "forensicsre" / "data" / "core_components.json").read_text(encoding="utf-8"))
    rows = data if isinstance(data, list) else data.get("components", [])
    return next(r for r in rows if r["name"] == name)


class BoardTests(unittest.TestCase):
    def test_file_and_disk_explorer_partial(self):
        row = core_row("File and disk explorer")
        self.assertEqual(row["status"], "partial")
        for must in ("FAT12/16/32", "MBR", "GPT", "G39", "G40", "NTFS"):
            self.assertIn(must, row["note"])

    def test_timeline_and_copier_are_partial(self):
        # Timeline partial since demo build item 4 (2026-12-14, run.py timeline); the copier since copy-01 (2026-12-22).
        self.assertEqual(core_row("Timeline and search")["status"], "partial")
        self.assertEqual(core_row("Evidence copier (disk imaging)")["status"], "partial")
        self.assertIn("never tried on a real disk", core_row("Evidence copier (disk imaging)")["note"])

    def test_disk_addon_manifest(self):
        m = json.loads((ROOT / "addons" / "disk" / "addon.json").read_text(encoding="utf-8"))
        self.assertEqual((m["status"], m["version"]), ("partial", "0.9.0"))
        self.assertIn("FAT12/16/32", m["description"] + m["note"])
        self.assertIn("G40", m["note"])

    def test_board_rows(self):
        rows = {r["name"]: r for r in coverage.build_board(ROOT)}
        self.assertEqual(rows["Disk images"]["status"], "partial")
        self.assertEqual(rows["File and disk explorer"]["status"], "partial")

    def test_saved_board_file_is_current(self):
        text = (ROOT / "docs" / "COVERAGE_BOARD.md").read_text(encoding="utf-8")
        for name in ("| Disk images |", "| File and disk explorer |"):
            line = next(ln for ln in text.splitlines() if name in ln)
            self.assertIn("Partial", line)
        self.assertIn("Starter Guides v0.3.1", text)


class FormatDocTests(unittest.TestCase):
    def test_disk_format_doc(self):
        text = (ROOT / "docs" / "DISK_FORMAT.md").read_text(encoding="utf-8")
        for must in ("read only", "never", "NTFS", "ext4", "carving", "timeline", "confidence low", "G39", "G40",
                     "run.py analyze", "--addon disk", "SHA-256", "not proof"):
            with self.subTest(must=must):
                self.assertIn(must, text)


if __name__ == "__main__":
    unittest.main()
