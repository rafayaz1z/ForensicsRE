"""Coverage Board: the live USB and the read-only guard are built, so they are Partial, not Planned (branch
board-status, 2026-12-17). The notes say what was tested where, and never more than docs/REAL_BOOT_TEST.md records."""
import json
import unittest
from pathlib import Path

from forensicsre.core import coverage

ROOT = Path(__file__).resolve().parent.parent
NAMES = ("Evidence protection (read-only guard)", "Live USB builder")


class LiveUsbBoardTests(unittest.TestCase):
    def setUp(self):
        self.rows = {r["name"]: r for r in coverage.build_board(ROOT)}

    def test_both_are_partial(self):
        for name in NAMES:
            with self.subTest(name=name):
                self.assertEqual(self.rows[name]["status"], "partial")
                self.assertEqual(self.rows[name]["where"], "Stage 8")

    def test_notes_name_the_tests_and_the_open_items(self):
        for name in NAMES:
            for must in ("QEMU", "840r G4", "820 G3", "docs/GAPS.md", "G50"):
                with self.subTest(name=name, must=must):
                    self.assertIn(must, self.rows[name]["note"])

    def test_notes_do_not_claim_the_current_iso_on_the_820_g3(self):
        # docs/REAL_BOOT_TEST.md section 9: partly PASS with ISO 066132b; the current ISO was not run there.
        for name in NAMES:
            with self.subTest(name=name):
                self.assertIn("820 G3 only partly, with an older ISO", self.rows[name]["note"])

    def test_guard_note_says_software_only(self):
        self.assertIn("not a hardware write blocker", self.rows[NAMES[0]]["note"])

    def test_text_board_shows_partial(self):
        lines = coverage.render_text(list(self.rows.values())).splitlines()
        for name in NAMES:
            with self.subTest(name=name):
                self.assertIn(" Partial ", next(ln for ln in lines if name in ln))

    def test_saved_board_file_equals_the_data(self):
        saved = (ROOT / "docs" / "COVERAGE_BOARD.md").read_text(encoding="utf-8")
        self.assertEqual(saved.strip(), coverage.render_markdown(coverage.build_board(ROOT)).strip())


if __name__ == "__main__":
    unittest.main()
