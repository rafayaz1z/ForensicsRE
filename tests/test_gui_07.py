"""GUI step 7 (branch gui-07): the demo runs gui-1 to gui-7 (lab/demo_gui.py). Every row of the runbook's scenarios
must map to a GUI step (a form or a page); only the PowerShell row that shows a saved text file is skipped."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lab"))
sys.path.insert(0, str(ROOT / "tests"))

import demo_gui  # noqa: E402
import demo_run as dr  # noqa: E402


class MappingTests(unittest.TestCase):
    def test_every_row_has_a_gui_step(self):
        for name, n in demo_gui.SCENARIO.items():
            rows = demo_gui.rows_for(n, "GUIX-1", Path("x.img"))
            self.assertTrue(rows, name)
            for argv, _ in rows:
                if dr.PHOTO in argv:
                    continue
                kind, *rest = demo_gui.to_gui(argv, "GUIX-1")
                if kind == "skip":
                    self.assertEqual(argv[0], "powershell", (name, argv, rest))
                else:
                    self.assertIn(kind, ("job", "page"), (name, argv))

    def test_forms_carry_the_options(self):
        kind, url, f = demo_gui.to_gui(["analyze", "--case", "C1", "--evidence", "E001", "--addon", "disk", "--carve",
                                        "--max-read-mib", "8192", "--max-seconds", "1800", "--ntfs-records", "100000"], "C1")
        self.assertEqual((kind, url), ("job", "c/C1/do/analyze"))
        self.assertEqual(f, {"evidence": "E001", "addon": "disk", "carve": "on", "max_read_mib": "8192",
                             "max_seconds": "1800", "ntfs_records": "100000"})
        kind, url, f = demo_gui.to_gui(["evidence", "add", "cases/C1/work/E001-x-001-unpacked.bin", "--case", "C1"], "C1")
        self.assertEqual(f["work"], "E001-x-001-unpacked.bin")
        self.assertEqual(demo_gui.to_gui(["finding", "list", "--case", "C1", "--min-severity", "low"], "C1"),
                         ("page", "c/C1/findings?min_severity=low"))

    def test_demo_run_offers_gui_runs(self):
        text = (ROOT / "lab" / "demo_run.py").read_text(encoding="utf-8")
        self.assertIn('f"gui-{i}" for i in range(1, 8)', text)


if __name__ == "__main__":
    unittest.main()
