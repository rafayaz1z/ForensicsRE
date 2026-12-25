"""Where GUI v2 and the Windows traces meet (branch join-03): run.py timeline also reads windows_activity, so GUI v2 must
make, offer and describe the timeline for it too. The Recycle Bin record is built here, not taken from a computer."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui2test import V2Case, run_cli  # noqa: E402
from hive_builder import filetime  # noqa: E402

from forensicsre.web.v2.source import ADDON_LINES  # noqa: E402


class WindowsTimeline(V2Case):
    def setUp(self):
        super().setUp()
        name = "C:\\Users\\x\\plan.txt\0"
        rec = self.tmp / "$IABCDEF.txt"
        rec.write_bytes(struct.pack("<QQQI", 2, 5, filetime(1_790_000_000), len(name)) + name.encode("utf-16-le"))
        run_cli(self.root, "init", "--case-id", "WT-1", "--examiner", "T", "--authorized")
        run_cli(self.root, "evidence", "add", str(rec), "--case", "WT-1")

    def start(self, **more):
        status, where = self.v2_post("c/WT-1/analyses/start", {"pick": "E001:windows_activity", "timeline_choice": "1", **more})
        self.assertEqual(status, 303, where)
        b = self.c.gui.v2_batches[where.rsplit("batch=", 1)[-1]]
        self.assertTrue(b.wait(300))
        self.assertEqual(b.status, "done")
        return [s[1][0] for s in b.steps]

    def test_timeline_is_made_after_a_windows_analysis(self):
        self.assertEqual(self.start(timeline="on"), ["analyze", "timeline"])
        rows = next((self.root / "cases/WT-1/work").rglob("timeline-*.csv")).read_text(encoding="utf-8")
        self.assertIn("put into Recycle Bin", rows)
        self.assertFalse(self.v2_json("c/WT-1/api/timeline")[1]["due"])

    def test_timeline_is_offered_after_a_windows_analysis(self):
        self.assertIn("Windows Activity", self.v2_json("c/WT-1/api/timeline")[1]["reason"])
        self.assertEqual(self.start(), ["analyze"])
        d = self.v2_json("c/WT-1/api/timeline")[1]
        self.assertTrue(d["due"], d)
        self.assertIn("Windows Activity", d["reason"])
        self.assertIn("Make timeline now", self.v2("c/WT-1/home")[1])

    def test_words_on_choose_analyses(self):
        self.assertIn("disk, pictures or Windows Activity analysis is ticked", self.v2("c/WT-1/analyses")[1])
        does, not_checked = ADDON_LINES["windows_activity"][1:]
        for word in ("jump lists", "ShimCache", "AmCache", "shellbags", "log files"):
            self.assertIn(word, does)
        self.assertNotIn("log files", not_checked)


if __name__ == "__main__":
    unittest.main()
