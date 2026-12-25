"""GUI step 5 (branch gui-05): Disk explorer, Timeline, Pictures, Windows traces, Browser history. The pages show
the work files that run.py made; the timeline made through the GUI equals the one made by run.py."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import image_builders  # noqa: E402
from guitest import GuiCase, run_cli  # noqa: E402
from test_accuracy_scoring import fat_image  # noqa: E402
from test_browser_history import history  # noqa: E402
from test_registry_usb import sample  # noqa: E402


class DiskTimelineTests(GuiCase):
    def setUp(self):
        super().setUp()
        self.img = self.tmp / "f.img"
        self.img.write_bytes(fat_image())
        self.make_case("GUI-D")
        self.add_evidence("GUI-D", self.img)

    def test_disk_explorer_lists_files_and_deleted_ones(self):
        self.assertIn("No disk analysis yet", self.c.get("c/GUI-D/disk")[1])
        job, _ = self.c.job("c/GUI-D/do/analyze", {"evidence": "E001", "addon": "disk", "carve": "on"})
        self.assertEqual(job.status, "done", job.output())
        page = self.c.get("c/GUI-D/disk")[1]
        self.assertIn("/DOCS/alpha report.txt", page)
        self.assertIn("Carving (unused space)", page)
        listing = json.loads(next((self.root / "cases" / "GUI-D" / "work").glob("E001-disk-001-fat-V*.json")).read_text(encoding="utf-8"))
        deleted = sum(1 for e in listing["entries"] if e.get("deleted"))
        self.assertGreater(deleted, 0)
        self.assertIn(f"Rows 1 to {len(listing['entries'])} of {len(listing['entries'])}", page)
        page = self.c.get("c/GUI-D/disk?deleted=on")[1]
        self.assertIn(f"Rows 1 to {deleted} of {deleted}", page)
        page = self.c.get("c/GUI-D/disk?q=b.bin")[1]
        self.assertIn("Rows 1 to 1 of 1", page)

    def test_timeline_same_as_run_py_with_filters_and_csv(self):
        self.c.job("c/GUI-D/do/analyze", {"evidence": "E001", "addon": "disk"})
        self.assertEqual(self.c.post("c/GUI-D/do/timeline", {"local_offset": "5 hours"})[0], 400)
        job, _ = self.c.job("c/GUI-D/do/timeline", {"local_offset": "+05:00"})
        self.assertEqual(job.status, "done", job.output())
        gui_csv = (self.root / "cases" / "GUI-D" / "work" / "timeline-001.csv").read_bytes()
        code, out = run_cli(self.root, "timeline", "--case", "GUI-D", "--local-offset", "+05:00")
        self.assertEqual(code, 0, out)
        self.assertEqual((self.root / "cases" / "GUI-D" / "work" / "timeline-002.csv").read_bytes(), gui_csv)
        events = len(gui_csv.decode("utf-8-sig").splitlines()) - 1
        page = self.c.get("c/GUI-D/timeline?w=timeline-001.csv")[1]
        self.assertIn(f"{events} of {events} events", page)
        page = self.c.get("c/GUI-D/timeline?w=timeline-001.csv&q=alpha")[1]
        self.assertNotIn(f"{events} of {events} events", page)
        self.assertEqual(self.c.get_bytes("c/GUI-D/file/work/timeline-001.csv")[2], gui_csv)


class TraceTests(GuiCase):
    def setUp(self):
        super().setUp()
        self.make_case("GUI-T")

    def _add_and_analyze(self, name, blob, addon=None):
        p = self.tmp / name
        p.write_bytes(blob)
        self.add_evidence("GUI-T", p)
        eid = json.loads((self.root / "cases" / "GUI-T" / "evidence.json").read_text(encoding="utf-8"))[-1]["id"]
        job, page = self.c.job("c/GUI-T/do/analyze", {"evidence": eid, **({"addon": addon} if addon else {})})
        self.assertEqual(job.status, "done", job.output())
        return page

    def test_picture_page(self):
        self._add_and_analyze("p.jpg", image_builders.jpeg())
        page = self.c.get("c/GUI-T/pictures")[1]
        self.assertIn("Indicators, AI-image estimate", page)
        self.assertIn("not a probability", page)

    def test_windows_traces_page(self):
        self._add_and_analyze("SYSTEM", sample(), "windows_activity")
        page = self.c.get("c/GUI-T/windows")[1]
        self.assertIn("LabStick Falcon USB Device", page)
        self.assertIn("USB storage history", page)

    def test_browser_page(self):
        self._add_and_analyze("History", history(), "web_activity")
        page = self.c.get("c/GUI-T/browser")[1]
        self.assertIn("https://example.com/", page)
        self.assertIn("lab stick", page)

    def test_empty_pages_say_so(self):
        for p in ("pictures", "windows", "browser", "timeline", "disk"):
            status, page = self.c.get(f"c/GUI-T/{p}")
            self.assertEqual(status, 200, p)
            self.assertIn("Limits of this page", page)


if __name__ == "__main__":
    unittest.main()
