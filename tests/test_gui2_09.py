"""GUI v2 step 9 (branch gui2-09): the categories of the tree. Every add-on's findings land in their own category
(and, where they fit, in more than one: a disk finding about changed times is also a cover-up sign); anti_cover_up
findings are under "Cover-up signs", never under "Windows traces"; nothing is lost: findings no category fits are
under "Other findings". Programs, Deleted and carved, and Vulnerabilities list their findings in a child node."""
import json
import sys
import unittest
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui2test import V2Case, demo_image, run_cli  # noqa: E402
from forensicsre.web.v2 import workbench as wb  # noqa: E402

# (source, tags, title) as the add-ons write them -> the categories expected
CASES = [
    ("anti_cover_up", ["anti-cover-up"], "Anti-cover-up checks of this disk image: 2 signs", {"coverup"}),
    ("anti_cover_up", ["changed-dates", "timestamps"], "NTFS dates that disagree: 21 records", {"coverup"}),
    ("anti_cover_up", ["hidden-data", "name-mismatch"], "Files whose content does not fit their name: 3", {"coverup"}),
    ("disk", ["summary", "disk_image", "disk", "attention:low"], "Disk image summary: MBR, 2 partitions", {"disk"}),
    ("disk", ["disk", "fat", "fat_deleted", "deleted_files"], "Deleted directory entries: 12", {"disk", "deleted"}),
    ("disk", ["disk", "carving", "carved_files"], "Possible files found by carving: 6", {"disk", "deleted"}),
    ("disk", ["disk", "fat", "fat_time_anomaly", "timestamps"], "Unusual time stamps: 42 entries", {"disk", "coverup"}),
    ("disk", ["disk", "ntfs", "ntfs_si_fn_times", "timestamps"], "$STANDARD_INFORMATION and $FILE_NAME times disagree",
     {"disk", "coverup"}),
    ("disk", ["disk", "exfiltration", "possible_exfiltration"], "Possible exfiltration traces: 5 archives in a staging place",
     {"disk"}),
    ("programs_malware", ["summary", "pe", "attention:none found"], "Program summary: a 32-bit Windows program", {"programs"}),
    ("programs_malware", ["archive", "zip"], "ZIP archive: 3 files", {"archives"}),
    ("programs_malware", ["capability", "win.net.connect"], "Can connect to another computer", {"programs"}),
    ("code_viewer", ["code-listing", "machine-code"], "Machine code listing: 1 functions", {"programs"}),
    ("pictures", ["summary", "picture", "jpeg"], "Picture summary: JPEG", {"pictures"}),
    ("windows_activity", ["usb-storage", "registry"], "USB storage devices: 2", {"windows"}),
    ("windows_activity", ["log-cleared", "event:1102"], "Event log cleared", {"windows", "coverup"}),
    ("web_activity", ["browser-history"], "Browser history: 40 visits", {"web"}),
    ("network", ["network", "dns"], "DNS names asked: 12", {"network"}),
    ("vulnerability_check", ["cve-list", "version-match"], "CVE ids listed for 1 service", {"vulns"}),
    ("vulnerability_check", ["scan-run"], "Scan of 1 address", {"vulns"}),
    ("manual", [], "Examiner note", {"notes"}),
    ("timeline", ["timeline"], "Timeline: 5 times", {"other"}),
    ("accuracy_scoring", ["accuracy_scoring", "lab_comparison"], "Planted versus found", {"other"}),
]


class Mapping(unittest.TestCase):
    def test_every_addon_lands_in_its_category(self):
        for source, tags, title, want in CASES:
            with self.subTest(source=source, title=title):
                got = set(wb.categories({"source": source, "tags": tags, "title": title}))
                self.assertEqual(got, want)
                self.assertNotIn("windows", got) if source == "anti_cover_up" else None

    def test_every_runnable_addon_has_a_home(self):
        from forensicsre.web.gui_case import RUNNABLE
        for a in RUNNABLE:
            self.assertIn(a, wb.HOME, a)


class InTheTree(V2Case):
    def setUp(self):
        super().setUp()
        img = self.tmp / "laptop.001"
        img.write_bytes(demo_image())
        run_cli(self.root, "init", "--case-id", "CAT-1", "--examiner", "T", "--authorized")
        run_cli(self.root, "evidence", "add", str(img), "--case", "CAT-1")
        for addon, more in (("disk", ["--carve"]), ("anti_cover_up", [])):
            code, out = run_cli(self.root, "analyze", "--case", "CAT-1", "--evidence", "E001", "--addon", addon, *more)
            self.assertEqual(code, 0, out)
        run_cli(self.root, "finding", "add", "--case", "CAT-1", "--title", "Examiner note", "--evidence", "E001")
        self.found = [json.loads(x) for x in (self.root / "cases/CAT-1/findings.jsonl").read_text(encoding="utf-8").splitlines()]

    def view(self, node):
        status, d = self.v2_json(f"c/CAT-1/api/view?node={quote(node)}&size=1000")
        self.assertEqual(status, 200, d)
        return d

    def test_anti_cover_up_under_cover_up_signs_and_nothing_lost(self):
        acu = [f["id"] for f in self.found if f["source"] == "anti_cover_up"]
        self.assertTrue(acu)
        tree = {n["id"]: n for n in self.v2_json("c/CAT-1/api/tree")[1]["nodes"]}
        self.assertEqual(tree["cat:coverup"]["label"], "Cover-up signs")
        cover = {r["id"] for r in self.view("cat:coverup")["rows"]}
        self.assertTrue(set(acu) <= cover)
        self.assertEqual(tree["cat:coverup"]["count"], len(cover))
        self.assertFalse({r["id"] for r in self.view("cat:windows")["rows"]} & set(acu))
        disk = {r["id"] for r in self.view("cat:disk")["rows"]}
        self.assertEqual(disk, {f["id"] for f in self.found if f["source"] == "disk"})
        seen = set()
        for n in tree.values():
            if n["id"].startswith("cat:"):
                c = n["id"][4:]
                node = f"catf:{c}" if c in wb.SPECIAL else n["id"]
                seen |= {r["id"] for r in self.view(node)["rows"] if "id" in r}
        self.assertEqual(seen, {f["id"] for f in self.found})          # every finding is in some category
        self.assertIn("cat:notes", tree)

    def test_special_categories_list_their_findings_below(self):
        kids = self.v2_json(f"c/CAT-1/api/tree?node={quote('cat:deleted')}")[1]["nodes"]
        self.assertEqual([k["id"] for k in kids], ["catf:deleted"])
        rows = self.view("catf:deleted")["rows"]
        self.assertTrue(rows and all(set(wb.categories(next(f for f in self.found if f["id"] == r["id"]))) & {"deleted"}
                                     for r in rows))
        self.assertEqual(kids[0]["count"], len(rows))
        self.assertEqual(self.v2_json("c/CAT-1/api/view?node=catf:nope")[0], 400)


if __name__ == "__main__":
    unittest.main()
