"""GUI v2 step 16 (branch gui2-16): finding details as structure. A finding's detail text keeps its plain explanation
at the top; the items it lists (indented lines) become table rows (when, item, the values compared, why), "Field:
value" lines become a field table, and every row that names a file or an MFT record links to it in the tree.
core/detail_items.parse is plain text in, structure out; one test per add-on on real findings of that add-on."""
import json
import sys
import unittest
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fat_builders as F  # noqa: E402
import image_builders as I  # noqa: E402
import ntfs_builders as N  # noqa: E402
import test_browser_history as H  # noqa: E402
import test_gui_08 as G8  # noqa: E402
import test_registry_usb as U  # noqa: E402
import test_vuln_check as V  # noqa: E402
from builders import build_pe  # noqa: E402
from gui2test import V2Case, run_cli  # noqa: E402
from forensicsre.core import detail_items as D  # noqa: E402


def fat_image():
    b = F.sample("16")
    b.add_file("/ODD.TXT", b"odd file\n", times={"created": (2023, 6, 1, 10, 0, 0), "modified": (2022, 1, 1, 10, 0, 0)})
    return b.build()


INPUTS = [("fat.img", fat_image, ["disk", "anti_cover_up"]), ("ntfs.img", lambda: N.sample().build(), ["disk", "anti_cover_up"]),
          ("tool.exe", lambda: build_pe(imports=[("ws2_32.dll", ["connect", "send"]), ("kernel32.dll", ["CreateFileA"])]),
           ["programs_malware"]),
          ("scan.xml", lambda: V.SAMPLE, ["vulnerability_check"]), ("SYSTEM", U.sample, ["windows_activity"]),
          ("History", H.history, ["web_activity"]), ("net.pcap", G8.recording, ["network"]),
          ("photo.jpg", lambda: I.jpeg(exif=I.tiff(**I.EXIF_FULL, thumbnail=I.jpeg(16, 12, comment=None))), ["pictures"])]


class Parse(unittest.TestCase):
    def test_plain_text_has_no_structure(self):
        self.assertIsNone(D.parse("Only one sentence.\nAnd another."))

    def test_time_comparison_is_split(self):
        s = D.parse('Each line states what the time fields show.\n  "/A.TXT" (deleted): modified 2022-01-01 10:00:00 '
                    'is before created 2023-06-01 10:00:00\nA wrong clock can cause this.')
        self.assertEqual(s["intro"], ["Each line states what the time fields show."])
        self.assertEqual(s["outro"], ["A wrong clock can cause this."])
        r = s["items"][0]
        self.assertEqual((r["path"], r["deleted"]), ("/A.TXT", True))
        self.assertEqual(r["values"], ["modified 2022-01-01 10:00:00", "created 2023-06-01 10:00:00"])
        self.assertEqual(r["why"], "modified is before created")

    def test_more_items_than_shown_are_counted_not_invented(self):
        s = D.parse("Intro.\n  \"/a\": x\n  ... 7 more in the work file")
        self.assertEqual(len(s["items"]), 1)
        self.assertEqual(s["more"], "... 7 more in the work file")


class PerAddon(V2Case):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()

    def setUp(self):
        super().setUp()
        run_cli(self.root, "init", "--case-id", "ST-1", "--examiner", "T", "--authorized")
        n = 0
        for name, make, addons in INPUTS:
            p = self.tmp / name
            p.write_bytes(make())
            run_cli(self.root, "evidence", "add", str(p), "--case", "ST-1")
            n += 1
            for a in addons:
                code, out = run_cli(self.root, "analyze", "--case", "ST-1", "--evidence", f"E{n:03d}", "--addon", a)
                self.assertEqual(code, 0, out)
        self.assertEqual(run_cli(self.root, "timeline", "--case", "ST-1")[0], 0)
        self.found = [json.loads(x) for x in (self.root / "cases/ST-1/findings.jsonl").read_text(encoding="utf-8").splitlines()]

    def fid(self, source, words):
        return next(f["id"] for f in self.found if f["source"] == source and words in f["title"])

    def struct(self, fid):
        status, d = self.v2_json(f"c/ST-1/api/detail?row={quote('f:' + fid)}&tab=finding")
        self.assertEqual(status, 200, d)
        self.assertIn("structure", d, fid)
        return d["structure"]

    def linked(self, row):
        self.assertTrue(row.get("href"), row)
        status, d = self.v2_json(f"c/ST-1/api/detail?row={quote(row['row'])}&tab=meta")
        self.assertEqual(status, 200, d)
        return d

    def test_disk(self):
        s = self.struct(self.fid("disk", "Unusual time stamps"))
        self.assertTrue(s["intro"][0].startswith("Each line states what the time fields show."))
        r = s["items"][0]
        self.assertEqual(r["path"], "/ODD.TXT")
        self.assertEqual(r["values"], ["modified 2022-01-01 10:00:00", "created 2023-06-01 10:00:00"])
        self.assertEqual(r["why"], "modified is before created")
        self.assertEqual(self.linked(r)["title"], "/ODD.TXT")
        s = self.struct(self.fid("disk", "times disagree"))
        r = s["items"][0]
        self.assertEqual((r["record"], r["name"]), (4, "stomped.exe"))
        self.assertIn("$STANDARD_INFORMATION created 2015-01-01 00:00:00.0000000 UTC", r["values"])
        self.assertTrue(r["why"].startswith("$STANDARD_INFORMATION created is earlier than $FILE_NAME created"))
        self.assertIn("stomped.exe", self.linked(r)["title"])
        s = self.struct(self.fid("disk", "Deleted directory entries"))
        self.assertEqual(s["items"][0]["path"], "/DOCS/secret plan.txt")
        self.assertTrue(s["items"][0]["deleted"])
        self.assertTrue(s["items"][0]["href"])

    def test_anti_cover_up(self):
        s = self.struct(self.fid("anti_cover_up", "NTFS dates that disagree"))
        r = s["items"][0]
        self.assertEqual((r["where"], r["name"]), ("the whole image", "stomped.exe"))
        self.assertTrue(r["values"])
        self.assertIn("stomped.exe", self.linked(r)["title"])
        self.assertTrue(s["outro"][0].startswith("Ordinary causes:"))

    def test_programs_malware(self):
        s = self.struct(self.fid("programs_malware", "Program summary"))
        self.assertIn("Can make network connections [info]", [r["text"] for r in s["items"]])

    def test_vulnerability_check(self):
        s = self.struct(self.fid("vulnerability_check", "Nmap scan read"))
        r = s["items"][0]
        self.assertEqual(r["item"], "22/tcp open")
        self.assertEqual(r["detail"], "ssh, OpenSSH 10.2p1 Ubuntu 2, protocol 2.0")

    def test_windows_activity(self):
        s = self.struct(self.fid("windows_activity", "LabStick"))
        fields = dict(s["fields"])
        self.assertEqual(fields["Serial number"], "AA00112233445566 (from the device)")
        self.assertEqual(fields["Last connected"], "2026-12-17 10:14:20 UTC")

    def test_web_activity(self):
        s = self.struct(self.fid("web_activity", "Browser history read"))
        r = s["items"][0]
        self.assertEqual(r["when"], "2026-12-17 10:13:20 UTC")
        self.assertTrue(r["detail"].startswith("https://example.com/"))

    def test_network(self):
        s = self.struct(self.fid("network", "DNS names"))
        self.assertEqual(s["items"][0]["when"], "2025-12-22 10:05:03.000000 UTC")
        self.assertIn("files.test (A)", s["items"][0]["detail"])

    def test_pictures(self):
        s = self.struct(self.fid("pictures", "Indicators extracted"))
        self.assertEqual([r["item"] for r in s["items"]], ["sha256", "md5"])

    def test_timeline(self):
        s = self.struct(self.fid("timeline", "Timeline"))
        r = s["items"][0]                                       # the first of the 40 lines the finding shows
        self.assertEqual(r["when"], "2015-01-01 00:00:00")
        self.assertIn(r["values"][0], ("created", "modified", "accessed", "mft_modified"))
        self.assertEqual((r["item"], r["detail"]), ("<record 5>/stomped.exe", "NTFS $STANDARD_INFORMATION, UTC, E002"))
        self.assertIn("stomped.exe", self.linked(r)["title"])

    def test_script_draws_the_tables(self):
        js = self.v2("static/app.js")[1]
        self.assertIn("function structureView(", js)


if __name__ == "__main__":
    unittest.main()
