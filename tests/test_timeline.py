"""Demo build item 4 (docs/DEMO_PLAN.md): `run.py timeline --case ID`, one sorted list of every time the disk and
picture work files hold, each line with where the time comes from and the findings that name the item.

Rules (never a guess):
  * times are copied from the work files as written by the readers; nothing is re-read from the evidence;
  * every line says its source (FAT folder entry, NTFS $STANDARD_INFORMATION or $FILE_NAME, ext inode, EXIF tag,
    PNG tIME), its zone (UTC, a stored offset, or "local, no zone stored") and its precision (FAT access: day);
  * local times without a zone are sorted by their stored value unless the examiner gives --local-offset, which is
    recorded in custody and stated in the finding;
  * the work files used must match the SHA-256 in their analysis_finished custody entry, else nothing is built;
  * outputs: work/timeline-NNN.csv, work/timeline-NNN.json, one finding (tag timeline) and custody timeline_built.
"""
import contextlib
import csv
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import ext4_builders as E  # noqa: E402
import fat_builders as F  # noqa: E402
import image_builders as I  # noqa: E402
import ntfs_builders as N  # noqa: E402
from forensicsre import cli  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def ntfs_image():
    b = N.NtfsImage()
    b.add(".", is_dir=True, number=5, parent=5)
    b.add("kept.txt", data=b"k", si=N.T(2024, 3, 1, 10, 0, 0), fn=N.T(2024, 3, 1, 10, 0, 0), number=6)
    b.add("gone.txt", data=b"g", si=N.T(2024, 4, 1, 9, 0, 0), fn=N.T(2024, 4, 1, 9, 0, 0), number=7, in_use=False)
    return b.build()


def run_cli(base, *argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(["--root", str(base), *argv])
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue() + err.getvalue()


class TimelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = Path(tempfile.mkdtemp())
        shutil.copytree(ROOT / "addons", cls.base / "addons")
        cls.case = cases.new_case(cls.base)
        cases.add_evidence(cls.case, "usb.img", F.sample().build())
        cases.add_evidence(cls.case, "ntfs.img", ntfs_image())
        cases.add_evidence(cls.case, "ext.img", E.sample().build())
        cases.add_evidence(cls.case, "photo.jpg", I.jpeg(exif=I.tiff(
            ifd0=[(0x0132, 2, "2026:12:02 08:00:00")],
            exif=[(0x9003, 2, "2026:12:01 09:59:58"), (0x9011, 2, "+05:00")])))
        cases.add_evidence(cls.case, "shot.png", I.png(time=(2026, 12, 3, 4, 5, 6)))
        for e, a in (("E001", "disk"), ("E002", "disk"), ("E003", "disk"), ("E004", "pictures"),
                     ("E005", "pictures")):
            assert cls.cli("analyze", "--case", "T3B", "--evidence", e, "--addon", a)[0] == 0
        cls.code, cls.out = cls.cli("timeline", "--case", "T3B")
        cls.work = cls.case.dir / "work"
        cls.rows = []
        if (cls.work / "timeline-001.csv").is_file():      # missing before the command exists (tests first)
            with open(cls.work / "timeline-001.csv", encoding="utf-8", newline="") as fh:
                cls.rows = list(csv.DictReader(fh))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.base, ignore_errors=True)

    @classmethod
    def cli(cls, *argv):
        return run_cli(cls.base, *argv)

    def find(self, **kw):
        return [r for r in self.rows if all(r[k] == v for k, v in kw.items())]

    def test_runs_and_prints(self):
        self.assertEqual(self.code, 0, self.out)
        self.assertIn("timeline-001.csv", self.out)
        self.assertEqual(list(self.rows[0]), ["sort_time", "time", "zone", "precision", "event", "item", "deleted",
                                              "source", "evidence", "volume", "findings", "work_file"])

    def test_fat_times_are_local_and_access_is_a_day(self):
        r = self.find(evidence="E001", item="/DOCS/Quarterly report final.docx", event="modified")
        self.assertEqual(len(r), 1)
        self.assertEqual((r[0]["time"], r[0]["source"]), ("2022-02-03 02:02:02", "FAT folder entry"))
        self.assertEqual(r[0]["zone"], "local, no zone stored")
        acc = self.find(evidence="E001", item="/DOCS/Quarterly report final.docx", event="accessed")
        self.assertTrue(all(a["precision"] == "day" for a in acc))
        self.assertTrue(self.find(evidence="E001", deleted="yes"))

    def test_ntfs_both_attributes_utc_and_deleted(self):
        si = self.find(evidence="E002", item="/gone.txt", source="NTFS $STANDARD_INFORMATION", event="created")
        fn = self.find(evidence="E002", item="/gone.txt", source="NTFS $FILE_NAME", event="created")
        self.assertEqual(len(si), 1)
        self.assertEqual(len(fn), 1)
        self.assertTrue(si[0]["time"].startswith("2024-04-01 09:00:00.1234567"))
        self.assertEqual((si[0]["zone"], si[0]["deleted"]), ("UTC", "yes"))
        self.assertTrue(self.find(evidence="E002", item="/kept.txt", event="mft_modified"))

    def test_ext_times_with_nanoseconds(self):
        r = self.find(evidence="E003", item="/docs/hello.txt", event="modified")
        self.assertEqual(len(r), 1)
        self.assertEqual((r[0]["source"], r[0]["zone"]), ("ext inode", "UTC"))
        self.assertRegex(r[0]["time"], r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{9}$")

    def test_picture_times_with_offset_and_png(self):
        orig = self.find(evidence="E004", event="EXIF DateTimeOriginal")
        self.assertEqual(len(orig), 1)
        self.assertEqual((orig[0]["time"], orig[0]["zone"]), ("2026-12-01 09:59:58", "'+05:00"))    # a cell never begins with + (G61)
        self.assertEqual(orig[0]["sort_time"], "2026-12-01 04:59:58")       # converted with the stored offset
        dt = self.find(evidence="E004", event="EXIF DateTime")
        self.assertEqual(dt[0]["zone"], "local, no zone stored")
        png = self.find(evidence="E005", event="PNG tIME")
        self.assertEqual((png[0]["time"], png[0]["zone"]), ("2026-12-03 04:05:06", "UTC"))
        self.assertEqual(orig[0]["item"], "photo.jpg")

    def test_sorted_by_sort_time(self):
        keys = [r["sort_time"] for r in self.rows]
        self.assertEqual(keys, sorted(keys))

    def test_findings_named_on_lines(self):
        fid = next(f.id for f in self.case.findings.read()[0] if "ntfs_deleted" in f.tags)
        r = self.find(evidence="E002", item="/gone.txt", source="NTFS $STANDARD_INFORMATION", event="created")
        self.assertIn(fid, r[0]["findings"].split())

    def test_findings_name_the_whole_path(self):
        # found by the timeline oracle run (2026-12-14): "/Docs" took the findings that name "/Docs/archive.zip"
        import re
        details = {f.id: f.detail for f in self.case.findings.read()[0]}
        folder = self.find(evidence="E001", item="/DOCS", event="modified")
        self.assertEqual(len(folder), 1)
        for r in self.rows:
            for fid in r["findings"].split():
                with self.subTest(item=r["item"], finding=fid):
                    self.assertRegex(details[fid], rf"(?:^|[\s(\['\"]){re.escape(r['item'])}(?:$|[\s:,;)\]'\"])")

    def test_custody_finding_and_report(self):
        e = [x for x in self.case.custody.entries() if x["action"] == "timeline_built"]
        self.assertEqual(len(e), 1)
        d = e[0]["detail"]
        self.assertEqual(d["events"], len(self.rows))
        self.assertEqual(set(d["inputs"]), {"E001-disk-001.json", "E001-disk-001-fat-V1.json", "E002-disk-001.json",
                                            "E002-disk-001-ntfs-V1.json", "E003-disk-001.json",
                                            "E003-disk-001-ext4-V1.json", "E004-pictures-001.json",
                                            "E005-pictures-001.json"})
        self.assertEqual(set(d["outputs"]), {"timeline-001.csv", "timeline-001.json"})
        self.assertIsNone(d["local_offset"])
        f = next(f for f in self.case.findings.read()[0] if "timeline" in f.tags)
        self.assertEqual(f.severity, "info")
        self.assertIn("local, no zone stored", f.detail)
        self.assertTrue(f.not_checked)
        meta = json.loads((self.work / "timeline-001.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["events"], len(self.rows))
        self.assertIn("FAT folder entry", meta["sources"])
        code, out = self.cli("report", "--case", "T3B", "--format", "html")
        self.assertEqual(code, 0, out)

    def test_local_offset_option(self):
        code, out = self.cli("timeline", "--case", "T3B", "--local-offset", "+05:00")
        self.assertEqual(code, 0, out)
        with open(self.work / "timeline-002.csv", encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        r = next(x for x in rows if x["evidence"] == "E001" and x["event"] == "modified"
                 and x["item"] == "/DOCS/Quarterly report final.docx")
        self.assertEqual((r["time"], r["sort_time"]), ("2022-02-03 02:02:02", "2022-02-02 21:02:02"))
        self.assertEqual(r["zone"], "local, no zone stored (sorted as +05:00, examiner)")
        d = [x for x in self.case.custody.entries() if x["action"] == "timeline_built"][-1]["detail"]
        self.assertEqual(d["local_offset"], "+05:00")
        for bad in ("5", "+25:00", "+05:61", "UTC"):
            with self.subTest(bad=bad):
                self.assertEqual(self.cli("timeline", "--case", "T3B", "--local-offset", bad)[0], 2)

    def test_changed_work_file_refused(self):
        base = Path(tempfile.mkdtemp())
        try:
            shutil.copytree(ROOT / "addons", base / "addons")
            case = cases.new_case(base)
            cases.add_evidence(case, "usb.img", F.sample().build())
            def run(*a):
                return run_cli(base, *a)
            code, out = run("timeline", "--case", "T3B")
            self.assertEqual(code, 2)
            self.assertIn("analyze", out)
            self.assertEqual(run("analyze", "--case", "T3B", "--evidence", "E001", "--addon", "disk")[0], 0)
            p = case.dir / "work" / "E001-disk-001-fat-V1.json"
            p.write_text(p.read_text(encoding="utf-8").replace("2022", "2019"), encoding="utf-8")
            code, out = run("timeline", "--case", "T3B")
            self.assertEqual(code, 2)
            self.assertIn("changed since", out)
            self.assertFalse(list((case.dir / "work").glob("timeline-*")))
            self.assertTrue(any(e["action"] == "timeline_refused" for e in case.custody.entries()))
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_module_and_board(self):
        code = (ROOT / "forensicsre" / "core" / "timeline.py").read_text(encoding="utf-8")
        for word in ("subprocess", "os.system", "mactime", "fls"):
            self.assertNotRegex(code, rf"\b{word}\b")
        comps = json.loads((ROOT / "forensicsre" / "data" / "core_components.json").read_text(encoding="utf-8"))
        t = next(c for c in (comps["components"] if isinstance(comps, dict) else comps)
                 if c["name"] == "Timeline and search")
        self.assertEqual(t["status"], "partial")


if __name__ == "__main__":
    unittest.main()
