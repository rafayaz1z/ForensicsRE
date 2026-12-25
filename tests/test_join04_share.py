"""join-04: the custody table of a shared case report (gui2-24) hid only paths with a drive letter, a server name or /home, and only up to
the first space. Found because the Ubuntu suite ran with its files in /tmp. Paths of /mnt, /media, /tmp and folders with spaces must go too;
paths inside a disk image are findings and stay."""
import sys
import tempfile
import shutil
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from gui2test import run_cli  # noqa: E402

from forensicsre.report import records, share  # noqa: E402

MARK = "[path left out for sharing]"
PATHS = ("/mnt/evidence/disk.img", "/media/anna/USB STICK/disk.img", "/tmp/x/disk.img", "/root/disk.img", "/home/anna/My Files/disk.img",
         "C:\\Users\\Anna B\\disk.img", "D:/My Evidence/disk.img", "\\\\server\\share one\\disk.img", "anna/My Files/disk.img")


class Detail(unittest.TestCase):
    def test_every_path_field_of_the_log(self):
        for path in PATHS:
            for key in ("path", "source", "destination", "written_as"):
                with self.subTest(path=path, key=key):
                    before = {"evidence_id": "E001", key: path, "sha256": "ab" * 32}
                    after = share.share_detail(before)
                    self.assertEqual(after, {"evidence_id": "E001", key: MARK, "sha256": "ab" * 32})
                    self.assertEqual(before[key], path)                              # the log's own data is not changed
        nested = share.share_detail({"segments": [{"path": PATHS[1], "size": 5}]})
        self.assertEqual(nested, {"segments": [{"path": MARK, "size": 5}]})

    def test_other_fields_stay(self):
        for detail in ({"start": "/"}, {"path": "disk.img"}, {"work_file": "E001-disk-001.json"}, {"note": "seen at /etc/passwd in the image"}, "text", None):
            self.assertEqual(share.share_detail(detail), detail)


class Report(unittest.TestCase):
    def setUp(self):
        self.top = Path(tempfile.mkdtemp())
        self.base = self.top / "Anna Private Folder"
        self.base.mkdir()
        self.case = cases.analyzed_case(self.base)

    def tearDown(self):
        shutil.rmtree(self.top, ignore_errors=True)

    def page(self, *more):
        code, out = run_cli(self.base, "report", "--case", "T3B", "--format", "html", *more)
        self.assertEqual(code, 0, out)
        return max((self.case.dir / "reports").glob("R*/report.html")).read_text(encoding="utf-8")

    def test_no_part_of_the_folder_is_left(self):
        path = self.case.evidence.all()[0]["path"]
        self.case.findings.add(title="A read problem", detail=f"Could not read {path} at offset 5; the image holds /mnt/data/x.txt", severity="info", source="test",
                               evidence_id="E001", confidence="low", not_checked=["nothing else"])
        page = self.page("--share")
        for part in ("Private Folder", self.top.name, "evidence-files"):
            self.assertNotIn(part, page)
        self.assertIn(MARK, page)
        self.assertIn("at offset 5; the image holds /mnt/data/x.txt", page)          # a path inside the evidence is a result
        self.assertIn(Path(path).name, page)

    def test_an_ordinary_report_keeps_them(self):
        page = self.page()
        self.assertIn("Private Folder", page)
        self.assertNotIn(MARK, page)
        self.assertTrue(records.collect(self.case, {"evidence": [], "findings": []})["custody"])


if __name__ == "__main__":
    unittest.main()
