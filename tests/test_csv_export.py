"""run.py finding export: the findings of a case as a CSV file (branch csv-export)."""
import contextlib
import csv
import hashlib
import io
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.report import csv_export  # noqa: E402

COLUMNS = ["case_id", "finding_id", "severity", "confidence", "title", "detail", "not_checked", "source", "evidence_id",
           "evidence_file", "evidence_sha256", "location", "event_time", "created", "tags", "corrects", "corrected_by"]


class Base(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.case = cases.new_case(self.base)
        self.ev = cases.add_evidence(self.case, "Security.evtx", b"abc")
        self.dir = self.case.dir / "exports"

    def add(self, title="A finding", **kw):
        kw.setdefault("severity", "info")
        kw.setdefault("evidence_id", self.ev["id"])
        return cases.add_finding(self.case, title=title, **kw)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.base), "finding", "export", "--case", "T3B", *args])
        return code, out.getvalue(), err.getvalue()

    def rows(self, n=1):
        with open(self.dir / f"findings-{n:03d}.csv", encoding="utf-8-sig", newline="") as fh:
            return list(csv.DictReader(fh))

    def entries(self):
        return [e["detail"] for e in self.case.custody.entries() if e["action"] == "findings_exported"]


class ContentTests(Base):
    def test_every_field_is_there(self):
        self.add("First", detail="line 1\nline 2, with a comma and \"quotes\"", severity="medium", confidence="high",
                 source="windows_activity", tags=["a", "b"], not_checked=["the clock", "who it was"],
                 location="offset 0x40", event_time="2026-12-18T01:15:47+00:00")
        self.add("اردو متن", corrects="F0001", source="manual")
        code, out, err = self.run_cli()
        self.assertEqual(code, 0, out + err)
        a, b = self.rows()
        self.assertEqual(list(a), COLUMNS)
        self.assertEqual((a["case_id"], a["finding_id"], a["severity"], a["confidence"]), ("T3B", "F0001", "medium", "high"))
        self.assertEqual(a["detail"], "line 1\nline 2, with a comma and \"quotes\"")
        self.assertEqual((a["tags"], a["not_checked"]), ("a; b", "the clock\nwho it was"))
        self.assertEqual((a["evidence_id"], a["evidence_file"]), ("E001", "Security.evtx"))
        self.assertEqual(a["evidence_sha256"], hashlib.sha256(b"abc").hexdigest())
        self.assertEqual((a["location"], a["event_time"]), ("offset 0x40", "2026-12-18T01:15:47+00:00"))
        self.assertEqual((a["corrected_by"], b["corrects"], b["title"]), ("F0002", "F0001", "اردو متن"))
        self.assertEqual((b["not_checked"], b["confidence"]), ("not recorded", "not recorded"))

    def test_file_form(self):
        self.add(detail="a\r\nb")
        self.run_cli()
        raw = (self.dir / "findings-001.csv").read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf\"case_id\","), "BOM, so that Excel reads UTF-8")
        self.assertTrue(raw.endswith(b"\"\r\n"))
        self.assertIn(b"a\nb", raw)

    def test_cells_that_a_spreadsheet_could_run_are_shown_as_text(self):
        bad = ["=cmd|' /C calc'!A0", "+1+1", "-2", "@SUM(A1)", "  =1+1", "\uff1d1+1", "\uff0b1", "\uff0d1", "\uff201",
               "|x", "%x"]
        for b in bad:
            self.add("t", detail=b, source=b, location=b, tags=[b], not_checked=[b])
        self.add("=HYPERLINK(\"http://x\")")
        _, out, _ = self.run_cli()
        for row in self.rows():
            for name, value in row.items():
                self.assertNotIn(value.lstrip()[:1], set("=+-@|%\uff1d\uff0b\uff0d\uff20") - {""}, (name, value))
        self.assertEqual(self.rows()[0]["detail"], "'" + bad[0])
        self.assertIn("leading '", out)

    def test_ordinary_text_is_not_changed(self):
        self.add("a=b", detail="it's 5-3")
        _, out, _ = self.run_cli()
        self.assertEqual((self.rows()[0]["title"], self.rows()[0]["detail"]), ("a=b", "it's 5-3"))
        self.assertNotIn("leading '", out)

    def test_hidden_characters_are_shown_as_codes(self):
        self.add("a\u202eb", detail="x\x1b[2J\x00y\rz")
        self.run_cli()
        self.assertEqual(self.rows()[0]["title"], "a[U+202E]b")
        self.assertEqual(self.rows()[0]["detail"], "x[U+001B][2J[U+0000]y[U+000D]z")

    def test_cells_too_long_for_a_spreadsheet_are_cut_and_say_so(self):
        self.add(detail="x" * 50_000)
        _, out, _ = self.run_cli()
        cell = self.rows()[0]["detail"]
        self.assertLessEqual(len(cell), 32_767)
        self.assertIn("characters left out", cell)
        self.assertIn("1 cell", out)
        self.assertEqual(self.entries()[0]["cells_cut"], 1)

    def test_filters(self):
        self.add("a", severity="low", tags=["x"])
        self.add("b", severity="high")
        code, out, _ = self.run_cli("--min-severity", "medium")
        self.assertEqual([r["title"] for r in self.rows()], ["b"])
        self.assertIn("1 of 2 findings", out)
        self.assertEqual(self.entries()[0]["filters"], {"min_severity": "medium"})
        self.run_cli("--tag", "x")
        self.assertEqual([r["title"] for r in self.rows(2)], ["a"])
        self.assertEqual(self.run_cli("--severity", "terrible")[0], 2)


class SavingTests(Base):
    def test_numbered_never_overwritten_and_logged(self):
        self.add()
        _, out, _ = self.run_cli()
        first = (self.dir / "findings-001.csv").read_bytes()
        self.run_cli()
        self.assertEqual((self.dir / "findings-001.csv").read_bytes(), first)
        self.assertTrue((self.dir / "findings-002.csv").is_file())
        d = self.entries()[0]
        self.assertEqual((d["file"], d["sha256"], d["size"], d["findings"]),
                         ("exports/findings-001.csv", hashlib.sha256(first).hexdigest(), len(first), 1))
        self.assertIn(d["sha256"], out)
        self.assertTrue(self.case.custody.verify()[0])

    def test_findings_and_evidence_are_not_changed(self):
        self.add()
        before = self.case.findings.path.read_bytes(), (self.case.dir / "evidence.json").read_bytes()
        self.run_cli()
        self.assertEqual(before, (self.case.findings.path.read_bytes(), (self.case.dir / "evidence.json").read_bytes()))

    def test_nothing_to_export(self):
        code, out, err = self.run_cli()
        self.assertEqual(code, 2)
        self.assertFalse(self.dir.exists())
        self.assertEqual(self.entries(), [])

    def test_damaged_lines_are_reported_and_counted(self):
        self.add()
        cases.damage_findings_line(self.case)
        code, out, err = self.run_cli()
        self.assertEqual(code, 0)
        self.assertIn("could not read line", out + err)
        self.assertEqual(self.entries()[0]["unreadable_lines"], 1)

    def test_broken_custody_chain_is_said(self):
        self.add()
        cases.break_custody_line(self.case, 2, action="changed")
        _, out, err = self.run_cli()
        self.assertIn("NOT intact", out + err)
        self.assertFalse(self.entries()[0]["custody_intact"])

    def test_disk_full_and_custody_failure(self):
        self.add()
        with mock.patch.object(csv_export, "_write_new", side_effect=OSError("disk full")):
            code, _, err = self.run_cli()
        self.assertEqual((code, self.entries()), (3, []))
        self.assertIn("disk full", err)
        with mock.patch.object(type(self.case.custody), "record", side_effect=OSError("locked")):
            code, _, err = self.run_cli()
        self.assertEqual(code, 3)
        self.assertIn("not logged", err)

    def test_linked_folder_is_refused(self):
        self.add()
        with mock.patch("forensicsre.core.case.is_link", lambda p: p.name == "exports"):
            code, _, err = self.run_cli()
        self.assertEqual(code, 2)
        self.assertEqual(self.entries(), [])

    def test_report_still_works_after_an_export(self):
        self.add()
        self.run_cli()
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out):
            self.assertEqual(cli.main(["--root", str(self.base), "report", "--case", "T3B", "--format", "html"]), 0,
                             out.getvalue())


class ShareTests(Base):
    def test_share_leaves_known_paths_out_and_warns_about_the_rest(self):
        self.add("Seen in C:\\Users\\sam\\x", location="D:\\work\\SYSTEM.hiv")
        self.add("plain", location="offset 0x40")
        self.run_cli()
        self.assertEqual(self.rows()[0]["location"], "D:\\work\\SYSTEM.hiv")
        _, out, _ = self.run_cli("--share")
        rows = self.rows(2)
        self.assertEqual([r["location"] for r in rows], ["SYSTEM.hiv", "offset 0x40"])
        self.assertIn("F0001", out)
        self.assertIn("may still contain paths", out)
        self.assertTrue(self.entries()[1]["share"])
        self.assertNotIn(str(self.base), (self.dir / "findings-002.csv").read_text(encoding="utf-8-sig"))


if __name__ == "__main__":
    unittest.main()
