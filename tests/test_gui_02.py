"""GUI step 2 (branch gui-02): Analyze, Findings, Reports, Score. The GUI must give the same results as run.py."""
import csv
import io
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from builders import build_pe  # noqa: E402
from guitest import GuiCase, run_cli  # noqa: E402

LOCKED = Path(__file__).resolve().parent / "data" / "locked"
PASSWORD = "p\u00e4ssw\u00f6rd"


def titles(root, case_id):
    lines = (root / "cases" / case_id / "findings.jsonl").read_text(encoding="utf-8").splitlines()
    return [(d["severity"], d["source"], d["title"]) for d in map(json.loads, lines)]


class AnalyzeTests(GuiCase):
    def setUp(self):
        super().setUp()
        self.pe = self.tmp / "prog.exe"
        self.pe.write_bytes(build_pe(imports=[("kernel32.dll", ["CreateFileA", "WriteFile", "VirtualAlloc"]),
                                              ("ws2_32.dll", ["connect", "send"])]))
        self.make_case("GUI-A")
        self.add_evidence("GUI-A", self.pe)

    def test_analyze_same_findings_as_run_py(self):
        job, page = self.c.job("c/GUI-A/do/analyze", {"evidence": "E001"})
        self.assertEqual(job.status, "done", job.output())
        self.assertIn("Add-on chosen by content", page)
        run_cli(self.root, "init", "--case-id", "CLI-A", "--examiner", "Tester", "--authorized")
        run_cli(self.root, "evidence", "add", str(self.pe), "--case", "CLI-A")
        code, out = run_cli(self.root, "analyze", "--case", "CLI-A", "--evidence", "E001")
        self.assertEqual(code, 0)
        self.assertEqual(titles(self.root, "GUI-A"), titles(self.root, "CLI-A"))
        self.assertGreater(len(titles(self.root, "GUI-A")), 0)
        # the findings page shows the same count as run.py finding list
        page = self.c.get("c/GUI-A/findings")[1]
        n = len(titles(self.root, "GUI-A"))
        self.assertIn(f"{n} of {n} findings shown", page)
        code, listing = run_cli(self.root, "finding", "list", "--case", "GUI-A", "--min-severity", "low")
        page = self.c.get("c/GUI-A/findings?min_severity=low")[1]
        self.assertIn(f"{len([l for l in listing.splitlines() if l.startswith('F')])} of {n} findings shown", page)

    def test_analyze_page_shows_the_suggestion(self):
        page = self.c.get("c/GUI-A/analyze")[1]
        self.assertIn("Add-on chosen by content", page)
        self.assertIn("programs_malware", page)

    def test_wrong_inputs_refused_and_nothing_runs(self):
        for fields in ({"evidence": "E009"}, {"evidence": "E001", "addon": "../x"}, {"evidence": "E001", "addon": "memory"},
                       {"evidence": "E001", "max_read_mib": "-1"}, {"evidence": "E001", "max_seconds": "1e9"}):
            self.assertEqual(self.c.post("c/GUI-A/do/analyze", fields)[0], 400, fields)
        self.assertEqual(self.c.gui.jobs.items and [j.label for j in self.c.gui.jobs.items.values()
                                                    if j.label.startswith("Analyze")], [])

    def test_options_reach_run_py_and_its_own_checks(self):
        job, page = self.c.job("c/GUI-A/do/analyze", {"evidence": "E001", "addon": "programs_malware", "carve": "on"})
        self.assertEqual(job.exit_code, 2)                       # run.py refuses --carve without the disk add-on
        self.assertIn("--carve works only with --addon disk", page)
        self.assertIn("run.py analyze --case GUI-A --evidence E001 --addon programs_malware --carve", page)

    def test_finding_detail_filters_and_manual_finding(self):
        self.c.job("c/GUI-A/do/analyze", {"evidence": "E001"})
        first = titles(self.root, "GUI-A")[0]
        page = self.c.get("c/GUI-A/findings/F0001")[1]
        self.assertIn("Not checked", page)
        self.assertEqual(self.c.get("c/GUI-A/findings/F9999")[0], 404)
        self.assertEqual(self.c.get("c/GUI-A/findings?severity=bogus")[0], 400)
        job, _ = self.c.job("c/GUI-A/do/finding_add", {"title": "-starts with a dash <b>", "severity": "low",
                                                        "confidence": "low", "not_checked": "the memory\nthe network",
                                                        "tags": "manual hand"})
        self.assertEqual(job.status, "done", job.output())
        last = json.loads((self.root / "cases" / "GUI-A" / "findings.jsonl").read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual((last["title"], last["not_checked"], last["tags"]),
                         ("-starts with a dash <b>", ["the memory", "the network"], ["manual", "hand"]))
        page = self.c.get("c/GUI-A/findings?tag=manual")[1]
        self.assertIn("1 of", page)
        self.assertIn("&lt;b&gt;", page)
        self.assertIsNotNone(first)

    def test_export_csv_same_as_run_py(self):
        self.c.job("c/GUI-A/do/analyze", {"evidence": "E001"})
        job, _ = self.c.job("c/GUI-A/do/export", {"min_severity": "info"})
        self.assertEqual(job.status, "done", job.output())
        name = sorted(p.name for p in (self.root / "cases" / "GUI-A" / "exports").iterdir())[-1]
        status, headers, blob = self.c.get_bytes(f"c/GUI-A/file/exports/{name}")
        self.assertEqual(status, 200)
        rows = list(csv.reader(io.StringIO(blob.decode("utf-8-sig"))))
        self.assertEqual(len(rows) - 1, len(titles(self.root, "GUI-A")))

    def test_report_made_listed_and_downloaded_with_custody_check(self):
        self.c.job("c/GUI-A/do/analyze", {"evidence": "E001"})
        job, page = self.c.job("c/GUI-A/do/report", {"format": "html", "share": "on"})
        self.assertEqual(job.status, "done", job.output())
        self.assertIn("Report R0001 saved", page)
        page = self.c.get("c/GUI-A/reports")[1]
        self.assertIn("matches custody entry", page)
        status, headers, blob = self.c.get_bytes("c/GUI-A/reports/R0001/report.html")
        self.assertEqual(status, 200)
        self.assertIn(b"<html", blob[:400].lower())
        p = self.root / "cases" / "GUI-A" / "reports" / "R0001" / "report.html"
        p.write_bytes(p.read_bytes() + b" ")                         # changed after it was logged
        self.assertEqual(self.c.get_bytes("c/GUI-A/reports/R0001/report.html")[0], 400)
        self.assertIn("CHANGED", self.c.get("c/GUI-A/reports")[1])
        self.assertEqual(self.c.get_bytes("c/GUI-A/reports/R0001/../case.json")[0], 404)

    def test_score_paths_checked(self):
        for bad in ("relative.json", str(self.tmp), str(self.tmp / "missing.json")):
            self.assertEqual(self.c.post("c/GUI-A/do/score", {"evidence": "E001", "truth": bad})[0], 400, bad)
        t = self.tmp / "t.json"
        t.write_text("{}", encoding="utf-8")
        self.assertEqual(self.c.post("c/GUI-A/do/score", {"evidence": "E001", "truth": str(t),
                                                         "compare_name": "x=y", "compare_file": str(t)})[0], 400)


class PasswordTests(GuiCase):
    def test_password_typed_on_the_page_opens_the_archive_and_is_never_written(self):
        if not (LOCKED / "umlaut-names.7z").is_file():
            self.skipTest("test archive missing")
        self.make_case("GUI-P")
        arc = self.tmp / "x.7z"
        arc.write_bytes((LOCKED / "umlaut-names.7z").read_bytes())
        self.add_evidence("GUI-P", arc)
        job, page = self.c.job("c/GUI-P/do/analyze", {"evidence": "E001", "addon": "programs_malware",
                                                       "passwords": "no\r\n" + PASSWORD})
        self.assertEqual(job.status, "done", job.output())
        self.assertNotIn(PASSWORD, page)
        self.assertNotIn(PASSWORD, job.command_line())
        t = [x[2] for x in titles(self.root, "GUI-P")]
        self.assertTrue(any("2 entries" in x or "2 files" in x for x in t), t)
        for path in self.root.rglob("*"):
            if path.is_file() and path.suffix != ".7z":
                self.assertNotIn(PASSWORD.encode(), path.read_bytes(), path.name)
        last = [json.loads(l) for l in (self.root / "cases" / "GUI-P" / "custody.jsonl").read_text(encoding="utf-8").splitlines()
                if '"analysis_finished"' in l][-1]
        self.assertEqual(last["detail"]["passwords"], {"given": 2, "used": True})

    def test_password_with_another_add_on_refused_by_run_py(self):
        self.make_case("GUI-Q")
        f = self.tmp / "y.bin"
        f.write_bytes(b"\x00" * 100)
        self.add_evidence("GUI-Q", f)
        job, page = self.c.job("c/GUI-Q/do/analyze", {"evidence": "E001", "addon": "pictures", "passwords": "abc"})
        self.assertEqual(job.exit_code, 2)
        self.assertIn("A password works only with --addon programs_malware", page)


if __name__ == "__main__":
    unittest.main()
