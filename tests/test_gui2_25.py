"""Report round (branch gui2-25): saved reports in GUI v2 have "Open" and "Print / save as PDF". The report is served
from report-view only when its SHA-256 matches its report_created custody entry, inline (not as a download), with
the report's own strict Content-Security-Policy; only GUI pages may frame it (the hidden print frame). Make report in
the GUI runs run.py report, so the GUI's report is the case report too."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui2test import V2Case, demo_image, run_cli  # noqa: E402


class ReportButtons(V2Case):
    def make(self, cid):
        img = self.tmp / f"{cid}.img"
        img.write_bytes(demo_image())
        run_cli(self.root, "init", "--case-id", cid, "--examiner", "T", "--title", "Buttons", "--authorized")
        run_cli(self.root, "evidence", "add", str(img), "--case", cid)
        self.assertEqual(run_cli(self.root, "analyze", "--case", cid, "--evidence", "E001")[0], 0)

    def test_gui_make_report_is_the_case_report_with_open_and_print(self):
        self.make("RB-1")
        status, d = self.v2_post_json("c/RB-1/do/report", {"fmt": "json", "format": "html"})
        self.assertEqual(status, 200, d)
        self.assertTrue(self.c.gui.v2_batches[d["batch"]].wait(300))
        saved = self.root / "cases" / "RB-1" / "reports" / "R0001" / "report.html"
        self.assertIn("Digital Forensic Examination Report", saved.read_text(encoding="utf-8"))
        rows = self.v2_json("c/RB-1/api/view?node=reports")[1]["rows"]
        self.assertEqual(len(rows), 1)
        url = rows[0]["_report"]
        self.assertTrue(url.endswith("/v2/c/RB-1/report-view?r=R0001"), url)
        self.assertEqual([n for n, _ in rows[0]["_links"]], ["honesty-notes.json"])
        det = self.v2_json("c/RB-1/api/detail?row=r:R0001&tab=meta")[1]
        self.assertEqual(det["report_view"], url)
        status, headers, body = self.c.get_bytes("v2/c/RB-1/report-view?r=R0001")
        self.assertEqual(status, 200)
        h = {k.lower(): v for k, v in headers.items()} if isinstance(headers, dict) else {k.lower(): v for k, v in headers}
        self.assertEqual(body, saved.read_bytes())
        self.assertTrue(h["content-type"].startswith("text/html"))
        self.assertNotIn("content-disposition", h)
        self.assertIn("frame-ancestors 'self'", h["content-security-policy"])
        self.assertIn("default-src 'none'", h["content-security-policy"])
        self.assertNotIn("script-src", h["content-security-policy"])

    def test_changed_report_is_not_served_and_bad_numbers_are_refused(self):
        self.make("RB-2")
        self.assertEqual(run_cli(self.root, "report", "--case", "RB-2", "--format", "html")[0], 0)
        saved = self.root / "cases" / "RB-2" / "reports" / "R0001" / "report.html"
        saved.write_bytes(saved.read_bytes() + b"<!-- changed -->")
        status, _, body = self.c.get_bytes("v2/c/RB-2/report-view?r=R0001")
        self.assertNotEqual(status, 200)
        self.assertNotIn(b"Digital Forensic Examination Report", body)
        self.assertIn(b"does not match its custody entry", body)
        for bad in ("R1", "..%2Fx", "R0001%2F..", ""):
            status, _, body = self.c.get_bytes(f"v2/c/RB-2/report-view?r={bad}")
            self.assertNotEqual(status, 200, bad)
        self.assertNotEqual(self.c.get_bytes("v2/c/RB-2/report-view?r=R0009")[0], 200)

    def test_page_allows_only_its_own_frames_and_script_prints(self):
        self.make("RB-3")
        status, headers = self.headers("c/RB-3/")
        h = {k.lower(): v for k, v in headers.items()} if isinstance(headers, dict) else {k.lower(): v for k, v in headers}
        self.assertIn("frame-src 'self'", h["content-security-policy"])
        self.assertIn("frame-ancestors 'none'", h["content-security-policy"])
        js = self.v2("static/app.js")[1]
        for part in ('"Print / save as PDF"', 'text: "Open"', "contentWindow.print()", 'id: "print-frame"',
                     "reportButtons(d.report_view)", "reportButtons(r._report)"):
            self.assertIn(part, js, part)
        log = (self.root / "cases" / "RB-3" / "custody.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("report_created", log)                 # opening pages makes no report
