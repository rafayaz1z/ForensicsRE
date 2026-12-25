"""va-24 (gap G58): one scan command; its results in the report and on the web page."""
import html
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402
from test_service_check import run, server  # noqa: E402
from test_stage3i_serve import raw, web  # noqa: E402

from forensicsre import fullscan  # noqa: E402
from forensicsre.report import scanpart  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


class PlanTests(unittest.TestCase):
    def test_refused_before_contact(self):
        for profile, targets, ssh, find in (("loud", ["127.0.0.1"], None, None), ("quick", ["8.8.8.8"], None, None), ("quick", ["example.com"], None, None), ("quick", ["127.0.0.1"], "x", lambda n: {"address": "10.0.0.9"})):
            with self.assertRaises(ValueError, msg=(profile, targets)):
                fullscan.plan(profile, targets, ssh, find)

    def test_profiles(self):
        sizes = [len(fullscan.plan(p, ["127.0.0.1"], None)["tcp"]) for p in ("quick", "normal", "full")]
        self.assertEqual((sizes[0], sizes[2]), (22, 65535))
        self.assertTrue(sizes[0] < sizes[1] < sizes[2])


class RowTests(unittest.TestCase):
    def test_order_and_how(self):
        def f(n, severity, confidence, tags, detail=""):
            return {"id": n, "severity": severity, "confidence": confidence, "tags": tags, "detail": detail, "title": n, "location": None, "source": scanpart.SOURCE}
        some = [f("F1", "low", "low", ["cve-match"]), f("F2", "high", "low", ["scan", "tls"], "x\nHow it was found: safe active check. Check tls.old from pack p."), f("F3", "low", "high", ["settings"]), f("F4", "info", None, [])]
        self.assertEqual([(r["id"], r["how"]) for r in scanpart.rows(some)], [("F2", "safe active check"), ("F3", "settings read from the inside"), ("F1", "version match"), ("F4", "answers of the services")])
        top = f("F5", "info", "medium", ["scan-run", "result:F1", "result:F9"])
        self.assertEqual([[r["id"] for r in rows] for _, rows in scanpart.runs([*some, top])], [["F1"]])
        self.assertEqual(scanpart.runs([{**top, "source": "manual"}]), [])


class RunTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base, True)
        shutil.copytree(ROOT / "addons", self.base / "addons")
        self.case = cases.new_case(self.base, "RUN")
        self.head = ["--root", str(self.base), "vuln", "run", "--case", "RUN", "--target", "127.0.0.1"]

    def go(self):
        with server(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n") as port:
            quick = fullscan.PROFILES["quick"]
            old, quick["ports"] = quick["ports"], str(port)
            try:
                code, text = run([*self.head, "--profile", "quick", "--timeout", "0.5", "--data", str(self.base / "missing.sqlite"), "--authorized"])
            finally:
                quick["ports"] = old
        self.assertEqual(code, 0, text)
        return text

    def test_needs_permission(self):
        code, text = run(self.head)
        self.assertEqual(code, 2)
        self.assertIn("nothing was contacted", text)
        self.assertEqual(self.case.findings.all(), [])

    def test_report_and_page(self):
        code, _ = run(["--root", str(self.base), "report", "--case", "RUN", "--format", "html"])
        self.assertEqual(code, 0)
        self.assertNotIn("Vulnerability scan", (self.case.dir / "reports/R0001/report.html").read_text(encoding="utf-8"))
        text = self.go()
        self.assertIn("Versions against the offline list: not done", text)                      # one part failed, the round went on
        top = next(f for f in self.case.findings.all() if "scan-run" in f.tags)
        self.assertTrue(any("no attack" in n for n in top.not_checked))
        for share in ([], ["--share"]):
            code, text = run(["--root", str(self.base), "report", "--case", "RUN", "--format", "both", *share])
            self.assertEqual(code, 0, text)
        page = html.unescape((self.case.dir / "reports/R0002/report.html").read_text(encoding="utf-8"))
        self.assertIn('data-part="scan"', page)                  # report round: the scan block of the case report
        self.assertLess(page.index("Not checked in this run:"), page.index('<div class="finding"'))
        self.assertIn("confidence high, what the service says about itself: The service tells its exact version", page)
        httpd, token = web().make_server(self.case, port=0, root=self.base)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            port = httpd.server_address[1]
            answers = [str(raw(port, "GET", f"/{token}/{rest}")) for rest in ("", "scan")]
            wrong = str(raw(port, "GET", "/x/scan"))
        finally:
            httpd.shutdown()
            httpd.server_close()
        self.assertIn("Vulnerability scans", answers[0])
        for words in (top.id, "Not checked in this run", "what the service says about itself", "Nothing was tried out"):
            self.assertIn(words, answers[1])
        self.assertNotIn("Vulnerability scans", wrong)


if __name__ == "__main__":
    unittest.main()
