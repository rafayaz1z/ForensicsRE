"""1.2 step 2: the workbench's "Make report" button saves report.pdf next to report.html, and the PDF can be opened
from the workbench."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui2test import V2Case, run_cli  # noqa: E402


class MakeReport(V2Case):
    def test_the_button_saves_html_and_pdf_and_the_pdf_is_served(self):
        run_cli(self.root, "init", "--case-id", "MR-1", "--examiner", "T", "--title", "t", "--authorized")
        self.v2("c/MR-1/")                                              # gives the CSRF token
        status, d = self.v2_post_json("c/MR-1/do/report", {"fmt": "json"})     # what the button sends
        self.assertEqual(status, 200, d)
        batch = self.c.gui.v2_batches[d["batch"]]
        self.assertTrue(batch.wait(120))
        job = self.c.gui.jobs.get(batch.jobs[0])
        self.assertEqual(job.argv, ["report", "--case", "MR-1", "--format", "both"])
        self.assertEqual(job.status, "done", job.output())
        folder = self.root / "cases" / "MR-1" / "reports" / "R0001"
        self.assertEqual(sorted(p.name for p in folder.iterdir()), ["honesty-notes.json", "report.html", "report.pdf"])
        entry = [json.loads(x) for x in (folder.parent.parent / "custody.jsonl").read_text(encoding="utf-8").splitlines()][-1]
        self.assertEqual((entry["action"], entry["detail"]["formats"]), ("report_created", ["html", "pdf"]))
        status, blob = self.c.get_bytes("c/MR-1/reports/R0001/report.pdf")[::2]
        self.assertEqual(status, 200)
        self.assertEqual(hashlib.sha256(blob).hexdigest(), entry["detail"]["files"]["report.pdf"]["sha256"])


if __name__ == "__main__":
    unittest.main()
