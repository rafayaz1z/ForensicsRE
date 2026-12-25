"""GUI v2 step 10 (branch gui2-10): the Case overview (c/<case>/home), the page a case opens on: counts by severity,
add-on and data source, "what to do next" from the assistant's rules (read only: viewing writes nothing), recent jobs,
and the buttons Add Data Source, Choose analyses, Make timeline, Make report, Open the workbench."""
import html
import json
import sys
import unittest
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from builders import build_pe  # noqa: E402
from gui2test import V2Case, demo_image, run_cli  # noqa: E402
from forensicsre.core.case import Case  # noqa: E402
from forensicsre.helper import chat  # noqa: E402


class Overview(V2Case):
    def setUp(self):
        super().setUp()
        img = self.tmp / "laptop.001"
        img.write_bytes(demo_image())
        pe = self.tmp / "tool.exe"
        pe.write_bytes(build_pe(imports=[("ws2_32.dll", ["connect", "send"])]))
        run_cli(self.root, "init", "--case-id", "OV-1", "--examiner", "Examiner A", "--title", "Harbour", "--description",
                "Seized laptop", "--authorized")
        run_cli(self.root, "evidence", "add", str(img), "--case", "OV-1")
        run_cli(self.root, "evidence", "add", str(pe), "--case", "OV-1")
        for eid, addon in (("E001", "disk"), ("E001", "anti_cover_up")):
            self.assertEqual(run_cli(self.root, "analyze", "--case", "OV-1", "--evidence", eid, "--addon", addon)[0], 0)
        self.found = [json.loads(x) for x in (self.root / "cases/OV-1/findings.jsonl").read_text(encoding="utf-8").splitlines()]

    def custody_len(self, cid="OV-1"):
        return len((self.root / "cases" / cid / "custody.jsonl").read_text(encoding="utf-8").splitlines())

    def test_counts_and_buttons(self):
        before = self.custody_len()
        status, text = self.v2("c/OV-1/home")
        self.assertEqual(status, 200)
        self.assertEqual(self.custody_len(), before)                      # viewing writes nothing
        page = html.unescape(text)
        for want in ("Case overview", "Harbour", "OV-1", "Examiner A", "Seized laptop", "Custody log: intact",
                     "Add Data Source", "Choose analyses", "Make timeline", "Make report", "Open the workbench"):
            self.assertIn(want, page)
        sev = Counter(f["severity"] for f in self.found)
        for s in ("info", "low", "medium", "high", "critical"):
            self.assertIn(f'data-sev="{s}" data-count="{sev.get(s, 0)}"', text)
        by_addon = Counter(f["source"] for f in self.found)
        for a, n in by_addon.items():
            self.assertIn(f'data-addon="{a}" data-count="{n}"', text)
        for eid in ("E001", "E002"):
            n = sum(1 for f in self.found if f["evidence_id"] == eid)
            self.assertIn(f'data-evidence="{eid}" data-count="{n}"', text)
        self.assertIn("laptop.001", page)
        self.assertIn('data-action="do/timeline"', text)
        self.assertIn('data-action="do/report"', text)

    def test_next_steps_from_the_rules(self):
        status, text = self.v2("c/OV-1/home")
        want = chat.build_answer(Case(self.root, "OV-1"), "What should I do next?", self.root)
        page = html.unescape(text)
        for line in want["text"].split("\n")[1:]:
            self.assertIn(line, page)
        self.assertIn("Run Programs and Malware on E002", page)            # E002 never analyzed
        self.assertIn("not written to the custody log", page)

    def test_recent_jobs(self):
        status, d = self.v2_post_json("c/OV-1/do/timeline", {"fmt": "json"})
        b = self.c.gui.v2_batches[d["batch"]]
        self.assertTrue(b.wait(120))
        text = self.v2("c/OV-1/home")[1]
        self.assertIn("Recent jobs", text)
        self.assertIn(b.id, text)
        self.assertIn("done", text)

    def test_empty_case_and_opening(self):
        run_cli(self.root, "init", "--case-id", "OV-2", "--examiner", "T", "--authorized")
        text = self.v2("c/OV-2/home")[1]
        self.assertIn("No data source yet: click Add Data Source", text)
        self.assertEqual(self.v2("c/NOPE-1/home")[0], 404)
        start = self.v2("")[1]
        self.assertIn("/v2/c/OV-1/home", start)
        self.assertNotIn('/v2/c/OV-1/"', start)
        wb = self.v2("c/OV-1/")[1]
        self.assertIn('/v2/c/OV-1/home"', wb)                                # Case home in the top bar
        status, where = self.v2_post("cases/new", {"name": "N", "number": "OV-3", "examiner": "T", "authorized": "on"})
        self.assertTrue(where.endswith("/v2/c/OV-3/home"), where)


if __name__ == "__main__":
    unittest.main()
