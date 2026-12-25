"""GUI v2 step 12 (branch gui2-12): the jobs page updates itself. api/jobs gives every job and batch with live states,
seconds and counters; the page script draws the tables from it on every poll (new jobs appear, finished ones change,
times and "N of M started" move). One test drives a real headless Edge (skipped where Edge is not installed): the
page is opened while step 1 of 2 runs and read after both finished, without any reload."""
import json
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui2test import V2Case, demo_image, run_cli  # noqa: E402
from test_gui2_07 import FakeModel  # noqa: E402

EDGE = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")


class LiveJobs(V2Case):
    def setUp(self):
        super().setUp()
        img = self.tmp / "laptop.001"
        img.write_bytes(demo_image())
        run_cli(self.root, "init", "--case-id", "JB-1", "--examiner", "T", "--authorized")
        run_cli(self.root, "evidence", "add", str(img), "--case", "JB-1")
        run_cli(self.root, "analyze", "--case", "JB-1", "--evidence", "E001", "--addon", "disk")
        self.fake = FakeModel("Deleted entries (F0002).", delay=4)
        self.addCleanup(self.fake.close)
        (self.root / "ai_config.json").write_text(json.dumps({
            "enabled": True, "base_url": f"http://127.0.0.1:{self.fake.port}/v1", "model": "fake", "timeout_seconds": 60}),
            encoding="utf-8")

    def slow_batch(self):
        """Two steps of about 4 s each (run.py ask --ai-chat against the fake model)."""
        from forensicsre.web.v2 import batch as batches
        steps = [(f"Question {i}", ["ask", "--case", "JB-1", "--ai-chat", "--", "What was deleted?"]) for i in (1, 2)]
        return batches.start(self.c.gui, "Two slow questions", "JB-1", steps)

    def test_api_gives_live_counters_and_times(self):
        b = self.slow_batch()
        for _ in range(200):
            if b.jobs:
                break
            time.sleep(0.05)
        time.sleep(1.2)
        d = self.v2_json("api/jobs")[1]
        row = next(x for x in d["batches"] if x["id"] == b.id)
        self.assertEqual((row["started"], row["total"], row["status"]), (1, 2, "running"))
        self.assertGreater(row["seconds"], 0.5)
        self.assertFalse(row["has_timeline"])
        j1 = next(j for j in d["jobs"] if j["id"] == b.jobs[0])
        self.assertEqual(j1["status"], "running")
        self.assertTrue(b.wait(60))
        d = self.v2_json("api/jobs")[1]
        row = next(x for x in d["batches"] if x["id"] == b.id)
        self.assertEqual((row["started"], row["total"], row["status"]), (2, 2, "done"))
        self.assertEqual([j["status"] for j in d["jobs"] if j["id"] in b.jobs], ["done", "done"])

    def test_page_has_the_live_hooks(self):
        b = self.slow_batch()
        self.assertTrue(b.wait(60))
        text = self.v2(f"jobs?batch={b.id}")[1]
        for want in ('id="jobs-live"', 'data-live="jobs"', 'class="js-count"', 'class="js-time"', "This batch"):
            self.assertIn(want, text)
        js = self.v2("static/app.js")[1]
        self.assertIn("function drawJobs(", js)
        self.assertNotIn("location.reload()", js)                       # no reload trick any more

    @unittest.skipUnless(EDGE.is_file(), "Microsoft Edge is not installed here")
    def test_real_browser_sees_the_batch_finish_without_reload(self):
        # Headless Edge runs page timers on a virtual clock that pauses only while a request is open: each answer of
        # api/jobs is held 150 ms (in this test only) so the page's clock keeps close to real time and the budget
        # covers the batch (about 9 s).
        from forensicsre.web import v2
        i = next(n for n, (rx, _) in enumerate(v2.GET) if rx.pattern == r"api/jobs")
        rx, fn = v2.GET[i]

        def held(ctx, m, fn=fn):
            time.sleep(0.15)
            return fn(ctx, m)
        v2.GET[i] = (rx, held)
        self.addCleanup(v2.GET.__setitem__, i, (rx, fn))
        b = self.slow_batch()
        for _ in range(200):
            if b.jobs and self.c.gui.jobs.get(b.jobs[0]).status == "running":
                break
            time.sleep(0.05)
        first = self.v2(f"jobs?batch={b.id}")[1]
        self.assertRegex(first, r'class="js-count">1 of 2')              # what the server sent at first
        prof = tempfile.mkdtemp(prefix="edge-jobs-", dir=str(self.tmp))
        r = subprocess.run([str(EDGE), "--headless=new", "--disable-gpu", "--no-first-run", f"--user-data-dir={prof}",
                            "--virtual-time-budget=60000", "--dump-dom", self.c.base + f"v2/jobs?batch={b.id}"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=240)
        self.assertTrue(b.finished, "the browser was read before the batch finished")
        dom = r.stdout
        card = dom[dom.index('id="batch-card"'):]
        card = card[:card.index("</table>")]
        self.assertIn('class="js-count">2 of 2', card)
        self.assertEqual(len(re.findall(r'class="js-state">done<', card)), 2, card[:2000])
        self.assertIn('class="pill js-batch-state">done<', card)
        live = dom[dom.index('id="jobs-live"'):]
        for jid in b.jobs:
            self.assertRegex(live, rf'data-job="{jid}".*?class="js-state">done<')


if __name__ == "__main__":
    unittest.main()
