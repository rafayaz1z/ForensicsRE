"""1.1 step 3: "Recover all" is a live job with a count, and can be stopped at the next file. What was recovered before
the stop keeps its work file, finding and custody entry; what was not tried is said."""
import json
import re
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui2test import GONE, PNG, V2Case, custody_actions, demo_image, findings, run_cli  # noqa: E402

from forensicsre.core import recover as recovery  # noqa: E402
from forensicsre.engines.disk import recover as engine  # noqa: E402

LISTING = "E001-disk-001-fat-V1.json"


class Stop(BaseException):
    pass


class RecoverCase(V2Case):
    def setUp(self):
        super().setUp()
        img = self.tmp / "v.img"
        img.write_bytes(demo_image())
        for argv in (("init", "--case-id", "RC-1", "--examiner", "T", "--title", "t", "--authorized"),
                     ("evidence", "add", str(img), "--case", "RC-1"),
                     ("analyze", "--case", "RC-1", "--evidence", "E001")):
            code, out = run_cli(self.root, *argv)
            self.assertEqual(code, 0, out)
        self.work = self.root / "cases" / "RC-1" / "work"

    def case(self):
        return self.c.gui.case("RC-1")

    def records(self) -> list:
        return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(self.work.glob("E001-recover-[0-9]*.json"))]

    def recovered_findings(self) -> list:
        return [f for f in findings(self.root, "RC-1") if f["source"] == "recovery"]


class Core(RecoverCase):
    def test_count_before_each_file(self):
        seen = []
        res = recovery.recover(self.case(), "E001", all_deleted=True, progress=lambda i, n, path: seen.append((i, n)))
        self.assertEqual(seen, [(0, 2), (1, 2)])
        self.assertEqual((res["recovered"], res["tried"]), (2, 2))
        self.assertNotIn("not_tried", res)                          # nothing new in a run that was not stopped
        self.assertNotIn("stopped", self.records()[0])

    def test_stop_at_the_next_file_keeps_a_record_of_what_was_done(self):
        def progress(done, total, path):
            if done == 1:
                raise Stop()
        with self.assertRaises(Stop):
            recovery.recover(self.case(), "E001", all_deleted=True, progress=progress)
        [rec] = self.records()
        self.assertEqual((rec["stopped"], rec["tried"], rec["recovered"]), (True, 1, 1))
        self.assertEqual(len(rec["not_tried"]), 1)
        self.assertEqual(len(list(self.work.rglob("R*.bin"))), 1)
        [f] = self.recovered_findings()
        self.assertIn("stopped", f["title"])
        self.assertIn("1 not tried", f["title"])
        self.assertTrue(any("not tried" in x for x in f["not_checked"]))
        entry = [e for e in self.case().custody.entries() if e["action"] == "files_recovered"][0]["detail"]
        self.assertEqual((entry["stopped"], entry["tried"], entry["not_tried"]), (True, 1, 1))
        self.assertTrue(self.case().custody.verify()[0])
        self.assertEqual(len(recovery.recovered_index(self.case())), 1)       # the copy made is shown

    def test_stop_before_the_first_file_writes_nothing(self):
        def progress(done, total, path):
            raise Stop()
        with self.assertRaises(Stop):
            recovery.recover(self.case(), "E001", all_deleted=True, progress=progress)
        self.assertEqual(self.records(), [])
        self.assertEqual(list(self.work.rglob("R*.bin")), [])
        self.assertNotIn("files_recovered", custody_actions(self.root, "RC-1"))

    def test_run_py_prints_the_count(self):
        code, out = run_cli(self.root, "recover", "--case", "RC-1", "--evidence", "E001", "--all")
        self.assertEqual(code, 0, out)
        self.assertIn("recovering file 1 of 2", out)
        self.assertIn("recovering file 2 of 2", out)


class Gui(RecoverCase):
    def start(self):
        self.v2("c/RC-1/")
        status, d = self.v2_post_json("c/RC-1/do/recover", {"listing": LISTING, "all": "1", "fmt": "json"})
        self.assertEqual(status, 200, d)
        return d["batch"], self.c.gui.v2_batches[d["batch"]]

    def test_recover_all_is_a_job_that_runs_run_py(self):
        bid, batch = self.start()
        self.assertTrue(batch.wait(120))
        job = self.c.gui.jobs.get(batch.jobs[0])
        self.assertEqual(job.argv, ["recover", "--case", "RC-1", "--evidence", "E001", "--all", "--listing", LISTING])
        self.assertEqual(job.status, "done", job.output())
        status, res = self.v2_json(f"c/RC-1/api/recover/{bid}")
        self.assertEqual((res["finished"], res["stopped"], res["recovered"], res["tried"], res["not_tried"]),
                         (True, False, 2, 2, 0))
        self.assertIn("possibly overwritten", res["message"])
        saved = sorted(p.read_bytes() for p in self.work.rglob("R*.bin"))
        self.assertEqual(saved, sorted([GONE, PNG]))

    def test_count_while_running_and_stop_at_the_next_file(self):
        inside, go = threading.Event(), threading.Event()
        real = engine.FatVolume.recover

        def slow(volume, row):
            inside.set()
            self.assertTrue(go.wait(60))
            return real(volume, row)
        with mock.patch.object(engine.FatVolume, "recover", slow):
            bid, batch = self.start()
            self.assertTrue(inside.wait(60))
            jobs = self.v2_json("api/jobs")[1]["jobs"]
            job = next(j for j in jobs if j["id"] == batch.jobs[0])
            self.assertEqual(job["progress"], {"what": "recovering", "done": 0, "total": 2})
            self.assertFalse(self.v2_json(f"c/RC-1/api/recover/{bid}")[1]["finished"])
            self.assertTrue(self.v2_post_json(f"batches/{bid}/cancel")[1]["cancelled"])
            go.set()
            self.assertTrue(batch.wait(120))
        self.assertEqual(batch.status, "cancelled")
        res = self.v2_json(f"c/RC-1/api/recover/{bid}")[1]
        self.assertEqual((res["stopped"], res["recovered"], res["tried"], res["not_tried"]), (True, 1, 1, 1))
        self.assertIn("Stopped", res["message"])
        self.assertIn("1 not tried", res["message"])
        self.assertEqual(len(self.records()), 1)
        self.assertIn("files_recovered", custody_actions(self.root, "RC-1"))

    def test_a_refusal_is_told_as_a_refusal(self):
        listing = self.work / LISTING
        listing.write_bytes(listing.read_bytes() + b" ")            # our own temporary test case
        bid, batch = self.start()
        self.assertTrue(batch.wait(120))
        res = self.v2_json(f"c/RC-1/api/recover/{bid}")[1]
        self.assertEqual((res["finished"], res["recovered"], res["tried"]), (True, 0, 0))
        self.assertIn("nothing was recovered or written", res["message"])
        self.assertEqual(self.records(), [])

    def test_only_recovery_batches_of_this_case_are_answered(self):
        bid, batch = self.start()
        batch.wait(120)
        run_cli(self.root, "init", "--case-id", "RC-2", "--examiner", "T", "--title", "t", "--authorized")
        self.assertEqual(self.v2(f"c/RC-2/api/recover/{bid}")[0], 404)
        self.assertEqual(self.v2("c/RC-1/api/recover/B9999")[0], 404)

    def test_script_follows_the_job_and_can_stop_it(self):
        js = self.v2("static/app.js")[1]
        for must in ("api/recover/", '"Stop"', "recovering", "/cancel"):
            self.assertIn(must, js)
        self.assertNotIn("location.reload()", js)


if __name__ == "__main__":
    unittest.main()
