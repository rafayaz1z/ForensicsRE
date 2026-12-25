"""1.2 step 4 (G77): recovering one deleted row is a job too, with the same record as "Recover all"; each job answers
with the work file it wrote itself."""
import hashlib
import json
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui2test import GONE, PNG, custody_actions  # noqa: E402
from test_v11_03 import LISTING, RecoverCase  # noqa: E402

from forensicsre.engines.disk import recover as engine  # noqa: E402


class OneRow(RecoverCase):
    def rows(self) -> dict:
        self.v2("c/RC-1/")                                              # gives the CSRF token
        rows = self.v2_json(f"c/RC-1/api/view?node=del:{LISTING}")[1]["rows"]
        return {("plan" if "plan" in r["path"].lower() else "pic"): r for r in rows}

    def press(self, fields):
        status, d = self.v2_post_json("c/RC-1/do/recover", dict(fields, fmt="json"))
        self.assertEqual(status, 200, d)
        self.assertIn("batch", d)
        return d["batch"]

    def done(self, bid):
        self.assertTrue(self.c.gui.v2_batches[bid].wait(120))
        status, res = self.v2_json(f"c/RC-1/api/recover/{bid}")
        self.assertEqual(status, 200, res)
        return res

    def custody(self) -> list:
        return [e["detail"] for e in self.case().custody.entries() if e["action"] == "files_recovered"]

    def test_one_row_is_a_job_with_the_record_of_recover_all(self):
        row = self.rows()["plan"]
        bid = self.press({"row": row["_row"]})
        res = self.done(bid)
        job = self.c.gui.jobs.get(self.c.gui.v2_batches[bid].jobs[0])
        self.assertEqual(job.argv, ["recover", "--case", "RC-1", "--evidence", "E001", f"--path={row['path']}",
                                    "--listing", LISTING])
        self.assertEqual((res["finished"], res["stopped"], res["recovered"], res["tried"]), (True, False, 1, 1))
        self.assertEqual(res["results"][0]["sha256"], hashlib.sha256(GONE).hexdigest())
        self.assertEqual(res["work_file"], "E001-recover-001.json")
        self.assertRegex(res["finding"], r"^F\d{4}$")
        self.assertIn("possibly overwritten", res["message"])
        self.done(self.press({"listing": LISTING, "all": "1"}))
        one, every = self.records()
        self.assertEqual(set(one), set(every))
        self.assertEqual(one["chosen_by"], every["chosen_by"])
        a, b = self.custody()
        self.assertEqual((set(a), a["chosen_by"], a["code"]), (set(b), b["chosen_by"], b["code"]))
        self.assertEqual(a["asked"], [row["path"]])

    def test_each_job_answers_with_its_own_work_file(self):
        rows = self.rows()
        first = self.press({"row": rows["plan"]["_row"]})
        second = self.press({"row": rows["pic"]["_row"]})
        self.done(second)
        a, b = self.done(first), self.done(second)
        self.assertEqual((a["results"][0]["sha256"], b["results"][0]["sha256"]),
                         (hashlib.sha256(GONE).hexdigest(), hashlib.sha256(PNG).hexdigest()))
        self.assertNotEqual(a["work_file"], b["work_file"])

    def test_a_job_that_wrote_nothing_does_not_claim_another_one(self):
        rows = self.rows()
        inside, go = threading.Event(), threading.Event()
        real = engine.FatVolume.recover

        def slow(volume, row):
            inside.set()
            self.assertTrue(go.wait(60))
            return real(volume, row)
        with mock.patch.object(engine.FatVolume, "recover", slow):
            first = self.press({"row": rows["plan"]["_row"]})
            self.assertTrue(inside.wait(60))
            second = self.press({"row": rows["pic"]["_row"]})           # waits behind the first one
            self.assertTrue(self.v2_post_json(f"batches/{second}/cancel")[1]["cancelled"])
            go.set()
            a = self.done(first)
            b = self.done(second)
        self.assertEqual(a["recovered"], 1)
        self.assertEqual((b["recovered"], b["tried"], b["stopped"]), (0, 0, True))
        self.assertIn("nothing was recovered or written", b["message"])
        self.assertEqual(custody_actions(self.root, "RC-1").count("files_recovered"), 1)


if __name__ == "__main__":
    unittest.main()
