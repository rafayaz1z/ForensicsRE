"""1.2 step 1 (G70): the classic GUI's Analyze page pre-ticks Windows Activity for jump lists and Recycle Bin records
($I files), with the same rule as the workbench, and one button runs what is ticked."""
import re
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui2test import V2Case, findings, run_cli  # noqa: E402
from test_v11_01 import samples  # noqa: E402

BOX = re.compile(r'<input type="checkbox" name="pick" value="(E\d+)"( checked)?>')


class ClassicTicks(V2Case):
    def setUp(self):
        super().setUp()
        run_cli(self.root, "init", "--case-id", "JL-1", "--examiner", "T", "--title", "Types", "--authorized")
        types = samples()
        for name, data in (("auto.bin", types["auto.bin"][0]), ("record.bin", types["record10.bin"][0]),
                           ("notes.bin", b"just text\n")):
            (self.tmp / name).write_bytes(data)
            self.assertEqual(run_cli(self.root, "evidence", "add", str(self.tmp / name), "--case", "JL-1")[0], 0)

    def page(self):
        status, text = self.c.get("c/JL-1/analyze")
        self.assertEqual(status, 200)
        return text

    def press(self, picks):
        self.page()                                                  # gives the CSRF token
        return self.c.post("c/JL-1/do/analyze_ticked", {"pick": picks} if picks else {})

    def settle(self, count):
        end = time.monotonic() + 120
        while time.monotonic() < end:
            jobs = list(self.c.gui.jobs.items.values())
            if len(jobs) >= count and all(j.finished for j in jobs):
                return sorted(jobs, key=lambda j: j.id)
            time.sleep(0.05)
        self.fail("the jobs did not finish")

    def test_the_two_types_are_ticked_like_in_the_workbench(self):
        text = self.page()
        self.assertEqual(BOX.findall(text), [("E001", " checked"), ("E002", " checked")])
        plan = self.v2_json("c/JL-1/api/analyses")[1]["evidence"]
        self.assertEqual([e["id"] for e in plan if e["ticked"] == ["windows_activity"]], ["E001", "E002"])

    def test_the_button_runs_run_py_for_each_ticked_item_and_then_does_not_tick_it(self):
        status, where = self.press(["E001", "E002"])
        self.assertEqual(status, 303, where)
        jobs = self.settle(2)
        self.assertEqual([j.argv for j in jobs], [["analyze", "--case", "JL-1", "--evidence", e, "--addon", "windows_activity"]
                                                  for e in ("E001", "E002")])
        self.assertEqual([j.status for j in jobs], ["done", "done"], [j.output() for j in jobs])
        self.assertEqual({d["evidence_id"] for d in findings(self.root, "JL-1") if d["source"] == "windows_activity"},
                         {"E001", "E002"})
        self.assertEqual(BOX.findall(self.page()), [])

    def test_one_ticked_item_goes_to_its_job_page(self):
        status, where = self.press(["E002"])
        self.assertEqual(status, 303, where)
        self.assertRegex(where, r"/jobs/J\d+$")
        self.settle(1)
        self.assertEqual(BOX.findall(self.page()), [("E001", " checked")])

    def test_refusals_start_nothing(self):
        for picks in ([], ["E003"], ["E001", "E009"]):
            status, text = self.press(picks)
            self.assertEqual(status, 400, picks)
        self.assertEqual(len(self.c.gui.jobs.items), 0)


if __name__ == "__main__":
    unittest.main()
