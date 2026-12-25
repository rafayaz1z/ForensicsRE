"""GUI v2 step 11 (branch gui2-11): the timeline after analyses. Choose analyses has "Make the timeline afterwards"
(ticked by default): when a disk or pictures analysis is ticked, the batch ends with run.py timeline. When the timeline
is older than the last disk or pictures analysis (or missing), the finished batch, the Case overview and the API offer
"Make timeline now"."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from builders import build_pe  # noqa: E402
from gui2test import V2Case, demo_image, run_cli  # noqa: E402


class TimelineOffer(V2Case):
    def setUp(self):
        super().setUp()
        img = self.tmp / "laptop.001"
        img.write_bytes(demo_image())
        pe = self.tmp / "tool.exe"
        pe.write_bytes(build_pe(imports=[("ws2_32.dll", ["connect"])]))
        run_cli(self.root, "init", "--case-id", "TL-1", "--examiner", "T", "--authorized")
        run_cli(self.root, "evidence", "add", str(img), "--case", "TL-1")
        run_cli(self.root, "evidence", "add", str(pe), "--case", "TL-1")

    def start(self, fields):
        status, where = self.v2_post("c/TL-1/analyses/start", fields)
        self.assertEqual(status, 303, where)
        b = self.c.gui.v2_batches[where.rsplit("batch=", 1)[-1]]
        self.assertTrue(b.wait(300))
        return b

    def actions(self):
        return [json.loads(x)["action"] for x in (self.root / "cases/TL-1/custody.jsonl").read_text(encoding="utf-8").splitlines()]

    def test_form_has_the_box_ticked(self):
        text = self.v2("c/TL-1/analyses")[1]
        self.assertIn('name="timeline" value="on" checked', text)
        self.assertIn('name="timeline_choice" value="1"', text)
        self.assertIn("Make the timeline afterwards", text)

    def test_timeline_added_after_disk_analysis(self):
        self.assertTrue(self.v2_json("c/TL-1/api/timeline")[1]["due"] is False)       # nothing to read yet
        b = self.start({"pick": "E001:disk", "timeline": "on", "timeline_choice": "1"})
        self.assertEqual([s[1][0] for s in b.steps], ["analyze", "timeline"])
        self.assertEqual(b.steps[-1][1], ["timeline", "--case", "TL-1"])
        self.assertEqual(b.status, "done")
        self.assertEqual(self.actions()[-1], "timeline_built")
        d = self.v2_json("c/TL-1/api/timeline")[1]
        self.assertFalse(d["due"], d)
        self.assertNotIn("Make timeline now", self.v2(f"jobs?batch={b.id}")[1])

    def test_unticked_or_no_disk_means_no_timeline_and_an_offer(self):
        b = self.start({"pick": "E001:disk", "timeline_choice": "1"})                   # box unticked
        self.assertEqual([s[1][0] for s in b.steps], ["analyze"])
        d = self.v2_json("c/TL-1/api/timeline")[1]
        self.assertTrue(d["due"])
        self.assertIn("no timeline yet", d["reason"])
        self.assertIn("Make timeline now", self.v2(f"jobs?batch={b.id}")[1])
        self.assertIn("Make timeline now", self.v2("c/TL-1/home")[1])
        b2 = self.start({"pick": "E002:programs_malware", "timeline": "on", "timeline_choice": "1"})
        self.assertEqual([s[1][0] for s in b2.steps], ["analyze"])                     # programs give no times
        status, d = self.v2_post_json("c/TL-1/do/timeline", {"fmt": "json"})
        self.assertTrue(self.c.gui.v2_batches[d["batch"]].wait(120))
        self.assertFalse(self.v2_json("c/TL-1/api/timeline")[1]["due"])
        self.assertNotIn("Make timeline now", self.v2("c/TL-1/home")[1])
        self.start({"pick": "E001:disk", "timeline_choice": "1"})                      # a newer disk analysis
        d = self.v2_json("c/TL-1/api/timeline")[1]
        self.assertTrue(d["due"])
        self.assertIn("older than", d["reason"])

    def test_old_clients_without_the_choice_get_no_timeline(self):
        b = self.start({"pick": "E001:disk"})
        self.assertEqual([s[1][0] for s in b.steps], ["analyze"])


if __name__ == "__main__":
    unittest.main()
