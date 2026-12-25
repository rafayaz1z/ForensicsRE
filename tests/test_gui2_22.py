"""GUI v2 round 3, item 6 (branch gui2-22): the recovery finding's items as a table linked to the tree, "Analyze this
file" on a recovered copy labels it as recovered, and the round 3 screens are in the screenshot list and on disk."""
import json
import sys
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui2test import V2Case, demo_image, run_cli  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
LISTING = "E001-disk-001-fat-V1.json"


class RoundThree(V2Case):
    def setUp(self):
        super().setUp()
        img = self.tmp / "demo.img"
        img.write_bytes(demo_image())
        run_cli(self.root, "init", "--case-id", "R3-1", "--examiner", "T", "--title", "Round 3", "--authorized")
        run_cli(self.root, "evidence", "add", str(img), "--case", "R3-1")
        self.assertEqual(run_cli(self.root, "analyze", "--case", "R3-1", "--evidence", "E001")[0], 0)
        code, out = run_cli(self.root, "recover", "--case", "R3-1", "--evidence", "E001", "--all")
        self.assertEqual(code, 0, out)
        self.fid = out.split("Finding saved: ")[1].split()[0]

    def test_recovery_finding_items_link_to_the_tree(self):
        status, d = self.v2_json(f"c/R3-1/api/detail?row={quote('f:' + self.fid)}&tab=finding")
        self.assertEqual(status, 200, d)
        s = d["structure"]
        self.assertEqual(len(s["items"]), 2)
        rows = {r["path"]: r["_row"] for r in json.loads(self.v2(f"c/R3-1/api/view?node={quote('del:' + LISTING)}")[1])["rows"]}
        for it in s["items"]:
            self.assertIn(it["path"], rows)
            self.assertEqual(it["row"], rows[it["path"]], it)
            self.assertIn("recovered, possibly overwritten", it["detail"])

    def test_analyze_recovered_copy_is_labelled(self):
        rows = json.loads(self.v2(f"c/R3-1/api/view?node={quote('del:' + LISTING)}")[1])["rows"]
        gone = next(r for r in rows if r["path"].endswith("one plan.txt"))
        status, res = self.v2_post_json("c/R3-1/files/analyze", {"row": gone["_row"], "fmt": "json"})
        self.assertEqual(status, 200, res)
        b = self.c.gui.v2_batches[res["batch"]]
        self.assertTrue(b.wait(120))
        ev = json.loads((self.root / "cases" / "R3-1" / "evidence.json").read_text(encoding="utf-8"))
        self.assertIn("recovered (possibly overwritten, confidence low) from E001", ev[-1]["note"])

    def test_screens_listed_and_taken(self):
        sys.path.insert(0, str(REPO / "lab"))
        import gui2_screenshots as shots
        names = [s[0] for s in shots.screens({"raw": "A", "e01": "B", "limits": "C", "recovery_finding": "F0001"})]
        for n in ("26-deleted-entry-recover", "27-recovered-copy-text", "28-recovered-metadata",
                  "29-recover-all-deleted", "30-export-and-download", "31-recovery-finding-items",
                  "32-extract-live-file"):
            self.assertIn(n, names)
            self.assertTrue((REPO / "docs" / "gui2" / f"{n}.png").is_file(), n)
        walk = (REPO / "docs" / "GUI2_WALKTHROUGH.md").read_text(encoding="utf-8")
        for s in ("Recover all deleted files", "manifest.csv", "run.py recover", "run.py export", "run.py extract",
                  "possibly overwritten"):
            self.assertIn(s, walk)
