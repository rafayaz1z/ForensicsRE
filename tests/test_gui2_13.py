"""GUI v2 step 13 (branch gui2-13): the files in the Data sources tree. Folder nodes give their counts (files,
folders, deleted, all directly inside) and an icon; file rows carry a kind by name (folder, picture, program, archive,
document, file) and a deleted mark; "Analyze this file" adds the saved copy of an extracted file as a new data source
(run.py evidence add, with a note naming where it came from) and opens Choose analyses with the rule table's
suggestions. Folders, deleted entries and files whose content was not saved are refused with the reason."""
import json
import sys
import unittest
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui2test import V2Case, demo_image, run_cli  # noqa: E402
from test_gui2_03 import LISTING  # noqa: E402


class Files(V2Case):
    def setUp(self):
        super().setUp()
        img = self.tmp / "demo.img"
        img.write_bytes(demo_image())
        run_cli(self.root, "init", "--case-id", "FI-1", "--examiner", "T", "--authorized")
        run_cli(self.root, "evidence", "add", str(img), "--case", "FI-1")
        self.assertEqual(run_cli(self.root, "analyze", "--case", "FI-1", "--evidence", "E001", "--carve")[0], 0)

    def tree(self, node):
        status, d = self.v2_json(f"c/FI-1/api/tree?node={quote(node)}")
        self.assertEqual(status, 200, d)
        return {n["id"]: n for n in d["nodes"]}

    def files(self, path="/DOCS"):
        status, d = self.v2_json(f"c/FI-1/api/view?node={quote(f'dir:{LISTING}:{path}')}&size=200")
        self.assertEqual(status, 200, d)
        return {r["name"]: r for r in d["rows"]}

    def test_tree_counts_icons_and_deleted(self):
        vol = self.tree("ev:E001")[f"dir:{LISTING}:/"]
        self.assertEqual(vol["icon"], "disk")
        # gui2-27: a volume counts what its table shows (the top folder); the whole volume is in its title and in
        # the node "Deleted entries" beside it
        self.assertGreaterEqual(int(vol["title"].split("; ")[1].split(" entries")[0]), vol["count"])
        self.assertGreaterEqual(self.tree("ev:E001")[f"del:{LISTING}"]["count"], 2)
        docs = self.tree(f"dir:{LISTING}:/")[f"dir:{LISTING}:/DOCS"]
        self.assertEqual((docs["files"], docs["folders"], docs["deleted"]), (3, 0, 1))
        self.assertEqual(docs["count"], 3)
        self.assertEqual(docs["icon"], "folder")
        self.assertIn("3 files, 0 folders directly inside; 1 deleted", docs["title"])
        page = self.v2("c/FI-1/")[1]
        self.assertIn('id="icon-set"', page)
        for name in ("folder", "file", "picture", "program", "archive", "document", "disk", "trash"):
            self.assertIn(f'data-icon="{name}"', page)

    def test_rows_have_kind_and_deleted_mark(self):
        rows = self.files()
        self.assertEqual(rows["alpha report.txt"]["kind"], "document")
        self.assertEqual(rows["b.bin"]["kind"], "file")
        gone = next(r for n, r in rows.items() if "plan" in n.lower() or n.lower().startswith("_one") or r["deleted"] == "yes")
        self.assertEqual(gone["deleted"], "yes")
        self.assertTrue(gone["_deleted"])
        self.assertFalse(rows["alpha report.txt"].get("_deleted"))
        root = self.files("/")
        self.assertEqual(root["DOCS"]["kind"], "folder")
        self.assertEqual(next(r for r in root.values() if r["name"].upper().endswith(".PNG"))["kind"], "picture")
        status, d = self.v2_json(f"c/FI-1/api/detail?row={quote(rows['alpha report.txt']['_row'])}&tab=meta")
        self.assertTrue(d["analyze"], d)
        status, d = self.v2_json(f"c/FI-1/api/detail?row={quote(gone['_row'])}&tab=meta")
        self.assertFalse(d["analyze"])

    def test_analyze_this_file_adds_it_and_opens_choose_analyses(self):
        row = self.files()["alpha report.txt"]
        before = len(json.loads((self.root / "cases/FI-1/evidence.json").read_text(encoding="utf-8")))
        status, d = self.v2_post_json("c/FI-1/files/analyze", {"row": row["_row"], "fmt": "json"})
        self.assertEqual(status, 200, d)
        self.assertIn(f"/v2/c/FI-1/analyses?batch={d['batch']}", d["next"])
        b = self.c.gui.v2_batches[d["batch"]]
        self.assertTrue(b.wait(60))
        self.assertEqual(b.status, "done")
        argv = b.steps[0][1]
        self.assertEqual(argv[:2], ["evidence", "add"])
        self.assertTrue(Path(argv[2]).is_file())
        self.assertIn("work", Path(argv[2]).parts)
        ev = json.loads((self.root / "cases/FI-1/evidence.json").read_text(encoding="utf-8"))
        self.assertEqual(len(ev), before + 1)
        new = ev[-1]
        self.assertEqual(new["sha256"], row["sha256"])
        self.assertIn("extracted from E001", new["note"])
        self.assertIn("/DOCS/alpha report.txt", new["note"])
        text = self.v2(f"c/FI-1/analyses?batch={d['batch']}")[1]
        self.assertIn(new["id"], text)
        status, d2 = self.v2_post_json("c/FI-1/files/analyze", {"row": row["_row"], "fmt": "json"})   # again
        self.assertEqual(status, 400)
        self.assertIn(f"already data source {new['id']}", d2["error"])

    def test_refusals(self):
        rows = self.files()
        gone = next(r for r in rows.values() if r["deleted"] == "yes")
        for row, why in ((gone["_row"], "not saved"), (self.files("/")["DOCS"]["_row"], "folder"),
                         ("f:F0001", "Only a file"), ("file:nope:1", "not known")):
            status, d = self.v2_post_json("c/FI-1/files/analyze", {"row": row, "fmt": "json"})
            self.assertEqual(status, 400, (row, d))
            self.assertIn(why, d["error"])
        self.assertEqual(self.v2_post_json("c/NOPE-1/files/analyze", {"row": gone["_row"], "fmt": "json"})[0], 404)


if __name__ == "__main__":
    unittest.main()
