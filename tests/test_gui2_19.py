"""GUI v2 round 3, item 3c (branch gui2-19): Recover in the GUI. A deleted entry shows a clear message and a Recover
button (never an empty tab); a volume offers "Recover all deleted files"; after recovery the row says "recovered"
with its SHA-256 and Hex, Text, Strings and Preview show the recovered copy. Same code as run.py recover."""
import hashlib
import json
import sys
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui2test import GONE, PNG, V2Case, custody_actions, demo_image, run_cli  # noqa: E402

LISTING = "E001-disk-001-fat-V1.json"


class Recover(V2Case):
    def setUp(self):
        super().setUp()
        self.img = self.tmp / "demo.img"
        self.img.write_bytes(demo_image())
        self.sha = hashlib.sha256(self.img.read_bytes()).hexdigest()
        run_cli(self.root, "init", "--case-id", "GR-1", "--examiner", "T", "--title", "Recover GUI", "--authorized")
        run_cli(self.root, "evidence", "add", str(self.img), "--case", "GR-1")
        self.assertEqual(run_cli(self.root, "analyze", "--case", "GR-1", "--evidence", "E001")[0], 0)

    def view(self, node):
        status, d = self.v2_json(f"c/GR-1/api/view?node={quote(node)}")
        self.assertEqual(status, 200, d)
        return d

    def detail(self, row, tab):
        return self.v2_json(f"c/GR-1/api/detail?row={quote(row)}&tab={tab}")

    def gone_row(self):
        d = self.view(f"del:{LISTING}")
        return next(r for r in d["rows"] if r["path"].endswith("one plan.txt"))

    def test_deleted_entry_message_and_button(self):
        r = self.gone_row()
        self.assertEqual(r["deleted"], "yes")
        status, d = self.detail(r["_row"], "meta")
        self.assertEqual(status, 200)
        self.assertEqual(d["group"], "listed")
        self.assertEqual(d["tabs"], ["meta", "custody"])
        self.assertIn("Recover copies", d["nocontent"])
        self.assertIn("possibly overwritten", d["nocontent"])
        self.assertEqual(d["recover"]["row"], r["_row"])
        self.assertFalse(d["recover"]["tried"])
        status, d = self.detail(r["_row"], "hex")                       # never an empty tab: not offered
        self.assertTrue(d.get("not_here"))

    def test_view_offers_recover_all(self):
        for node in (f"del:{LISTING}", f"dir:{LISTING}:/", "cat:deleted"):
            acts = self.view(node)["actions"]
            self.assertEqual([a["do"] for a in acts], ["recover"], node)
            self.assertEqual(acts[0]["listing"], LISTING)
            self.assertEqual(acts[0]["count"], 2)
        self.assertEqual(self.view("findings")["actions"], [])

    def recover_row(self, row):
        """1.2: one row is a job too; wait for it and read what it did."""
        status, res = self.v2_post_json("c/GR-1/do/recover", {"row": row, "fmt": "json"})
        self.assertEqual(status, 200, res)
        self.assertTrue(self.c.gui.v2_batches[res["batch"]].wait(120))
        return self.v2_json(f"c/GR-1/api/recover/{res['batch']}")

    def test_recover_one_then_tabs_show_the_copy(self):
        r = self.gone_row()
        status, res = self.recover_row(r["_row"])
        self.assertEqual(status, 200, res)
        self.assertEqual((res["recovered"], res["tried"]), (1, 1))
        self.assertEqual(res["results"][0]["sha256"], hashlib.sha256(GONE).hexdigest())
        self.assertIn("possibly overwritten", res["message"])
        self.assertEqual(self.gone_row()["deleted"], "yes, recovered")
        self.assertEqual(self.gone_row()["sha256"], hashlib.sha256(GONE).hexdigest())
        status, d = self.detail(r["_row"], "meta")
        self.assertEqual(d["group"], "file")
        self.assertIn("hex", d["tabs"])
        self.assertIn("preview", d["tabs"])                              # text content
        self.assertNotIn("recover", d)
        self.assertEqual(d["recovery"]["sha256"], hashlib.sha256(GONE).hexdigest())
        fields = dict(d["fields"])
        self.assertIn("recovered, possibly overwritten", fields["Recovered"])
        self.assertIn("(recovered copy)", fields["Content saved as"])
        status, d = self.detail(r["_row"], "hex")
        self.assertIn("47 47 47 47", d["text"])                          # "GGGG"
        status, d = self.detail(r["_row"], "text")
        self.assertTrue(d["text"].startswith("GGGG"))
        status, d = self.detail(r["_row"], "custody")
        self.assertIn("files_recovered", [e["action"] for e in d["entries"]])
        self.assertEqual(hashlib.sha256(self.img.read_bytes()).hexdigest(), self.sha)

    def test_recover_all_and_picture_preview(self):
        status, res = self.v2_post_json("c/GR-1/do/recover", {"listing": LISTING, "all": "1", "fmt": "json"})
        self.assertEqual(status, 200, res)
        self.assertTrue(self.c.gui.v2_batches[res["batch"]].wait(120))       # 1.1: "Recover all" is a job
        res = self.v2_json(f"c/GR-1/api/recover/{res['batch']}")[1]
        self.assertEqual((res["recovered"], res["tried"]), (2, 2))
        pic = next(r for r in self.view(f"del:{LISTING}")["rows"] if r["path"].endswith("IC.PNG"))
        status, d = self.detail(pic["_row"], "preview")
        self.assertEqual(d["kind"], "image")
        self.assertIn("blob", d["src"])
        saved = [x for x in (self.root / "cases" / "GR-1" / "work").rglob("R*.bin")]
        self.assertEqual(sorted(p.read_bytes() for p in saved), sorted([GONE, PNG]))
        for p in saved:
            self.assertIn("work", p.relative_to(self.root / "cases" / "GR-1").parts[0])
        self.assertEqual([r["saved"] for r in self.view("cat:deleted")["rows"] if r["kind"] == "deleted entry"],
                         ["recovered", "recovered"])

    def test_same_result_as_run_py(self):
        r = self.gone_row()
        status, res = self.recover_row(r["_row"])
        code, out = run_cli(self.root, "recover", "--case", "GR-1", "--evidence", "E001", "--path", r["path"])
        self.assertEqual(code, 0, out)
        self.assertIn(res["results"][0]["sha256"], out)
        work = self.root / "cases" / "GR-1" / "work"
        a = json.loads((work / "E001-recover-001.json").read_text(encoding="utf-8"))["results"]
        b = json.loads((work / "E001-recover-002.json").read_text(encoding="utf-8"))["results"]
        strip = lambda rs: [{k: v for k, v in x.items() if k != "stored_as"} for x in rs]   # noqa: E731
        self.assertEqual(strip(a), strip(b))
        acts = custody_actions(self.root, "GR-1")
        self.assertEqual(acts.count("files_recovered"), 2)

    def test_refusals(self):
        live = next(r for r in self.view(f"dir:{LISTING}:/DOCS")["rows"] if r["name"] == "alpha report.txt")
        status, d = self.v2_post_json("c/GR-1/do/recover", {"row": live["_row"], "fmt": "json"})
        self.assertEqual(status, 400)
        self.assertIn("Only a deleted file entry", d["error"])
        for fields in ({"row": "file:../../x.json:1"}, {"row": "f:F0001"}, {"listing": "../custody.jsonl", "all": "1"},
                       {"listing": LISTING}, {}):
            status, d = self.v2_post_json("c/GR-1/do/recover", dict(fields, fmt="json"))
            self.assertEqual(status, 400, fields)
        status, d = self.v2_post_json("c/GR-1/do/recover", {"listing": "E001-disk-001-fat-V9.json", "all": "1",
                                                              "fmt": "json"})
        self.assertEqual(status, 400)
        self.assertNotIn("files_recovered", custody_actions(self.root, "GR-1"))
        self.assertFalse((self.root / "cases" / "GR-1" / "work" / "E001-recover-001").exists())

    def test_without_csrf_refused(self):
        r = self.gone_row()
        status, _ = self.v2_post("c/GR-1/do/recover", {"row": r["_row"]}, csrf=False)
        self.assertIn(status, (400, 403))
        self.assertNotIn("files_recovered", custody_actions(self.root, "GR-1"))

    def test_script_has_the_buttons(self):
        status, js = self.v2("static/app.js")
        self.assertEqual(status, 200)
        for s in ('"do/recover"', '"data-do": "recover"', '"recover-all"', "view-actions", "Recover again"):
            self.assertIn(s, js)
        status, page = self.v2("c/GR-1/")
        self.assertIn('id="view-actions"', page)
