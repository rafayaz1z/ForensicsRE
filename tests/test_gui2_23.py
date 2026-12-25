"""GUI v2, report round (branch gui2-23): four fixes. (1) NTFS rows (recovered ones too) show the listed size and times;
(2) the sidebar counts are refreshed after jobs, recover, export, extract and download; (3) with no row chosen only
the "Choose a row" message shows, no tabs; (4) the recovery finding names the code that made it and its version."""
import json
import sys
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ntfs_builders as NB  # noqa: E402
from gui2test import V2Case, demo_image, run_cli  # noqa: E402

from forensicsre import __version__  # noqa: E402


class Fixes(V2Case):
    def make(self, cid, data):
        img = self.tmp / f"{cid}.img"
        img.write_bytes(data)
        run_cli(self.root, "init", "--case-id", cid, "--examiner", "T", "--title", "Fixes", "--authorized")
        run_cli(self.root, "evidence", "add", str(img), "--case", cid)
        self.assertEqual(run_cli(self.root, "analyze", "--case", cid, "--evidence", "E001")[0], 0)

    def rows(self, cid, node):
        return json.loads(self.v2(f"c/{cid}/api/view?node={quote(node)}")[1])["rows"]

    def fields(self, cid, row):
        d = json.loads(self.v2(f"c/{cid}/api/detail?row={quote(row)}&tab=meta")[1])
        return dict(d["fields"])

    def test_ntfs_size_and_times_live_and_recovered(self):
        self.make("FX-1", NB.sample().build())
        listing = "E001-disk-001-ntfs-V1.json"
        rows = {r["name"]: r for r in self.rows("FX-1", f"del:{listing}") + self.rows("FX-1", "search") or []}
        gone = next(r for r in self.rows("FX-1", f"del:{listing}") if r["name"] == "gone.txt")
        self.assertEqual(gone["size"], 50)
        self.assertNotEqual(gone["modified"], "")
        f = self.fields("FX-1", gone["_row"])
        self.assertEqual(str(f["Size"]), "50")
        self.assertIn("modified", f["Times"])
        code, out = run_cli(self.root, "recover", "--case", "FX-1", "--evidence", "E001", "--path", gone["path"])
        self.assertEqual(code, 0, out)
        f = self.fields("FX-1", gone["_row"])
        self.assertEqual(str(f["Size"]), "50")
        self.assertIn("modified", f["Times"])
        self.assertIn("recovered, possibly overwritten", f["Recovered"])
        lst = json.loads((self.root / "cases" / "FX-1" / "work" / listing).read_text(encoding="utf-8"))
        rec = next(r for r in lst["records"] if (r.get("names") or [""])[0] == "big.bin")
        self.assertEqual(rec["content_size"], 256 * 40)
        del rows

    def test_recovery_finding_made_by(self):
        self.make("FX-2", demo_image())
        code, out = run_cli(self.root, "recover", "--case", "FX-2", "--evidence", "E001", "--all")
        fid = out.split("Finding saved: ")[1].split()[0]
        d = json.loads(self.v2(f"c/FX-2/api/detail?row=f:{fid}&tab=finding")[1])
        how = d["finding"]["made_by"] if "made_by" in d.get("finding", {}) else d.get("made_by") or d.get("how")
        text = json.dumps(d)
        self.assertIn("recovery (forensicsre/core/recover.py)", text)
        self.assertIn(__version__, json.dumps(how) if how else text)

    def test_tabs_hidden_without_a_row_and_counts_refresh_in_script(self):
        self.make("FX-3", demo_image())
        page = self.v2("c/FX-3/?node=custody")[1]
        self.assertEqual(page.count('role="tab"'), 8)
        for t in ("hex", "finding", "custody"):
            self.assertRegex(page, rf'data-tab="{t}"[^>]* hidden>')
        js = self.v2("static/app.js")[1]
        self.assertIn("showTabs([])", js)
        self.assertIn("refreshCounts", js)
        self.assertIn("setTimeout(refreshCounts, 1500)", js)
        for after in ("Not recovered.", "Not exported.", "Not extracted."):
            i = js.index(after)
            self.assertIn("refreshCounts()", js[i - 400:i + 300], after)
        self.assertIn('"fre-jobs"', js)

    def test_tree_counts_answer_the_refresh(self):
        self.make("FX-4", demo_image())
        top = {n["id"]: n["count"] for n in json.loads(self.v2("c/FX-4/api/tree?node=")[1])["nodes"]}
        before = top["custody"]
        run_cli(self.root, "recover", "--case", "FX-4", "--evidence", "E001", "--all")
        top = {n["id"]: n["count"] for n in json.loads(self.v2("c/FX-4/api/tree?node=")[1])["nodes"]}
        self.assertEqual(top["custody"], before + 1)
        n_custody = len((self.root / "cases" / "FX-4" / "custody.jsonl").read_text(encoding="utf-8").splitlines())
        self.assertEqual(top["custody"], n_custody)
