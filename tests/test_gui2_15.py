"""GUI v2 step 15 (branch gui2-15): the detail tabs depend on the row type. A finding shows Finding, Metadata and
Custody; a file with content shows Hex, Text, Strings, Metadata and Custody, plus Preview only for pictures, PDF and
text and Code only for programs; a listed-only entry shows Metadata and Custody and says why there is no content.
api/detail answers with the tabs of the row and its group; a tab that does not fit is not served. The script
remembers the last tab per group (localStorage "fre-tab:<group>")."""
import sys
import unittest
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from builders import build_pe  # noqa: E402
from gui2test import V2Case, demo_image, run_cli  # noqa: E402
from test_gui2_03 import LISTING  # noqa: E402


class Tabs(V2Case):
    def setUp(self):
        super().setUp()
        img = self.tmp / "demo.img"
        img.write_bytes(demo_image())
        pe = self.tmp / "tool.exe"
        pe.write_bytes(build_pe(imports=[("kernel32.dll", ["CreateFileA"])]))
        run_cli(self.root, "init", "--case-id", "TB-1", "--examiner", "T", "--authorized")
        run_cli(self.root, "evidence", "add", str(img), "--case", "TB-1")
        run_cli(self.root, "evidence", "add", str(pe), "--case", "TB-1")
        self.assertEqual(run_cli(self.root, "analyze", "--case", "TB-1", "--evidence", "E001", "--carve")[0], 0)
        self.assertEqual(run_cli(self.root, "analyze", "--case", "TB-1", "--evidence", "E002")[0], 0)

    def detail(self, row, tab="meta"):
        status, d = self.v2_json(f"c/TB-1/api/detail?row={quote(row)}&tab={tab}")
        self.assertEqual(status, 200, d)
        return d

    def rows(self, path):
        d = self.v2_json(f"c/TB-1/api/view?node={quote(f'dir:{LISTING}:{path}')}&size=200")[1]
        return {r["name"]: r["_row"] for r in d["rows"]}

    def test_finding_rows(self):
        d = self.detail("f:F0001", "finding")
        self.assertEqual((d["group"], d["tabs"]), ("finding", ["finding", "meta", "custody"]))
        self.assertIn("finding", d)
        d = self.detail("f:F0001", "hex")                       # not a finding's tab: not served
        self.assertTrue(d["not_here"])
        self.assertNotIn("text", d)

    def test_file_rows_by_content(self):
        rows = self.rows("/DOCS")
        d = self.detail(rows["alpha report.txt"])
        self.assertEqual((d["group"], d["tabs"]), ("file", ["hex", "text", "strings", "meta", "preview", "custody"]))
        d = self.detail(rows["b.bin"])
        self.assertEqual(d["tabs"], ["hex", "text", "strings", "meta", "custody"])
        d = self.detail("ev:E002")
        self.assertEqual((d["group"], d["tabs"]), ("file", ["hex", "text", "strings", "meta", "code", "custody"]))
        carved = self.v2_json("c/TB-1/api/view?node=cat:deleted")[1]["rows"]
        png = next(r["_row"] for r in carved if str(r.get("_row", "")).startswith("carved:"))
        d = self.detail(png)
        self.assertIn("preview", d["tabs"])
        self.assertNotIn("code", d["tabs"])
        self.assertNotIn("finding", d["tabs"])

    def test_listed_only_entry_says_why(self):
        rows = self.rows("/DOCS")
        gone = next(r for n, r in rows.items() if n not in ("alpha report.txt", "b.bin"))
        d = self.detail(gone, "hex")
        self.assertEqual((d["group"], d["tabs"]), ("listed", ["meta", "custody"]))
        self.assertTrue(d["not_here"])
        self.assertIn("listed only", d["nocontent"])
        d = self.detail(gone, "meta")
        self.assertIn("listed only", d["nocontent"])
        self.assertTrue(d["fields"])

    def test_record_rows_and_script(self):
        d = self.detail("cu:1")
        self.assertEqual((d["group"], d["tabs"]), ("record", ["meta", "custody"]))
        js = self.v2("static/app.js")[1]
        self.assertIn('"fre-tab:" + ', js)
        self.assertNotIn('localStorage.getItem("fre-tab")', js)
        self.assertNotIn('localStorage.setItem("fre-tab",', js)
        page = self.v2("c/TB-1/?row=f:F0001")[1]
        self.assertIn('data-start-tab="finding"', page)


if __name__ == "__main__":
    unittest.main()
