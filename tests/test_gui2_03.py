"""GUI v2 step 3 (branch gui2-03): the main window in three panes: the tree (data sources with volumes, folders and
deleted entries; results by category; timeline; reports), the table (sortable, filterable, searchable, paged) and
the detail tabs (Hex, Text, Strings, Metadata, Preview, Code, Finding, Custody). Read only; equal to run.py's files."""
import hashlib
import json
import sys
import unittest
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui2test import A_TXT, PNG, V2Case, demo_image, run_cli, titles  # noqa: E402

LISTING = "E001-disk-001-fat-V1.json"


class Analysed(V2Case):
    """A case made with run.py (init, evidence add, analyze --carve, timeline, report) and read through v2."""

    def setUp(self):
        super().setUp()
        self.img = self.tmp / "demo.img"
        self.img.write_bytes(demo_image())
        run_cli(self.root, "init", "--case-id", "WB-1", "--examiner", "T", "--title", "Workbench", "--authorized")
        run_cli(self.root, "evidence", "add", str(self.img), "--case", "WB-1")
        self.assertEqual(run_cli(self.root, "analyze", "--case", "WB-1", "--evidence", "E001", "--carve")[0], 0)
        self.assertEqual(run_cli(self.root, "timeline", "--case", "WB-1")[0], 0)
        self.assertEqual(run_cli(self.root, "report", "--case", "WB-1", "--format", "html")[0], 0)

    def view(self, node, **q):
        qs = "&".join(f"{k}={quote(str(v))}" for k, v in {"node": node, **q}.items())
        status, d = self.v2_json(f"c/WB-1/api/view?{qs}")
        self.assertEqual(status, 200, d)
        return d

    def detail(self, row, tab, **q):
        qs = "&".join(f"{k}={quote(str(v))}" for k, v in {"row": row, "tab": tab, **q}.items())
        return self.v2_json(f"c/WB-1/api/detail?{qs}")

    def row_of(self, d, col, value):
        return next(r for r in d["rows"] if r.get(col) == value)


class MainWindow(Analysed):
    def test_three_panes_tree_and_tabs(self):
        status, text = self.v2("c/WB-1/")
        self.assertEqual(status, 200)
        for want in ('id="pane-tree"', 'id="pane-table"', 'id="pane-detail"', 'role="separator"', "Data sources",
                     "Findings", "Programs", "Pictures", "Deleted and carved", "Windows traces", "Web history", "Network",
                     "Archives and documents", "Vulnerabilities", "Timeline", "Reports", "Custody log",
                     ">Hex<", ">Text<", ">Strings<", ">Metadata<", ">Preview<", ">Code<", ">Finding<", ">Custody<",
                     "E001", "demo.img", 'id="gsearch"', "Add Data Source"):
            self.assertTrue(want in text, want)
        n = len(titles(self.root, "WB-1"))
        self.assertIn(f"{n} findings", text)
        self.assert_no_outside_links(text)

    def test_tree_children(self):
        status, d = self.v2_json("c/WB-1/api/tree")
        self.assertEqual(status, 200)
        ids = [n["id"] for n in d["nodes"]]
        for want in ("sources", "findings", "cat:programs", "cat:deleted", "timeline", "reports", "custody"):
            self.assertIn(want, ids)
        status, d = self.v2_json("c/WB-1/api/tree?node=ev:E001")
        vol = next(n for n in d["nodes"] if n["id"] == f"dir:{LISTING}:/")
        self.assertIn("FAT16", vol["label"])
        status, d = self.v2_json(f"c/WB-1/api/tree?node={quote(f'dir:{LISTING}:/')}")
        self.assertIn(f"dir:{LISTING}:/DOCS", [n["id"] for n in d["nodes"]])

    def test_findings_table_sort_filter_page(self):
        found = [json.loads(x) for x in (self.root / "cases/WB-1/findings.jsonl").read_text(encoding="utf-8").splitlines()]
        d = self.view("findings")
        self.assertEqual(d["total"], len(found))
        self.assertEqual(sorted(r["id"] for r in d["rows"]), sorted(f["id"] for f in found))
        self.assertEqual([c["key"] for c in d["columns"]][:3], ["id", "severity", "title"])
        d = self.view("findings", sort="id", dir="desc")
        self.assertEqual(d["rows"][0]["id"], max(f["id"] for f in found))
        d = self.view("findings", size=2, page=2)
        self.assertEqual((len(d["rows"]), d["page"], d["pages"]), (2, 2, (len(found) + 1) // 2))
        d = self.view("findings", filter="carv")
        self.assertTrue(d["rows"] and all("carv" in json.dumps(r).lower() for r in d["rows"]))
        hi = [f for f in found if f["severity"] in ("high", "critical")]
        self.assertEqual(self.view("findings:high")["total"], len([f for f in found if f["severity"] == "high"]))
        self.assertGreaterEqual(len(found), len(hi))

    def test_folders_deleted_carved_timeline_custody_reports(self):
        listing = json.loads((self.root / "cases/WB-1/work" / LISTING).read_text(encoding="utf-8"))
        d = self.view(f"dir:{LISTING}:/DOCS")
        names = sorted(r["name"] for r in d["rows"])
        self.assertEqual(names, sorted(e["name"] for e in listing["entries"] if e["path"].startswith("/DOCS/")))
        d = self.view("cat:deleted")
        self.assertEqual(sum(1 for r in d["rows"] if r["kind"] == "deleted entry"),
                         sum(1 for e in listing["entries"] if e["deleted"]))
        carved = [r for r in d["rows"] if r["kind"] == "carved"]
        self.assertEqual(len(carved), 1)
        self.assertEqual(carved[0]["sha256"], hashlib.sha256(PNG).hexdigest())
        self.assertEqual(self.view("timeline")["total"], 5)
        lines = (self.root / "cases/WB-1/custody.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(self.view("custody")["total"], len(lines))
        d = self.view("reports")
        self.assertEqual(d["total"], 1)
        self.assertIn("report.html", json.dumps(d["rows"]))
        d = self.view("sources")
        self.assertEqual(d["rows"][0]["sha256"], hashlib.sha256(self.img.read_bytes()).hexdigest())

    def test_global_search(self):
        d = self.view("search", q="alpha report")
        kinds = {r["kind"] for r in d["rows"]}
        self.assertIn("file", kinds)
        self.assertTrue(any(r.get("path") == "/DOCS/alpha report.txt" for r in d["rows"]))
        status, text = self.v2("c/WB-1/?q=alpha")
        self.assertEqual(status, 200)
        self.assertTrue('data-start-node="search"' in text)
        self.assertEqual(self.view("search", q="")["total"], 0)
        text = self.v2("c/WB-1/?node=reports")[1]
        self.assertTrue('data-start-node="reports"' in text and "/v2/c/WB-1/?node=reports" in text)
        text = self.v2("c/WB-1/?node=../../x")[1]
        self.assertTrue('data-start-node="findings"' in text)

    def test_detail_tabs_of_a_file(self):
        d = self.view(f"dir:{LISTING}:/DOCS")
        row = self.row_of(d, "name", "alpha report.txt")["_row"]
        status, h = self.detail(row, "hex")
        self.assertEqual(status, 200, h)
        self.assertIn("61 6c 70 68 61", h["text"])
        self.assertEqual(h["size"], len(A_TXT))
        status, t = self.detail(row, "text")
        self.assertIn("meeting at the old harbour", t["text"])
        status, s = self.detail(row, "strings")
        self.assertIn("meeting at the old harbour", json.dumps(s["strings"]))
        status, m = self.detail(row, "meta")
        self.assertIn(hashlib.sha256(A_TXT).hexdigest(), json.dumps(m))
        status, p = self.detail(row, "preview")
        self.assertEqual(p["kind"], "text")
        status, c = self.detail(row, "custody")
        self.assertEqual(status, 200)
        self.assertTrue(any(e["action"] == "analysis_completed" or "analy" in e["action"] for e in c["entries"]), c)
        status, h2 = self.detail(row, "hex", off=16)
        self.assertTrue(h2["text"].startswith("00000010"))

    def test_detail_of_carved_picture_and_blob(self):
        carved = next(r for r in self.view("cat:deleted")["rows"] if r["kind"] == "carved")
        status, p = self.detail(carved["_row"], "preview")
        self.assertEqual(p["kind"], "image", p)
        status, headers, blob = self.c.get_bytes(f"v2/c/WB-1/blob?row={quote(carved['_row'])}")
        self.assertEqual(status, 200)
        self.assertEqual(blob, PNG)
        self.assertEqual(headers["Content-Type"], "image/png")
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        alpha = self.row_of(self.view(f"dir:{LISTING}:/DOCS"), "name", "alpha report.txt")["_row"]
        self.assertEqual(self.c.get(f"v2/c/WB-1/blob?row={quote(alpha)}")[0], 400)     # not a picture: not sent

    def test_detail_of_finding_and_evidence(self):
        status, f = self.detail("f:F0001", "finding")
        self.assertEqual(status, 200)
        for k in ("title", "severity", "confidence", "detail", "not_checked", "source"):
            self.assertIn(k, f["finding"])
        status, c = self.detail("ev:E001", "custody")
        self.assertIn("evidence_added", [e["action"] for e in c["entries"]])
        status, h = self.detail("ev:E001", "hex")
        self.assertEqual(h["size"], self.img.stat().st_size)
        status, code = self.detail("f:F0001", "code")
        self.assertEqual(status, 200)
        self.assertIn("message", code)

    def test_refusals(self):
        for q, code in (("node=dir:../x:/", 400), ("node=dir:other.json:/", 400), ("node=nonsense", 400),
                        ("node=findings&size=100000", 400), ("node=findings&page=-1", 400)):
            self.assertEqual(self.v2_json(f"c/WB-1/api/view?{q}")[0], code, q)
        for q, code in ((f"row=file:{LISTING}:999&tab=hex", 404), ("row=f:F9999&tab=finding", 404),
                        ("row=f:F0001&tab=evil", 400), ("row=../../x&tab=hex", 400), ("row=ev:E009&tab=hex", 404)):
            self.assertEqual(self.v2_json(f"c/WB-1/api/detail?{q}")[0], code, q)
        self.assertEqual(self.v2_json("c/NOPE-1/api/view?node=findings")[0], 404)
        self.assertEqual(self.c.get("v2/c/WB-1/blob?row=f:F0001")[0], 400)


class EmptyCase(V2Case):
    def test_empty_states(self):
        run_cli(self.root, "init", "--case-id", "EMP-1", "--examiner", "T", "--authorized")
        status, text = self.v2("c/EMP-1/")
        self.assertEqual(status, 200)
        self.assertIn("No data source yet: click Add Data Source", text)
        status, d = self.v2_json("c/EMP-1/api/view?node=findings")
        self.assertEqual(d["total"], 0)
        self.assertIn("No findings yet", d["empty"])
        status, d = self.v2_json("c/EMP-1/api/view?node=timeline")
        self.assertIn("Make timeline", d["empty"])


class EndToEnd(V2Case):
    def test_v2_workflow_then_panes_equal_run_py(self):
        img = self.tmp / "demo.raw"
        img.write_bytes(demo_image())
        self.assertEqual(self.v2_post("cases/new", {"name": "N", "number": "FLOW-1", "examiner": "T", "authorized": "on"})[0], 303)
        status, where = self.v2_post("c/FLOW-1/sources/add", {"kind": "image", "path": str(img)})
        self.c.gui.v2_batches[where.rsplit("batch=", 1)[-1]].wait(300)
        status, where = self.v2_post("c/FLOW-1/analyses/start", {"pick": "E001:disk", "carve": "on"})
        self.assertTrue(self.c.gui.v2_batches[where.rsplit("batch=", 1)[-1]].wait(600))
        status, where = self.v2_post_json("c/FLOW-1/do/timeline", {"fmt": "json"})
        self.assertEqual(status, 200, where)
        self.c.gui.v2_batches[where["batch"]].wait(300)
        run_cli(self.root, "init", "--case-id", "CLI-F", "--examiner", "T", "--authorized")
        run_cli(self.root, "evidence", "add", str(img), "--case", "CLI-F")
        run_cli(self.root, "analyze", "--case", "CLI-F", "--evidence", "E001", "--addon", "disk", "--carve")
        run_cli(self.root, "timeline", "--case", "CLI-F")
        self.assertEqual(titles(self.root, "FLOW-1"), titles(self.root, "CLI-F"))
        status, d = self.v2_json("c/FLOW-1/api/view?node=findings&size=500")
        self.assertEqual(sorted((r["severity"], r["source"], r["title"]) for r in d["rows"]),
                         sorted(titles(self.root, "CLI-F")))
        status, d = self.v2_json("c/FLOW-1/api/view?node=timeline")
        self.assertEqual(d["total"], 5)
        status, d = self.v2_json(f"c/FLOW-1/api/view?node={quote(f'dir:{LISTING}:/DOCS')}")
        row = next(r for r in d["rows"] if r["name"] == "alpha report.txt")
        status, t = self.v2_json(f"c/FLOW-1/api/detail?row={quote(row['_row'])}&tab=text")
        self.assertIn("meeting at the old harbour", t["text"])


if __name__ == "__main__":
    unittest.main()
