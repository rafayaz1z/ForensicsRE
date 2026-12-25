"""GUI v2 round 3, item 4 (branch gui2-20): Export. Saved content (live extracted, recovered, carved files) is copied
into cases/<case>/exports/<UTC time>/ with manifest.csv and a files_exported custody entry; never next to the evidence;
each exported copy has the SHA-256 of its saved copy; a changed saved copy is left out. run.py export and the GUI
(Export, Export selected, Export all in this view, Download) use the same code (core/export.py)."""
import csv
import hashlib
import io
import json
import sys
import unittest
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui2test import A_TXT, B_BIN, GONE, V2Case, custody_actions, demo_image, run_cli  # noqa: E402

from forensicsre.core import export as X  # noqa: E402

LISTING = "E001-disk-001-fat-V1.json"
sha = lambda b: hashlib.sha256(b).hexdigest()   # noqa: E731


def manifest(folder):
    return list(csv.DictReader(io.StringIO((folder / "manifest.csv").read_text(encoding="utf-8"))))


class Units(unittest.TestCase):
    def test_safe_name(self):
        self.assertEqual(X.safe_name("/DOCS/alpha report.txt"), "alpha_report.txt")
        self.assertEqual(X.safe_name("..\\..\\evil.exe"), "evil.exe")
        self.assertEqual(X.safe_name("/x/.hidden"), "hidden")
        self.assertEqual(X.safe_name("/x/..."), "file")
        self.assertEqual(X.safe_name("a<b>:c|d?.txt"), "a_b_c_d_.txt")
        self.assertLessEqual(len(X.safe_name("n" * 300 + ".docx")), 80)
        self.assertTrue(X.safe_name("n" * 300 + ".docx").endswith(".docx"))


class Export(V2Case):
    def setUp(self):
        super().setUp()
        self.img = self.tmp / "demo.img"
        self.img.write_bytes(demo_image())
        self.img_sha = sha(self.img.read_bytes())
        run_cli(self.root, "init", "--case-id", "EX-1", "--examiner", "T", "--title", "Export", "--authorized")
        run_cli(self.root, "evidence", "add", str(self.img), "--case", "EX-1")
        self.assertEqual(run_cli(self.root, "analyze", "--case", "EX-1", "--evidence", "E001", "--carve")[0], 0)
        self.case = self.root / "cases" / "EX-1"

    def folders(self):
        return sorted(p for p in (self.case / "exports").iterdir() if p.is_dir()) if (self.case / "exports").is_dir() else []

    def files_outside_case(self, before):
        return [p for p in self.root.rglob("*") if p.is_file() and p not in before
                and self.case not in p.parents]

    # ------------------------------------------------------------------ run.py export
    def test_cli_export_all_kinds(self):
        run_cli(self.root, "recover", "--case", "EX-1", "--evidence", "E001", "--all")
        before = set(p for p in self.root.rglob("*") if p.is_file())
        code, out = run_cli(self.root, "export", "--case", "EX-1", "--all")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.files_outside_case(before), [])
        (folder,) = self.folders()
        rows = manifest(folder)
        self.assertEqual(list(rows[0].keys()), X.MANIFEST_COLUMNS)
        kinds = {r["kind"] for r in rows}
        self.assertEqual(kinds, {"live", "recovered", "carved"})
        for r in rows:
            data = (folder / r["export_name"]).read_bytes()
            self.assertEqual(sha(data), r["sha256"])
            self.assertEqual(sha((self.case / r["saved_copy"]).read_bytes()), r["sha256"])   # equal to the saved copy
            self.assertEqual(int(r["size"]), len(data))
            self.assertEqual(r["recovered"], "yes" if r["kind"] == "recovered" else "no")
        by_path = {r["source_path"]: r for r in rows if r["kind"] != "carved"}
        self.assertEqual(by_path["/DOCS/alpha report.txt"]["sha256"], sha(A_TXT))
        rec = next(r for p, r in by_path.items() if p.endswith("one plan.txt"))
        self.assertEqual(rec["sha256"], sha(GONE))
        self.assertEqual(rec["confidence"], "low")
        self.assertIn("possibly overwritten", rec["note"])
        entry = [json.loads(x) for x in (self.case / "custody.jsonl").read_text(encoding="utf-8").splitlines()][-1]
        self.assertEqual(entry["action"], "files_exported")
        self.assertEqual(entry["detail"]["manifest"]["sha256"], sha((folder / "manifest.csv").read_bytes()))
        self.assertEqual(set(entry["detail"]["outputs"]), {r["export_name"] for r in rows})
        self.assertEqual(sha(self.img.read_bytes()), self.img_sha)
        self.assertEqual(run_cli(self.root, "custody", "verify", "--case", "EX-1")[0], 0)

    def test_cli_by_path_kind_and_refusals(self):
        code, out = run_cli(self.root, "export", "--case", "EX-1", "--path", "/DOCS/b.bin")
        self.assertEqual(code, 0, out)
        self.assertEqual([r["source_path"] for r in manifest(self.folders()[-1])], ["/DOCS/b.bin"])
        code, out = run_cli(self.root, "export", "--case", "EX-1", "--all", "--kind", "carved")
        self.assertEqual(code, 0, out)
        self.assertEqual({r["kind"] for r in manifest(self.folders()[-1])}, {"carved"})
        code, out = run_cli(self.root, "export", "--case", "EX-1", "--path", "/DOCS/nothing.txt")
        self.assertEqual(code, 2)
        self.assertIn("no saved content", out)
        code, out = run_cli(self.root, "export", "--case", "EX-1")
        self.assertEqual(code, 2)
        code, out = run_cli(self.root, "export", "--case", "EX-1", "--all", "--kind", "recovered")
        self.assertEqual(code, 2)                                  # nothing recovered yet
        self.assertEqual(len(self.folders()), 2)

    def test_changed_saved_copy_left_out(self):
        lst = json.loads((self.case / "work" / LISTING).read_text(encoding="utf-8"))
        saved = next(e["extracted"] for e in lst["entries"] if e["path"] == "/DOCS/b.bin")
        p = self.case / "work" / saved
        p.write_bytes(p.read_bytes() + b"x")
        code, out = run_cli(self.root, "export", "--case", "EX-1", "--all", "--kind", "live")
        self.assertEqual(code, 0, out)
        self.assertIn("left out: /DOCS/b.bin", out)
        self.assertIn("has changed since it was saved", out)
        self.assertNotIn("/DOCS/b.bin", [r["source_path"] for r in manifest(self.folders()[-1])])
        code, out = run_cli(self.root, "export", "--case", "EX-1", "--path", "/DOCS/b.bin")
        self.assertEqual(code, 2)
        self.assertIn("nothing exported", out)

    def test_paths_outside_work_refused(self):
        from forensicsre.core.case import Case
        case = Case(self.root, "EX-1")
        for bad in ("../custody.jsonl", "..", "/etc/passwd", "C:/x", "E001-disk-001-files/../../custody.jsonl", None):
            with self.assertRaises(X.Refused):
                X.saved_path(case, bad)
        with self.assertRaises(X.Refused):
            X.export(case, [{"source_path": "x", "kind": "live", "saved": "../custody.jsonl"}])
        with self.assertRaises(X.Refused):
            X.export(case, [])
        self.assertEqual(self.folders(), [])

    def test_manifest_cells_are_not_formulas(self):
        from forensicsre.core.case import Case
        case = Case(self.root, "EX-1")
        lst = json.loads((self.case / "work" / LISTING).read_text(encoding="utf-8"))
        e = next(e for e in lst["entries"] if e["path"] == "/DOCS/b.bin")
        res = X.export(case, [{"source_path": "=cmd|' /C calc'!A0", "evidence_id": "E001", "kind": "live",
                               "saved": e["extracted"], "sha256": e["sha256"], "note": "+1"}])
        text = (res["folder"] / "manifest.csv").read_text(encoding="utf-8")
        self.assertIn("'=cmd", text)
        self.assertIn(",'+1", text)
        self.assertRegex(next(res["folder"].glob("0001_*")).name, r"^0001_[A-Za-z0-9._-]+$")

    # ------------------------------------------------------------------ the GUI
    def view(self, node, **q):
        qs = "&".join(f"{k}={quote(str(v))}" for k, v in {"node": node, **q}.items())
        status, d = self.v2_json(f"c/EX-1/api/view?{qs}")
        self.assertEqual(status, 200, d)
        return d

    def detail(self, row, tab="meta"):
        return self.v2_json(f"c/EX-1/api/detail?row={quote(row)}&tab={tab}")

    def test_gui_buttons_and_download(self):
        d = self.view(f"dir:{LISTING}:/DOCS")
        alpha = next(r for r in d["rows"] if r["name"] == "alpha report.txt")
        self.assertTrue(alpha["_export"])
        self.assertIn("export-all", [a["do"] for a in d["actions"]])
        self.assertIn("export-selected", [a["do"] for a in d["actions"]])
        gone = next(r for r in d["rows"] if r["name"].endswith("one plan.txt"))
        self.assertNotIn("_export", gone)                          # listed only: nothing to export
        status, det = self.detail(alpha["_row"])
        self.assertTrue(det["export"])
        rest = f"v2/c/EX-1/download?row={quote(alpha['_row'], safe='')}"
        self.assertTrue(det["download"].endswith(rest.split("v2/", 1)[1]), det["download"])
        status, headers, body = self.c.get_bytes(rest)
        self.assertEqual(status, 200)
        self.assertEqual(body, A_TXT)
        self.assertIn('attachment; filename="alpha_report.txt"', headers.get("Content-Disposition"))
        self.assertIn("file_downloaded", custody_actions(self.root, "EX-1"))
        status, det = self.detail(gone["_row"])
        self.assertNotIn("export", det)
        status, headers, body = self.c.get_bytes(f"v2/c/EX-1/download?row={quote(gone['_row'])}")
        self.assertEqual(status, 400)
        status, headers, body = self.c.get_bytes("v2/c/EX-1/download?row=ev%3AE001")    # the evidence is not sent
        self.assertEqual(status, 400)

    def test_gui_export_selected_and_all(self):
        d = self.view(f"dir:{LISTING}:/DOCS")
        rows = [r["_row"] for r in d["rows"] if r.get("_export")]
        status, res = self.v2_post_json("c/EX-1/do/export", {"rows": ",".join(rows), "fmt": "json"})
        self.assertEqual(status, 200, res)
        self.assertEqual(res["files"], 2)
        folder = self.case / res["folder"]
        self.assertEqual(sorted(r["source_path"] for r in manifest(folder)), ["/DOCS/alpha report.txt", "/DOCS/b.bin"])
        status, res = self.v2_post_json("c/EX-1/do/export", {"all": "1", "node": f"dir:{LISTING}:/DOCS",
                                                              "filter": "b.bin", "fmt": "json"})
        self.assertEqual(status, 200, res)
        self.assertEqual([r["source_path"] for r in manifest(self.case / res["folder"])], ["/DOCS/b.bin"])
        self.assertEqual(manifest(self.case / res["folder"])[0]["sha256"], sha(B_BIN))
        status, res = self.v2_post_json("c/EX-1/do/export", {"all": "1", "node": "cat:deleted", "fmt": "json"})
        self.assertEqual(status, 200, res)                          # the carved files
        self.assertEqual({r["kind"] for r in manifest(self.case / res["folder"])}, {"carved"})

    def test_gui_refusals(self):
        for fields in ({}, {"rows": "f:F0001"}, {"rows": "ev:E001"}, {"rows": "file:../x.json:0"},
                       {"rows": f"file:{LISTING}:999999"}, {"all": "1", "node": "findings"}):
            status, d = self.v2_post_json("c/EX-1/do/export", dict(fields, fmt="json"))
            self.assertEqual(status, 400, (fields, d))
        status, _ = self.v2_post("c/EX-1/do/export", {"rows": f"file:{LISTING}:1"}, csrf=False)
        self.assertIn(status, (400, 403))
        self.assertNotIn("files_exported", custody_actions(self.root, "EX-1"))
        self.assertEqual(self.folders(), [])

    def test_gui_equals_run_py(self):
        d = self.view(f"dir:{LISTING}:/DOCS")
        alpha = next(r for r in d["rows"] if r["name"] == "alpha report.txt")
        status, res = self.v2_post_json("c/EX-1/do/export", {"rows": alpha["_row"], "fmt": "json"})
        self.assertEqual(status, 200, res)
        code, out = run_cli(self.root, "export", "--case", "EX-1", "--path", "/DOCS/alpha report.txt")
        self.assertEqual(code, 0, out)
        a, b = (manifest(f)[0] for f in self.folders())
        for k in ("export_name", "source_path", "evidence_id", "kind", "size", "sha256", "recovered", "saved_copy"):
            self.assertEqual(a[k], b[k], k)

    def test_script_has_export_controls(self):
        js = self.v2("static/app.js")[1]
        for s in ('"do/export"', "Export selected", '"data-do": "download"', "tick-all", 'download: ""'):
            self.assertIn(s, js)


if __name__ == "__main__":
    unittest.main()
