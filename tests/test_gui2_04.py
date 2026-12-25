"""GUI v2 step 4 (branch gui2-04): programs and the Code Viewer inside the three panes. Programs in the tree lists
every program analysis and code listing; a program analysis shows its sections; a code listing shows its texts; the
Code tab pages, searches and shows two texts side by side. Read only; equal to run.py's files."""
import json
import sys
import unittest
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from builders import build_pe  # noqa: E402
from gui2test import V2Case, run_cli, titles  # noqa: E402

PM = "E001-programs_malware-001.json"
CV = "E001-code_viewer-001.json"
LST = "E001-code_viewer-001.txt"
PSEUDO = "E001-code_viewer-001-pseudo.txt"


def make_pe(folder):
    p = folder / "prog.exe"
    p.write_bytes(build_pe(imports=[("kernel32.dll", ["CreateFileA", "WriteFile", "VirtualAlloc"]),
                                    ("ws2_32.dll", ["connect", "send"])]))
    return p


class Programs(V2Case):
    def setUp(self):
        super().setUp()
        self.pe = make_pe(self.tmp)
        run_cli(self.root, "init", "--case-id", "PR-1", "--examiner", "T", "--authorized")
        run_cli(self.root, "evidence", "add", str(self.pe), "--case", "PR-1")
        self.assertEqual(run_cli(self.root, "analyze", "--case", "PR-1", "--evidence", "E001")[0], 0)
        self.assertEqual(run_cli(self.root, "analyze", "--case", "PR-1", "--evidence", "E001", "--addon", "code_viewer")[0], 0)
        self.work = self.root / "cases" / "PR-1" / "work"

    def j(self, rest):
        status, d = self.v2_json("c/PR-1/" + rest)
        return status, d

    def view(self, node, **q):
        qs = "&".join(f"{k}={quote(str(v))}" for k, v in {"node": node, **q}.items())
        status, d = self.j(f"api/view?{qs}")
        self.assertEqual(status, 200, d)
        return d

    def detail(self, row, tab, **q):
        qs = "&".join(f"{k}={quote(str(v))}" for k, v in {"row": row, "tab": tab, **q}.items())
        return self.j(f"api/detail?{qs}")

    def test_tree_and_programs_table(self):
        status, d = self.j("api/tree")
        node = next(n for n in d["nodes"] if n["id"] == "cat:programs")
        self.assertTrue(node["children"])
        self.assertEqual(node["count"], 2)
        status, d = self.j("api/tree?node=cat:programs")
        self.assertEqual([n["id"] for n in d["nodes"]], [f"prog:{PM}", f"code:{CV}", "catf:programs"])   # gui2-09
        d = self.view("cat:programs")
        kinds = sorted(r["kind"] for r in d["rows"])
        self.assertEqual(kinds, ["code listing", "program analysis"])
        pa = next(r for r in d["rows"] if r["kind"] == "program analysis")
        summary = json.loads((self.work / PM).read_text(encoding="utf-8"))["summary"]
        self.assertEqual(pa["what"], summary["headline"])
        self.assertEqual(pa["attention"], summary["attention"])

    def test_program_sections_and_details(self):
        d = self.view(f"prog:{PM}")
        names = [r["section"] for r in d["rows"]]
        for want in ("Summary (plain language, rule-based)", "File structure: headers, sections, imports, exports, time stamps",
                     "Capabilities (rules that matched, with their evidence)"):
            self.assertIn(want, names)
        row = next(r for r in d["rows"] if r["key"] == "summary")["_row"]
        status, m = self.detail(row, "meta")
        self.assertEqual(status, 200, m)
        self.assertIn("A 32-bit Windows program", m["pretty"])
        status, f = self.detail(f"pa:{PM}", "meta")          # gui2-15: related findings are in Metadata
        sources = {r["source"] for r in f["related"]}
        self.assertIn("programs_malware", sources)
        status, h = self.detail(f"pa:{PM}", "hex")
        self.assertTrue(h["text"].startswith("00000000  4d 5a"))
        status, s = self.detail(f"pa:{PM}", "strings")
        self.assertIn("kernel32.dll", json.dumps(s["strings"]).lower())

    def test_code_texts_and_code_tab(self):
        d = self.view(f"code:{CV}")
        self.assertEqual(sorted(r["file"] for r in d["rows"]), sorted([LST, PSEUDO]))
        self.assertEqual({r["file"]: r["kind"] for r in d["rows"]}[PSEUDO], "pseudo-C")
        listing = (self.work / LST).read_text(encoding="utf-8").splitlines()
        status, c = self.detail(f"ct:{LST}", "code")
        self.assertEqual(status, 200, c)
        self.assertEqual(c["left"]["lines"], listing[:400])
        self.assertEqual(c["left"]["total"], len(listing))
        self.assertIn(PSEUDO, [f["name"] for f in c["files"]])
        status, c = self.detail(f"ct:{LST}", "code", right=PSEUDO)
        self.assertEqual(c["right"]["lines"], (self.work / PSEUDO).read_text(encoding="utf-8").splitlines()[:400])
        status, c = self.detail(f"ct:{LST}", "code", find="ret")
        self.assertTrue(c["matches"])
        self.assertTrue(all("ret" in listing[n - 1].lower() for n in c["matches"]))
        status, c = self.detail(f"ct:{LST}", "code", start=3)
        self.assertEqual(c["left"]["start"], 3)
        self.assertEqual(c["left"]["lines"][0], listing[2])
        status, c = self.detail(f"cv:{CV}", "code")
        self.assertEqual(c["left"]["name"], LST)
        status, t = self.detail(f"ct:{LST}", "text")
        self.assertIn("ret", t["text"])

    def test_refusals(self):
        for q, code in ((f"row=ct:{LST}&tab=code&right=..%2Fx.txt", 400), (f"row=ct:{LST}&tab=code&right=other.txt", 400),
                        (f"row=ct:{LST}&tab=code&start=-2", 400), ("row=ct:E001-code_viewer-009.txt&tab=code", 404),
                        ("row=pa:E001-programs_malware-009.json&tab=meta", 404), (f"row=ps:{PM}:nosuch&tab=meta", 404),
                        (f"row=ps:{PM}:../x&tab=meta", 400)):
            self.assertEqual(self.j(f"api/detail?{q}")[0], code, q)
        for node in ("prog:E001-programs_malware-009.json", "code:../x.json", "prog:E001-disk-001.json"):
            self.assertEqual(self.j(f"api/view?node={quote(node)}")[0], 400, node)

    def test_code_tab_for_other_rows(self):
        status, c = self.detail("f:F0001", "code")
        self.assertIn("message", c)
        self.assertNotIn("left", c)


class EndToEnd(V2Case):
    def test_program_through_v2_equal_to_run_py(self):
        pe = make_pe(self.tmp)
        self.assertEqual(self.v2_post("cases/new", {"name": "P", "number": "PFLOW-1", "examiner": "T", "authorized": "on"})[0], 303)
        status, where = self.v2_post("c/PFLOW-1/sources/add", {"kind": "file", "path": str(pe)})
        self.c.gui.v2_batches[where.rsplit("batch=", 1)[-1]].wait(300)
        ticked = self.v2_json("c/PFLOW-1/api/analyses")[1]["evidence"][0]["ticked"]
        self.assertIn("programs_malware", ticked)
        status, where = self.v2_post("c/PFLOW-1/analyses/start", {"pick": ["E001:programs_malware", "E001:code_viewer"]})
        b = self.c.gui.v2_batches[where.rsplit("batch=", 1)[-1]]
        self.assertTrue(b.wait(600))
        self.assertEqual(b.status, "done")
        run_cli(self.root, "init", "--case-id", "CLI-P", "--examiner", "T", "--authorized")
        run_cli(self.root, "evidence", "add", str(pe), "--case", "CLI-P")
        run_cli(self.root, "analyze", "--case", "CLI-P", "--evidence", "E001", "--addon", "programs_malware")
        run_cli(self.root, "analyze", "--case", "CLI-P", "--evidence", "E001", "--addon", "code_viewer")
        self.assertEqual(titles(self.root, "PFLOW-1"), titles(self.root, "CLI-P"))
        status, c = self.v2_json(f"c/PFLOW-1/api/detail?row=ct:{LST}&tab=code")
        cli_listing = (self.root / "cases/CLI-P/work" / LST).read_text(encoding="utf-8").splitlines()
        self.assertEqual(c["left"]["lines"], cli_listing[:400])


if __name__ == "__main__":
    unittest.main()
