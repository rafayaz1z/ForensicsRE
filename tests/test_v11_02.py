"""1.1 step 2: the workbench has the pages that only the classic GUI had: verify, score, copy, search, CVE match.
Every button builds the run.py command with the same function as the classic GUI and runs it as a job."""
import hashlib
import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui2test import V2Case, demo_image, findings, run_cli  # noqa: E402


class ToolCase(V2Case):
    CASE = "T-1"

    def setUp(self):
        super().setUp()
        run_cli(self.root, "init", "--case-id", self.CASE, "--examiner", "T", "--title", "Tools", "--authorized")

    def add(self, name, data):
        p = self.tmp / name
        p.write_bytes(data)
        code, out = run_cli(self.root, "evidence", "add", str(p), "--case", self.CASE)
        self.assertEqual(code, 0, out)
        return p

    def tool(self, name, query=""):
        status, text = self.v2(f"c/{self.CASE}/tools/{name}{query}")
        self.assertEqual(status, 200, text[-500:])
        self.assert_no_outside_links(text)
        return text

    def press(self, name, fields=None):
        """POST the tool's form, wait for its batch; (job, result page)."""
        self.tool(name)                                              # gives the CSRF token
        status, where = self.v2_post(f"c/{self.CASE}/tools/{name}", fields or {})
        self.assertEqual(status, 303, re.sub(r"<[^>]+>", " ", where or "")[-600:])
        bid = re.search(r"batch=(B[0-9]+)", where).group(1)
        batch = self.c.gui.v2_batches[bid]
        self.assertTrue(batch.wait(120))
        return self.c.gui.jobs.get(batch.jobs[0]), self.tool(name, f"?batch={bid}")

    def refused(self, name, fields):
        before = len(self.c.gui.jobs.items)
        self.tool(name)
        status, text = self.v2_post(f"c/{self.CASE}/tools/{name}", fields)
        self.assertEqual(status, 400, fields)
        self.assertEqual(len(self.c.gui.jobs.items), before)
        return text


class Verify(ToolCase):
    def test_hashes_and_chain_same_as_run_py(self):
        p = self.add("a.bin", b"alpha" * 100)
        page = self.tool("verify")
        self.assertIn("E001", page)
        job, page = self.press("verify", {"what": "evidence"})
        self.assertEqual(job.argv, ["evidence", "verify", "--case", "T-1"])
        self.assertIn("All fingerprints match", page)
        self.assertNotIn("Make timeline", page)
        self.assertIn("E001  OK", page)
        job, page = self.press("verify", {"what": "custody"})
        self.assertEqual(job.argv, ["custody", "verify", "--case", "T-1"])
        self.assertIn("The chain is intact", page)
        p.write_bytes(b"changed")                                    # our own temporary test file
        job, page = self.press("verify", {"what": "evidence"})
        self.assertEqual(job.exit_code, 2)
        self.assertNotIn("All fingerprints match", page)
        self.assertIn("NOT verified", page)
        self.assertIn("CHANGED", page)
        log = self.root / "cases" / "T-1" / "custody.jsonl"
        lines = log.read_bytes().splitlines(keepends=True)
        self.assertIn(b"case_created", lines[0])                    # our own temporary test case
        log.write_bytes(lines[0].replace(b"case_created", b"case_Created") + b"".join(lines[1:]))
        job, page = self.press("verify", {"what": "custody"})
        self.assertNotEqual(job.exit_code, 0)
        self.assertNotIn("The chain is intact", page)
        self.assertIn("NOT verified", page)

    def test_refusals_and_no_evidence(self):
        self.assertIn("No evidence yet", self.tool("verify"))
        self.refused("verify", {"what": "evidence"})
        self.refused("verify", {"what": "everything"})
        self.assertEqual(self.v2("c/NO-SUCH/tools/verify")[0], 404)

    def test_tools_page_is_linked_from_the_case(self):
        page = self.v2("c/T-1/tools")[1]
        self.assertIn("tools/verify", page)
        self.assertIn(f'href="/{self.c.token}/v2/c/T-1/tools"', self.v2("c/T-1/home")[1])


class Score(ToolCase):
    def test_score_same_as_run_py(self):
        from test_accuracy_scoring import fat_image, other_tool, truth_for
        img = fat_image()
        self.add("f.img", img)
        truth, other = self.tmp / "truth.json", self.tmp / "other.json"
        truth.write_text(json.dumps(truth_for(img)), encoding="utf-8")
        other.write_text(json.dumps(other_tool(img)), encoding="utf-8")
        self.assertEqual(run_cli(self.root, "analyze", "--case", "T-1", "--evidence", "E001")[0], 0)
        form = {"evidence": "E001", "truth": str(truth), "compare_name": "Other Tool", "compare_file": str(other)}
        job, page = self.press("score", form)
        self.assertEqual(job.status, "done", job.output())
        self.assertEqual(job.argv, ["score", "--case", "T-1", "--evidence", "E001", "--truth", str(truth),
                                    "--compare", f"Other Tool={other}"])
        code, out = run_cli(self.root, *job.argv)
        self.assertEqual(code, 0, out)
        sheets = sorted((self.root / "cases" / "T-1" / "work").glob("E001-accuracy-[0-9][0-9][0-9].md"))
        self.assertEqual(len(sheets), 2)
        counts = lambda p: [x for x in p.read_text(encoding="utf-8").splitlines() if x.startswith("|")]
        self.assertEqual(counts(sheets[0]), counts(sheets[1]))
        page = self.tool("score")
        for p in sheets:
            self.assertIn(f"/c/T-1/file/work/{p.name}", page)
        self.assertIn("Other Tool", page)
        self.assertEqual(self.c.get(f"c/T-1/file/work/{sheets[0].name}")[0], 200)

    def test_score_refuses(self):
        self.assertIn("No evidence yet", self.tool("score"))
        self.add("a.bin", b"x" * 40)
        for bad in ("relative.json", str(self.tmp), str(self.tmp / "missing.json"), ""):
            self.refused("score", {"evidence": "E001", "truth": bad})
        t = self.tmp / "t.json"
        t.write_text("{}", encoding="utf-8")
        self.refused("score", {"evidence": "E009", "truth": str(t)})
        self.refused("score", {"evidence": "E001", "truth": str(t), "compare_name": "x=y", "compare_file": str(t)})


class Copy(ToolCase):
    def test_copy_with_hashes_then_add_as_evidence(self):
        src = self.tmp / "disk.img"
        data = demo_image()
        src.write_bytes(data)
        job, page = self.press("copy", {"source": str(src), "name": "disk-copy.img"})
        self.assertEqual(job.status, "done", job.output())
        dest = self.root / "cases" / "T-1" / "work" / "disk-copy.img"
        self.assertEqual(job.argv[:6], ["copy", "--case", "T-1", "--source", str(src), "--dest"])
        self.assertEqual(Path(job.argv[6]).resolve(), dest.resolve())
        self.assertEqual(dest.read_bytes(), data)
        self.assertEqual(src.read_bytes(), data)
        for must in (hashlib.sha256(data).hexdigest(), hashlib.md5(data).hexdigest(), "disk-copy.img", "equal", "Add as evidence"):
            self.assertIn(must, page)
        self.assertNotIn("NOT equal", page)
        path = re.search(r'name="path" value="([^"]+)"', page).group(1)
        status, where = self.v2_post("c/T-1/sources/add", {"kind": "file", "path": path, "note": "copy of disk.img"})
        self.assertEqual(status, 303, where)
        batch = self.c.gui.v2_batches[re.search(r"batch=(B[0-9]+)", where).group(1)]
        self.assertTrue(batch.wait(120))
        self.assertIn("disk-copy.img", self.tool("verify"))

    def test_copy_refuses(self):
        src = self.tmp / "s.img"
        src.write_bytes(b"x" * 1024)
        good = {"source": str(src), "name": "c.img"}
        for change in ({"name": "../c.img"}, {"name": "c.exe"}, {"name": "con.img"}, {"source": "rel.img"},
                       {"source": "\\\\.\\PhysicalDrive0"}, {"source": str(self.tmp)}):
            self.refused("copy", {**good, **change})


class Search(ToolCase):
    def test_same_hits_as_run_py_and_what_was_not_searched(self):
        self.add("notes.bin", b"alpha <b>files.test</b> omega\n" + b"harbour " * 300)
        self.assertIn("No search yet", self.tool("search"))
        form = {"text": "<b>files\r\nharbour", "pattern": "[a-z]+[.]test", "evidence": "E001", "ignore_case": "on",
                "max_seconds": "60"}
        job, page = self.press("search", form)
        self.assertEqual(job.status, "done", job.output())
        self.assertEqual(job.argv, ["search", "--case", "T-1", "--text=<b>files", "--text=harbour", "--pattern=[a-z]+[.]test",
                                    "--evidence", "E001", "--ignore-case", "--max-seconds", "60"])
        code, out = run_cli(self.root, *job.argv)
        self.assertEqual(code, 0, out)
        work = self.root / "cases" / "T-1" / "work"
        a, b = (json.loads((work / f"search-00{n}.json").read_text(encoding="utf-8")) for n in (1, 2))
        self.assertEqual((a["terms"], a["hits"]), (b["terms"], b["hits"]))
        self.assertGreater(len(a["hits"]), 200)
        page = self.tool("search", "?w=search-001.json")
        self.assertIn(f"Hits 1 to 200 of {len(a['hits'])}", page)
        self.assertIn(f"Hits 201 to {len(a['hits'])} of {len(a['hits'])}", self.tool("search", "?w=search-001.json&start=200"))
        self.assertIn("<mark>", page)
        self.assertNotIn("<b>files", page)
        self.assertIn("What was not searched", page)
        self.assertEqual(self.c.get("c/T-1/file/work/search-001.csv")[0], 200)
        self.assertIn("/c/T-1/file/work/search-001.csv", page)
        self.assertEqual(self.v2("c/T-1/tools/search?w=../case.json")[0], 200)      # an unknown name: the newest

    def test_search_refuses(self):
        self.assertIn("No evidence yet", self.tool("search"))
        self.add("a.bin", b"x" * 40)
        for f in ({}, {"text": "x", "evidence": "E009"}, {"text": "x", "max_seconds": "0"},
                  {"text": "x", "hash_list": "rel.txt"}):
            self.refused("search", f)


class Match(ToolCase):
    def test_saved_scan_against_our_own_small_list(self):
        from test_cve_match import entry, index, name
        box = self.tmp / "list"
        box.mkdir()
        data = index(box, [entry(1001, "before", [name(versionEndExcluding="2.5")])])
        xml = ('<?xml version="1.0"?><nmaprun scanner="nmap"><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>'
               '<ports><port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="toold" version="2.4.1">'
               '<cpe>cpe:/a:maker:toold:2.4.1</cpe></service></port></ports></host></nmaprun>')
        self.add("scan.xml", xml.encode())
        self.assertIn("No match has been run", self.tool("match"))
        job, page = self.press("match", {"data": str(data), "evidence": "E001"})
        self.assertEqual(job.status, "done", job.output())
        self.assertEqual(job.argv, ["vuln", "match", "--case", "T-1", "--data", str(data), "--evidence", "E001"])
        first = [d["title"] for d in findings(self.root, "T-1")]
        self.assertTrue(any("10.0.0.5" in t for t in first), first)
        code, out = run_cli(self.root, *job.argv)
        self.assertEqual(code, 0, out)
        self.assertEqual([d["title"] for d in findings(self.root, "T-1")], first * 2)
        page = self.tool("match")
        self.assertIn("/c/T-1/file/work/vuln-match-001.json", page)
        self.assertIn("No match never means safe", page)

    def test_match_refuses(self):
        t = self.tmp / "list.sqlite"
        t.write_bytes(b"x")
        for f in ({"data": "relative.sqlite", "cpe": "cpe:/a:x:y:1"}, {"data": str(t)},
                  {"data": str(t), "cpe": "toold 1.0"}, {"data": str(t), "evidence": "E009"}):
            self.refused("match", f)


class Screens(unittest.TestCase):
    def test_a_picture_and_a_description_of_every_tool_page(self):
        root = Path(__file__).resolve().parent.parent
        walk = (root / "docs" / "GUI2_WALKTHROUGH.md").read_text(encoding="utf-8")
        for n in ("42-tools", "43-verify", "44-score", "45-copy-evidence", "46-search-inside-files", "47-cve-match"):
            self.assertEqual((root / "docs" / "gui2" / f"{n}.png").read_bytes()[:4], b"\x89PNG", n)
            self.assertIn(f"`{n}.png`", walk)


if __name__ == "__main__":
    unittest.main()
