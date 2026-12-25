"""GUI step 3 (branch gui-03): Programs and Code Viewer pages show the work files run.py made, and their buttons run
run.py analyze / run.py revocation."""
import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from builders import build_pe  # noqa: E402
from guitest import GuiCase, run_cli  # noqa: E402


class ProgramTests(GuiCase):
    def setUp(self):
        super().setUp()
        self.pe = self.tmp / "prog.bin"
        self.pe.write_bytes(build_pe(imports=[("kernel32.dll", ["GetProcAddress", "GetTickCount", "Sleep"])]))
        self.make_case("GUI-P")
        self.add_evidence("GUI-P", self.pe)

    def test_programs_page_shows_the_work_file_of_run_py(self):
        self.assertIn("No program analysis yet", self.c.get("c/GUI-P/programs")[1])
        job, _ = self.c.job("c/GUI-P/do/analyze", {"evidence": "E001", "addon": "programs_malware"})
        self.assertEqual(job.status, "done", job.output())
        work = self.root / "cases" / "GUI-P" / "work" / "E001-programs_malware-001.json"
        data = json.loads(work.read_text(encoding="utf-8"))
        status, page = self.c.get("c/GUI-P/programs")
        self.assertEqual(status, 200)
        self.assertIn(data["evidence"]["sha256"], page)
        self.assertIn("File structure", page)
        self.assertIn("Hidden text with keys from the same file", page)
        self.assertIn("GetProcAddress", page)
        self.assertIn("never run", page)
        self.assertNotIn("<script", page.lower())
        # an unknown work file name falls back to the newest one; traversal in the name is never read
        self.assertEqual(self.c.get("c/GUI-P/programs?w=../case.json")[0], 200)
        self.assertEqual(self.c.get_bytes("c/GUI-P/file/work/E001-programs_malware-001.json")[2], work.read_bytes())

    def test_revocation_paths_checked_and_unsigned_file_gets_run_py_message(self):
        self.c.job("c/GUI-P/do/analyze", {"evidence": "E001", "addon": "programs_malware"})
        self.assertEqual(self.c.post("c/GUI-P/do/revocation", {"evidence": "E001", "crl": "relative.crl"})[0], 400)
        self.assertEqual(self.c.post("c/GUI-P/do/revocation", {"evidence": "E001", "online": "a b/c"})[0], 400)
        self.assertEqual(self.c.post("c/GUI-P/do/revocation", {"evidence": "E777"})[0], 400)
        job, page = self.c.job("c/GUI-P/do/revocation", {"evidence": "E001"})
        code, out = run_cli(self.root, "revocation", "--case", "GUI-P", "--evidence", "E001")
        self.assertEqual((job.exit_code, job.output()), (code, out))
        self.assertIn("no certificate was found", page)

    def test_revocation_with_a_list_same_as_run_py(self):
        signed = Path(__file__).resolve().parent / "data" / "signed36"
        self.make_case("GUI-R")
        self.add_evidence("GUI-R", signed / "two-bad.exe")
        self.c.job("c/GUI-R/do/analyze", {"evidence": "E001", "addon": "programs_malware"})
        job, _ = self.c.job("c/GUI-R/do/revocation", {"evidence": "E001", "crl": str(signed / "root.crl")})
        self.assertEqual(job.status, "done", job.output())
        page = self.c.get("c/GUI-R/programs")[1]
        self.assertIn("Revocation check E001-revocation-001.json", page)
        found = [json.loads(l) for l in (self.root / "cases" / "GUI-R" / "findings.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual(found[-1]["title"], "Certificate revocation: 1 of 1 certificates were taken back by their issuer")


class CodeViewerTests(GuiCase):
    def setUp(self):
        super().setUp()
        self.pe = self.tmp / "prog.bin"
        self.pe.write_bytes(build_pe(imports=[("kernel32.dll", ["ExitProcess"])]))
        self.make_case("GUI-C")
        self.add_evidence("GUI-C", self.pe)

    def test_listing_search_paging_and_side_by_side(self):
        self.assertIn("No code listing yet", self.c.get("c/GUI-C/code")[1])
        job, _ = self.c.job("c/GUI-C/do/analyze", {"evidence": "E001", "addon": "code_viewer"})
        self.assertEqual(job.status, "done", job.output())
        work = self.root / "cases" / "GUI-C" / "work"
        texts = sorted(p.name for p in work.glob("E001-code_viewer-001*.txt"))
        self.assertTrue(texts)
        page = self.c.get("c/GUI-C/code")[1]
        first_line = (work / texts[0]).read_text(encoding="utf-8").splitlines()[0]
        self.assertIn(first_line.split(",")[0].replace("&", "&amp;"), page)
        word = "ForensicsRE"
        page = self.c.get(f"c/GUI-C/code?w=E001-code_viewer-001.json&left={texts[0]}&q={word}")[1]
        self.assertIn(f"<mark>{word}</mark>", page)
        page = self.c.get(f"c/GUI-C/code?w=E001-code_viewer-001.json&left={texts[0]}&right={texts[-1]}")[1]
        self.assertIn('class="cols"', page)
        self.assertEqual(self.c.get(f"c/GUI-C/code?w=E001-code_viewer-001.json&left={texts[0]}&start=999999999999")[0], 200)
        self.assertIn("approximations", page)


if __name__ == "__main__":
    unittest.main()
