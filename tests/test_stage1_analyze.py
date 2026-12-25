"""Stage 1f tests: the analyze command end to end (case, evidence, findings, custody, board)."""
import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from builders import build_elf, build_pe
from forensicsre import cli
from forensicsre.core import addons, coverage
from forensicsre.core.case import Case
from forensicsre.core.hashing import hash_file

PROJECT = Path(__file__).resolve().parent.parent


class AnalyzeTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        shutil.copytree(PROJECT / "addons" / "programs_malware", self.root / "addons" / "programs_malware")
        shutil.copytree(PROJECT / "packs", self.root / "packs")
        self.case = Case.create(self.root, "CASE-1", "Examiner", "t", authorized=True)
        self.evdir = self.root / "evidence_files"
        self.evdir.mkdir()

    def add_evidence(self, name, data):
        path = self.evdir / name
        path.write_bytes(data)
        return self.case.evidence.add(path)["id"], path

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.root), *argv])
        return code, out.getvalue(), err.getvalue()

    def analyze(self, eid):
        return self.cli("analyze", "--case", "CASE-1", "--evidence", eid)

    def reload(self):
        return Case(self.root, "CASE-1")

    def test_pe_end_to_end(self):
        payload = "vssadmin delete shadows /all /quiet".encode("utf-16-le")
        data = build_pe(sections=[{"name": ".text", "data": b"\xc3" * 64, "chars": 0x60000020},
                                  {"name": ".data", "data": payload + b"\x00http://198.51.100.7/x\x00",
                                   "chars": 0xC0000040}],
                        imports=[("KERNEL32.dll", ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                                                   "OpenProcess", "CloseHandle"])])
        eid, path = self.add_evidence("sample.exe", data)
        before = (hash_file(path), path.stat().st_mtime_ns)
        code, out, err = self.analyze(eid)
        self.assertEqual(code, 0, err)
        self.assertIn("Attention level: HIGH", out)
        self.assertIn("Can inject code into another running program", out)

        case = self.reload()
        findings = case.findings.all()
        titles = [f.title for f in findings]
        self.assertTrue(titles[0].startswith("Program summary:"))
        self.assertIn("Can inject code into another running program", titles)
        inject = next(f for f in findings if f.title == "Can inject code into another running program")
        self.assertEqual((inject.severity, inject.confidence, inject.source, inject.evidence_id),
                         ("high", "medium", "programs_malware", eid))
        self.assertIn("T1055", inject.tags)
        self.assertIn("imports virtualallocex", inject.detail)
        self.assertIn("did not run the file (static analysis only)", inject.not_checked)
        ind = next(f for f in findings if "indicators" in f.tags)
        self.assertIn("ip: 198.51.100.7", ind.detail)
        # Summary and indicators finding must give the same unique counts.
        self.assertIn("1 web address, 1 IP address", out)
        self.assertIn("1 URL, 1 IP, 0 domains", ind.title)

        actions = [e["action"] for e in case.custody.entries()]
        self.assertEqual(actions[-2:], ["analysis_started", "analysis_finished"])
        self.assertTrue(case.custody.verify()[0])
        finished = case.custody.entries()[-1]
        self.assertEqual(finished["detail"]["addon"], {"id": "programs_malware", "version": "0.64.0"})
        self.assertIn("capabilities-core", finished["packs"])

        report = json.loads(Path(out.split("Full report:")[1].split()[0]).read_text(encoding="utf-8"))
        self.assertEqual(report["file_type"], "pe")
        self.assertTrue(report["static_only"])
        types = {i["type"] for i in report["indicators"]}
        self.assertTrue({"sha256", "md5", "imphash", "url", "ip"} <= types)
        # The evidence itself was not touched.
        self.assertEqual(before, (hash_file(path), path.stat().st_mtime_ns))

    def test_elf_end_to_end(self):
        eid, _ = self.add_evidence("backdoor", build_elf(imports=("socket", "connect", "dup2", "execve"),
                                                         text=b"\x90" * 8 + b"/bin/sh\x00"))
        code, out, err = self.analyze(eid)
        self.assertEqual(code, 0, err)
        self.assertIn("Linux/Unix", out)
        titles = [f.title for f in self.reload().findings.all()]
        self.assertIn("Can give a remote computer a command shell (reverse shell)", titles)

    def test_not_a_program(self):
        eid, _ = self.add_evidence("note.txt", b"Your files have been encrypted. Pay in bitcoin.")
        code, out, err = self.analyze(eid)
        self.assertEqual(code, 0, err)
        titles = [f.title for f in self.reload().findings.all()]
        self.assertTrue(any(t.startswith("Could not parse as a Windows or Linux program") for t in titles))
        self.assertIn("Contains words typical of a ransom note", titles)

    def test_damaged_and_empty_files(self):
        cases = (("empty.bin", b"", "could not parse"),
                 ("mz.bin", b"MZ" + b"\xff" * 100, "could not parse"),
                 # Headers survive, the rest is cut off: parsed, with the damage stated near the top.
                 ("cut.exe", build_pe()[:300], "parts of the file could not be read"))
        for name, data, expected in cases:
            eid, _ = self.add_evidence(name, data)
            code, out, err = self.analyze(eid)
            self.assertEqual(code, 0, f"{name}: {err}")
            self.assertIn(expected, out.lower(), name)

    def test_changed_evidence_is_refused(self):
        eid, path = self.add_evidence("sample.exe", build_pe())
        path.write_bytes(build_pe(timestamp=1))  # someone changed the file after registration
        code, out, err = self.analyze(eid)
        self.assertEqual(code, 1)
        self.assertIn("has changed since it was registered", err)
        case = self.reload()
        self.assertEqual(case.custody.entries()[-1]["action"], "analysis_refused")
        self.assertEqual(case.findings.all(), [])

    def test_unknown_evidence(self):
        code, _out, err = self.analyze("E999")
        self.assertEqual(code, 1)
        self.assertIn("E999 is not registered", err)

    def test_second_run_keeps_first_report(self):
        eid, _ = self.add_evidence("sample.exe", build_pe())
        self.analyze(eid)
        self.analyze(eid)
        reports = sorted(p.name for p in (self.case.dir / "work").glob("E001-programs_malware-[0-9][0-9][0-9].json"))
        self.assertEqual(reports, ["E001-programs_malware-001.json", "E001-programs_malware-002.json"])

    def test_output_hashes_in_custody_match_files(self):
        eid, _ = self.add_evidence("sample.exe", build_pe())
        self.analyze(eid)
        outputs = self.reload().custody.entries()[-1]["detail"]["outputs"]
        for name, info in outputs.items():
            self.assertEqual(hash_file(self.case.dir / "work" / name)["sha256"], info["sha256"], name)


class AddonLoaderTests(unittest.TestCase):
    def test_programs_malware_loads(self):
        module, manifest = addons.load_entry(PROJECT, "programs_malware")
        self.assertTrue(callable(module.run))
        self.assertEqual(manifest["status"], "partial")

    def test_planned_addon_refused(self):
        with self.assertRaises(ValueError):
            addons.load_entry(PROJECT, "phone")   # was "windows_activity", partial since 2026-12-17
        with self.assertRaises(FileNotFoundError):
            addons.load_entry(PROJECT, "no_such_addon")

    def test_board_shows_programs_malware_partial(self):
        rows = coverage.build_board(PROJECT)
        row = next(r for r in rows if r["name"] == "Programs and Malware")
        self.assertEqual(row["status"], "partial")
        self.assertTrue(any(r["kind"] == "Pack" and r["name"].startswith("Core capability rules") for r in rows))

    def test_board_stage_numbers_match_owner_decisions(self):
        # Owner decision 2026-12-10: Code Viewer early version at Stage 1b (a text stage
        # is accepted), capture at Stage 5, memory analysis stays at Stage 9.
        rows = {r["name"]: r for r in coverage.build_board(PROJECT)}
        self.assertEqual(rows["Code Viewer"]["where"], "Level 3, Stage 1b")
        self.assertEqual(rows["Live Response Collector"]["where"], "Level 2, Stage 5")
        self.assertEqual(rows["Memory capture slot"]["where"], "Stage 5")
        self.assertEqual(rows["Memory"]["where"], "Level 2, Stage 9")
        self.assertIn("Stage 1b", coverage.render_markdown(list(rows.values())))


if __name__ == "__main__":
    unittest.main()
