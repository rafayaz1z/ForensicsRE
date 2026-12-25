"""Stage 3 checkpoint 3f: `run.py report` saves a report (docs/STAGE3_PLAN.md, "Decisions for checkpoint 3f").

What is tested:
  * the custody log takes the new actions report_created and report_refused with custody.py unchanged;
  * case ids such as "../x" and absolute paths are refused, nothing is written;
  * one folder per report (cases/<ID>/reports/R0001/ with report.html, report.pdf, honesty-notes.json), numbered,
    never overwritten; the report prints its own number;
  * the report_created entry: file names, sizes and SHA-256, report time (+00:00), formats, re-check, honesty notes
    count, custody_intact, the fingerprint shown and fingerprint_mismatch;
  * the fingerprint the report printed equals the prev_hash of its report_created entry; a custody entry added between
    build and log gives fingerprint_mismatch true and a loud warning;
  * a refused report: nothing saved, reasons on screen, exit 2, report_refused with rule ids and counts only;
  * a broken custody chain: saved, exit 0, loud warning, custody_intact false;
  * safe writing: fsync before the rename, folder fsync on POSIX only, rename retried on PermissionError then exit 3
    with the .partial file kept; custody append failure gives exit 3;
  * an unlogged report folder is reported as a warning in the next report;
  * evidence is never written and EvidenceStore.verify() is never called; every terminal line goes through say/warn.
The new modules are imported inside each test so each test fails on its own on the old code.
"""
import contextlib
import hashlib
import importlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from test_stage3d_html import Collector, parse  # noqa: E402

REPORT_TEXT_TAGS = {"h1", "h2", "h3", "h4", "p", "li", "dt", "dd", "td"}


class ReportTexts(Collector):
    """Report round (gui2-24): the case report also writes text in list items, terms, descriptions and table cells."""

    def handle_starttag(self, tag, attrs):
        super().handle_starttag(tag, attrs)
        if tag in REPORT_TEXT_TAGS and self._in_body and self._in_text is None:
            self._in_text, self._buf = tag, []


def report_texts(text):
    c = ReportTexts()
    c.feed(text)
    c.close()
    return c.texts
from forensicsre import cli  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CUSTODY_PY_SHA256 = "3876ed9c904923df968127d02c1855cff74435ddc7b5638ef33eb95c3970c5ad"    # 3f3: changed by the owner's decision (custody lock); was d635ee88... in d4b7cdd
FILES = ("report.html", "report.pdf", "honesty-notes.json")


def save_mod():
    return importlib.import_module("forensicsre.report.save")


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class Base(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.case = cases.analyzed_case(self.base)          # case id T3B, one ELF evidence item, analyzed
        self.reports = self.case.dir / "reports"

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def report(self, *extra, case="T3B"):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.base), "report", "--case", case, *extra])
        return code, out.getvalue(), err.getvalue()

    def entries(self, action=None):
        return [e for e in self.case.custody.entries() if action is None or e.get("action") == action]

    def html_texts(self, rid="R0001"):
        return report_texts((self.reports / rid / "report.html").read_text(encoding="utf-8"))


# ----- custody format unchanged, case ids -----------------------------------------------------------------------------

class CustodyAndCaseIdTests(Base):
    def test_record_takes_the_new_actions_and_custody_py_is_unchanged(self):
        data = (ROOT / "forensicsre" / "core" / "custody.py").read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(hashlib.sha256(data).hexdigest(), CUSTODY_PY_SHA256)
        with cases.frozen_time():
            self.case.custody.record("report_created", {"report_id": "R0001", "files": {}})
            self.case.custody.record("report_refused", {"rules": ["R3"], "problems": 1})
        ok, message, _ = self.case.custody.verify()
        self.assertTrue(ok, message)
        self.assertEqual([e["action"] for e in self.entries()][-2:], ["report_created", "report_refused"])

    def test_bad_case_ids_are_refused(self):
        outside = self.base / "x"
        outside.mkdir()
        shutil.copy(self.case.dir / "case.json", outside / "case.json")
        before = cases.snapshot_tree(self.base)
        for bad in ("../x", str(self.case.dir.resolve()), "T3B/../../x", "T3B\n"):
            with self.subTest(case=bad):
                code, out, err = self.report(case=bad)
                self.assertEqual(code, 1, out + err)
                self.assertTrue(err.startswith("Error: "), err)
        self.assertEqual(cases.snapshot_tree(self.base), before)


# ----- saving -------------------------------------------------------------------------------------------------------

class SaveTests(Base):
    def test_first_report(self):
        evidence = self.case.evidence.all()[0]
        ev_before = Path(evidence["path"]).read_bytes()
        shown_before = self.case.custody.last_hash()
        code, out, err = self.report()
        self.assertEqual(code, 0, out + err)
        folder = self.reports / "R0001"
        self.assertEqual(sorted(p.name for p in folder.iterdir()), sorted(FILES))
        self.assertIn("R0001", out)
        entry = self.entries("report_created")[-1]
        d = entry["detail"]
        self.assertEqual(d["report_id"], "R0001")
        self.assertEqual(sorted(d["files"]), sorted(FILES))
        for name in FILES:
            self.assertEqual(d["files"][name]["sha256"], sha256(folder / name))
            self.assertEqual(d["files"][name]["size"], (folder / name).stat().st_size)
        self.assertTrue(d["report_time"].endswith("+00:00"))
        self.assertEqual(d["formats"], ["html", "pdf"])
        self.assertIs(d["rechecked"], True)
        self.assertIs(d["custody_intact"], True)
        self.assertIs(d["fingerprint_mismatch"], False)
        self.assertIsInstance(d["honesty_notes"], int)
        self.assertEqual(d["fingerprint_shown"], shown_before)
        self.assertEqual(entry["prev_hash"], shown_before)
        self.assertNotEqual(self.case.custody.last_hash(), shown_before)
        texts = self.html_texts()
        self.assertIn("Report R0001", texts)
        self.assertIn(d["report_time"], texts)                 # report round: the cover's "Report time (UTC)" value
        fp_line = next(t for t in texts if t.startswith("Final fingerprint of the custody log"))
        self.assertIn(shown_before, fp_line)
        self.assertIn("before this report was logged", fp_line)
        notes = json.loads((folder / "honesty-notes.json").read_text(encoding="utf-8"))
        self.assertEqual(notes["report_id"], "R0001")
        self.assertEqual(len(notes["notes"]), d["honesty_notes"])
        self.assertTrue(self.case.custody.verify()[0])
        self.assertEqual(Path(evidence["path"]).read_bytes(), ev_before)

    def test_second_report_never_overwrites(self):
        self.report()
        first = {n: (self.reports / "R0001" / n).read_bytes() for n in FILES}
        code, out, err = self.report()
        self.assertEqual(code, 0, out + err)
        self.assertTrue((self.reports / "R0002" / "report.pdf").is_file())
        self.assertEqual({n: (self.reports / "R0001" / n).read_bytes() for n in FILES}, first)
        self.assertEqual([e["detail"]["report_id"] for e in self.entries("report_created")], ["R0001", "R0002"])
        self.assertIn("Report R0002", self.html_texts("R0002"))

    def test_existing_folder_is_skipped_and_reported(self):
        (self.reports / "R0001").mkdir()
        (self.reports / "R0001" / "keep.txt").write_bytes(b"made by hand")
        code, out, err = self.report()
        self.assertEqual(code, 0, out + err)
        self.assertEqual((self.reports / "R0001" / "keep.txt").read_bytes(), b"made by hand")
        self.assertTrue((self.reports / "R0002" / "report.html").is_file())
        self.assertTrue(any("R0001" in t and "report_created" in t for t in self.html_texts("R0002")))

    def test_number_taken_between_build_and_mkdir_is_recomputed(self):
        mod = save_mod()
        real = mod._make_folder
        calls = []

        def racing(path):
            if not calls:                                      # another run takes the number first
                calls.append(path.name)
                path.mkdir()
            return real(path)
        with mock.patch.object(mod, "_make_folder", side_effect=racing):
            code, out, err = self.report()
        self.assertEqual(code, 0, out + err)
        self.assertIn("Report R0002", self.html_texts("R0002"))          # rebuilt and re-checked with its number
        self.assertEqual(self.entries("report_created")[-1]["detail"]["report_id"], "R0002")

    def test_format_html_only(self):
        code, out, err = self.report("--format", "html")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(sorted(p.name for p in (self.reports / "R0001").iterdir()),
                         ["honesty-notes.json", "report.html"])
        self.assertEqual(self.entries("report_created")[-1]["detail"]["formats"], ["html"])

    def test_default_format_is_both(self):
        self.report()
        self.assertEqual(self.entries("report_created")[-1]["detail"]["formats"], ["html", "pdf"])

    def test_no_recheck(self):
        with mock.patch("forensicsre.core.hashing.hash_file", side_effect=AssertionError("must not re-hash")):
            code, out, err = self.report("--no-recheck", "--format", "html")
        self.assertEqual(code, 0, out + err)
        self.assertIn("not re-checked", err)
        self.assertIs(self.entries("report_created")[-1]["detail"]["rechecked"], False)
        self.assertTrue(any("was not re-checked" in t for t in self.html_texts()))

    def test_nothing_written_outside_the_report_folder(self):
        before = cases.snapshot_tree(self.case.dir)
        self.report()
        after = cases.snapshot_tree(self.case.dir)
        changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
        self.assertEqual([k for k in changed if not k.replace("\\", "/").startswith("reports/R0001/")],
                         ["custody.jsonl"])

    def test_evidence_verify_is_never_called(self):
        with mock.patch("forensicsre.core.evidence.EvidenceStore.verify", side_effect=AssertionError("writes custody")):
            code, out, err = self.report()
        self.assertEqual(code, 0, out + err)
        self.assertFalse(self.entries("evidence_verified"))


# ----- refusal, broken chain, mismatch ------------------------------------------------------------------------------

class RefusalTests(Base):
    def test_refused_report_saves_nothing(self):
        doc = importlib.import_module("forensicsre.report.document")
        real = doc.build_segments

        def without_legend(data):
            return [s for s in real(data) if s.get("role") != "code_legend"]
        with mock.patch.object(doc, "build_segments", side_effect=without_legend):
            code, out, err = self.report()
        self.assertEqual(code, 2, out + err)
        self.assertFalse(any(self.reports.iterdir()))
        self.assertIn("refused", err)
        self.assertIn("[R3]", err)
        self.assertFalse(self.entries("report_created"))
        refused = self.entries("report_refused")
        self.assertEqual(len(refused), 1)
        d = refused[0]["detail"]
        self.assertEqual(set(d), {"rules", "problems"})                  # rule ids and counts only, no texts
        self.assertEqual(d["rules"], {"R3": 1})
        self.assertEqual(d["problems"], 1)
        self.assertTrue(self.case.custody.verify()[0])


class BrokenChainTests(Base):
    def test_broken_chain_is_saved_loudly(self):
        cases.break_custody_line(self.case, 3, action="changed by hand")
        code, out, err = self.report()
        self.assertEqual(code, 0, out + err)
        self.assertIn("NOT intact", err)
        d = self.entries("report_created")[-1]["detail"]
        self.assertIs(d["custody_intact"], False)
        texts = self.html_texts()
        self.assertTrue(any("NOT intact" in t for t in texts))
        self.assertGreaterEqual(sum("cannot be trusted" in t for t in texts), 2)
        self.assertFalse(any(t.startswith("Final fingerprint of the custody log") for t in texts))


class MismatchTests(Base):
    def test_entry_added_between_build_and_log(self):
        mod = save_mod()

        def intruder(case):
            case.custody.record("someone_else", {"note": "added while the report was being saved"})
        with mock.patch.object(mod, "_before_logging", side_effect=intruder):
            code, out, err = self.report()
        self.assertEqual(code, 0, out + err)
        self.assertIn("fingerprint", err.lower())
        entry = self.entries("report_created")[-1]
        self.assertIs(entry["detail"]["fingerprint_mismatch"], True)
        self.assertNotEqual(entry["prev_hash"], entry["detail"]["fingerprint_shown"])


# ----- safe writing -------------------------------------------------------------------------------------------------

class WriteSafetyTests(Base):
    def test_fsync_before_rename(self):
        mod = save_mod()
        events = []
        real_fsync, real_rename = os.fsync, mod._rename

        def rec_fsync(fd):
            events.append("fsync")
            return real_fsync(fd)

        def rec_rename(a, b):
            events.append("rename:" + Path(b).name)
            return real_rename(a, b)
        with mock.patch.object(mod.os, "fsync", side_effect=rec_fsync), \
                mock.patch.object(mod, "_rename", side_effect=rec_rename), mock.patch.object(mod, "POSIX", False):
            code, out, err = self.report()
        self.assertEqual(code, 0, out + err)
        for name in FILES:
            i = events.index("rename:" + name)
            self.assertEqual(events[i - 1], "fsync", events)

    def test_folder_fsync_only_on_posix(self):
        mod = save_mod()
        for posix, expected in ((False, 0), (True, 1)):
            with self.subTest(posix=posix):
                calls = []
                with mock.patch.object(mod, "POSIX", posix), \
                        mock.patch.object(mod, "_fsync_dir_handle", side_effect=lambda p: calls.append(p)):
                    code, out, err = self.report("--format", "html")
                self.assertEqual(code, 0, out + err)
                self.assertEqual(len([c for c in calls if Path(c).name.startswith("R")]), expected, calls)

    def test_rename_retried_then_exit_3_with_partial_kept(self):
        mod = save_mod()
        with mock.patch.object(mod, "_rename", side_effect=PermissionError(13, "locked by another program")) as ren, \
                mock.patch.object(mod, "_sleep") as slept:
            code, out, err = self.report("--format", "html")
        self.assertEqual(code, 3, out + err)
        self.assertEqual(ren.call_count, mod.RENAME_TRIES)
        self.assertEqual(slept.call_count, mod.RENAME_TRIES - 1)
        self.assertTrue((self.reports / "R0001" / "report.html.partial").is_file())
        self.assertFalse((self.reports / "R0001" / "report.html").exists())
        self.assertFalse(self.entries("report_created"))
        self.assertIn(".partial", err)

    def test_rename_succeeds_after_a_retry(self):
        mod = save_mod()
        real = mod._rename
        state = {"n": 0}

        def flaky(a, b):
            state["n"] += 1
            if state["n"] == 1:
                raise PermissionError(13, "briefly locked")
            return real(a, b)
        with mock.patch.object(mod, "_rename", side_effect=flaky), mock.patch.object(mod, "_sleep"):
            code, out, err = self.report("--format", "html")
        self.assertEqual(code, 0, out + err)
        self.assertTrue((self.reports / "R0001" / "report.html").is_file())

    def test_custody_append_failure_gives_exit_3(self):
        real = type(self.case.custody).record

        def failing(log, action, detail=None):
            if action == "report_created":
                raise OSError(28, "No space left on device")
            return real(log, action, detail)
        with mock.patch("forensicsre.core.custody.CustodyLog.record", autospec=True, side_effect=failing):
            code, out, err = self.report("--format", "html")
        self.assertEqual(code, 3, out + err)
        self.assertTrue((self.reports / "R0001" / "report.html").is_file())
        self.assertIn("not logged", err)

    def test_unlogged_folder_is_warned_in_the_next_report(self):
        mod = save_mod()
        with mock.patch.object(mod, "_rename", side_effect=PermissionError(13, "locked")), \
                mock.patch.object(mod, "_sleep"):
            self.assertEqual(self.report("--format", "html")[0], 3)
        code, out, err = self.report("--format", "html")
        self.assertEqual(code, 0, out + err)
        texts = self.html_texts("R0002")
        warn = [t for t in texts if "R0001" in t and "report_created" in t]
        self.assertTrue(warn, texts[-30:])
        self.assertIn(".partial", warn[0])


class TerminalTests(Base):
    def test_no_bare_print(self):
        for path in (ROOT / "forensicsre" / "report" / "save.py", ROOT / "forensicsre" / "cli.py"):
            self.assertNotIn("print(", path.read_text(encoding="utf-8"), path.name)

    def test_output_is_coded(self):
        cases.add_finding(self.case, title="title \x1b[2J" + "safe", severity="low", source="manual")
        code, out, err = self.report("--format", "html")
        self.assertEqual(code, 0, out + err)
        self.assertNotIn("\x1b", out + err)
        self.assertTrue(re.search(r"Report R0001 saved", out), out)


if __name__ == "__main__":
    unittest.main()
