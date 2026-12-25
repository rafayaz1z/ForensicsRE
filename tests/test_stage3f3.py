"""Stage 3 checkpoint 3f3 (owner decisions after the 3f review).

a. Case ids: Case.__init__ refuses an id that is not CASE_ID_RE.fullmatch ("../x", an absolute path, "T3B\\n");
   Case.create uses fullmatch too; a case folder or a reports folder that is a symlink or a junction is refused.
b. save.py: an OSError (disk full and others) while writing a report file gives files_not_saved: the complete files
   and the kept .partial files are listed, exit 3, no report_created entry, the next report warns.
c. CustodyLog.record() holds a lock on a separate custody.lock file while it reads the last hash and appends; a lock
   held by someone else makes it wait, then fail with a clear OSError (report: exit 3, not logged); a lock held by a
   process that dies is released by the system. The custody format does not change.
The lock in these tests is taken with the raw OS calls (msvcrt.locking on byte 0, fcntl.flock), not with the new
helper, so the tests fail (not error) on the old code.
"""
import contextlib
import errno
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.core import custody as custody_mod  # noqa: E402
from forensicsre.core.case import Case  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
WINDOWS = os.name == "nt"


def make_dir_link(link: Path, target: Path, kind: str):
    """Make a directory symlink or (Windows) junction, or skip the test with the reason."""
    if kind == "symlink":
        try:
            os.symlink(target, link, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            raise unittest.SkipTest(f"this system does not allow a directory symlink here: {exc}")
    else:
        if not WINDOWS:
            raise unittest.SkipTest("junctions exist only on Windows")
        import _winapi
        try:
            _winapi.CreateJunction(str(target), str(link))
        except OSError as exc:
            raise unittest.SkipTest(f"could not make a junction: {exc}")


@contextlib.contextmanager
def hold_lock_raw(lock_path: Path):
    """Hold the custody lock the way the product must take it, with the OS calls directly."""
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o644)
    try:
        if WINDOWS:
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            yield
        finally:
            if WINDOWS:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


HOLDER = r"""
import os, sys, time
fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o644)
if os.name == "nt":
    import msvcrt
    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
else:
    import fcntl
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
print("locked", flush=True)
time.sleep(120)
"""


class Base(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.base), *argv])
        return code, out.getvalue(), err.getvalue()


# ----- a. case ids and links ----------------------------------------------------------------------------------------

class CaseIdTests(Base):
    def test_init_refuses_ids_that_are_not_plain(self):
        case = cases.new_case(self.base, "T3B")
        outside = self.base / "x"                       # a real case folder outside cases/: "../x" would load it
        shutil.copytree(case.dir, outside)
        for bad in ("../x", str(outside.resolve()), "T3B\n", "T3B/../T3B", "a", "", "-T3B"):
            with self.subTest(case_id=bad):
                with self.assertRaises(ValueError):
                    Case(self.base, bad)

    def test_create_refuses_a_trailing_line_break(self):
        before = sorted(p.name for p in (self.base / "cases").iterdir()) if (self.base / "cases").exists() else []
        with self.assertRaises(ValueError):
            Case.create(self.base, "T3B\n", "Examiner", "title", True)
        after = sorted(p.name for p in (self.base / "cases").iterdir()) if (self.base / "cases").exists() else []
        self.assertEqual(after, before)

    def test_plain_ids_still_work(self):
        cases.new_case(self.base, "T3B")
        self.assertEqual(Case(self.base, "T3B").case_id, "T3B")
        cases.new_case(self.base, "Case_2-x")
        self.assertEqual(Case(self.base, "Case_2-x").case_id, "Case_2-x")

    def _case_folder_link(self, kind):
        real = cases.new_case(self.base, "T3B")
        make_dir_link(self.base / "cases" / "LNK", real.dir, kind)
        with self.assertRaises(ValueError) as ctx:
            Case(self.base, "LNK")
        self.assertIn("link", str(ctx.exception))

    def test_case_folder_symlink_refused(self):
        self._case_folder_link("symlink")

    def test_case_folder_junction_refused(self):
        self._case_folder_link("junction")

    def _reports_link(self, kind):
        case = cases.new_case(self.base, "T3B")
        target = self.base / "elsewhere"
        target.mkdir()
        os.rename(case.dir / "reports", case.dir / "reports_moved")
        make_dir_link(case.dir / "reports", target, kind)
        with self.assertRaises(ValueError):
            Case(self.base, "T3B")
        code, out, err = self.run_cli("report", "--case", "T3B", "--format", "html")
        self.assertEqual(code, 1, out + err)
        self.assertTrue(err.startswith("Error: "), err)
        self.assertEqual(list(target.iterdir()), [])

    def test_reports_folder_symlink_refused(self):
        self._reports_link("symlink")

    def test_reports_folder_junction_refused(self):
        self._reports_link("junction")

    def test_cli_still_checks_the_id(self):
        code, out, err = self.run_cli("custody", "verify", "--case", "../x")
        self.assertEqual(code, 1)
        self.assertIn("paths are refused", err)


# ----- b. disk full while writing -----------------------------------------------------------------------------------

class DiskFullTests(Base):
    def setUp(self):
        super().setUp()
        self.case = cases.analyzed_case(self.base)
        self.reports = self.case.dir / "reports"

    def test_enospc_on_the_pdf_after_the_html_is_complete(self):
        from forensicsre.report import save as save_mod
        evidence = Path(self.case.evidence.all()[0]["path"])
        ev_before = evidence.read_bytes()
        real_open = open

        class Full:
            def __init__(self, fh):
                self.fh = fh

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.fh.close()
                return False

            def write(self, data):
                self.fh.write(data[:100])
                raise OSError(errno.ENOSPC, "No space left on device")

            def flush(self):
                self.fh.flush()

            def fileno(self):
                return self.fh.fileno()

        def fake_open(path, mode="r", *a, **k):
            fh = real_open(path, mode, *a, **k)
            return Full(fh) if str(path).endswith("report.pdf.partial") else fh

        with mock.patch.object(save_mod, "open", side_effect=fake_open, create=True):
            code, out, err = self.run_cli("report", "--case", "T3B", "--format", "both")
        self.assertEqual(code, 3, out + err)
        folder = self.reports / "R0001"
        self.assertTrue((folder / "report.html").is_file())
        self.assertFalse((folder / "report.html.partial").exists())
        self.assertTrue((folder / "report.pdf.partial").is_file())
        self.assertFalse((folder / "report.pdf").exists())
        self.assertNotIn("report_created", [e["action"] for e in self.case.custody.entries()])
        self.assertIn("report.html", err)                       # named as complete
        self.assertIn("report.pdf.partial", err)                # named as kept
        self.assertIn("Complete files", err)
        self.assertEqual(evidence.read_bytes(), ev_before)
        html_before = (folder / "report.html").read_bytes()
        code, out, err = self.run_cli("report", "--case", "T3B", "--format", "html")
        self.assertEqual(code, 0, out + err)
        text = (self.reports / "R0002" / "report.html").read_text(encoding="utf-8")
        self.assertIn("Report folder R0001 has no report_created entry", text)
        self.assertIn(".partial", text)
        self.assertEqual((folder / "report.html").read_bytes(), html_before)
        self.assertTrue((folder / "report.pdf.partial").is_file())

    def test_other_oserror_while_writing_gives_exit_3(self):
        from forensicsre.report import save as save_mod
        with mock.patch.object(save_mod.os, "fsync", side_effect=OSError(errno.EIO, "Input/output error")):
            code, out, err = self.run_cli("report", "--case", "T3B", "--format", "html")
        self.assertEqual(code, 3, out + err)
        self.assertIn("report.html.partial", err)
        self.assertNotIn("report_created", [e["action"] for e in self.case.custody.entries()])

    def test_folder_fsync_error_on_posix_gives_exit_3(self):
        # Found on Ubuntu in the first 3f3 run: the reports-folder fsync ran outside the error handling (exit 1).
        from forensicsre.report import save as save_mod
        with mock.patch.object(save_mod, "POSIX", True), \
                mock.patch.object(save_mod, "_fsync_dir_handle", side_effect=OSError(errno.EIO, "Input/output error")):
            code, out, err = self.run_cli("report", "--case", "T3B", "--format", "html")
        self.assertEqual(code, 3, out + err)
        self.assertNotIn("report_created", [e["action"] for e in self.case.custody.entries()])


# ----- c. custody lock ----------------------------------------------------------------------------------------------

class CustodyLockTests(Base):
    def setUp(self):
        super().setUp()
        self.case = cases.new_case(self.base, "T3B")
        self.log = self.case.custody
        self.lock = self.case.dir / "custody.lock"

    def test_record_waits_for_the_lock_and_then_gives_up(self):
        before = self.log.path.read_bytes()
        with mock.patch.object(custody_mod, "LOCK_TIMEOUT", 0.6, create=True):
            with hold_lock_raw(self.lock):
                start = time.monotonic()
                with self.assertRaises(OSError) as ctx:
                    self.log.record("blocked", {})
                waited = time.monotonic() - start
        self.assertGreaterEqual(waited, 0.5)
        self.assertLess(waited, 10)
        self.assertIn("lock", str(ctx.exception))
        self.assertEqual(self.log.path.read_bytes(), before)    # nothing written while locked

    def test_record_goes_on_when_the_lock_is_free_again(self):
        with hold_lock_raw(self.lock):
            pass
        self.log.record("after", {})
        self.assertTrue(self.log.verify()[0])

    def test_lock_of_a_dead_process_is_released(self):
        holder = subprocess.Popen([sys.executable, "-c", HOLDER, str(self.lock)], stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(holder.stdout.readline().strip(), "locked")
            with mock.patch.object(custody_mod, "LOCK_TIMEOUT", 0.4, create=True):
                with self.assertRaises(OSError):
                    self.log.record("while_held", {})
            holder.kill()
            holder.wait(timeout=30)
        finally:
            if holder.poll() is None:
                holder.kill()
            holder.stdout.close()
        with mock.patch.object(custody_mod, "LOCK_TIMEOUT", 10, create=True):
            self.log.record("after_death", {})
        self.assertTrue(self.log.verify()[0])
        self.assertEqual(self.log.entries()[-1]["action"], "after_death")

    def test_lock_file_stays_empty_and_format_is_unchanged(self):
        entry = self.log.record("format_check", {"a": 1})
        self.assertEqual(sorted(entry), sorted(custody_mod.REQUIRED))
        self.assertTrue(self.lock.is_file())
        self.assertEqual(self.lock.read_bytes(), b"")
        line = self.log.path.read_text(encoding="utf-8").splitlines()[-1]
        self.assertEqual(json.loads(line), entry)

    def test_old_sample_log_still_verifies_with_the_same_fingerprint(self):
        sample = ROOT / "tests" / "data" / "custody_stage1_sample.jsonl"
        copy = self.base / "old.jsonl"
        copy.write_bytes(sample.read_bytes())
        log = custody_mod.CustodyLog(copy, "x")
        ok, message, _ = log.verify()
        self.assertTrue(ok, message)
        expected = (ROOT / "tests" / "data" / "custody_stage1_sample.last_hash.txt")
        if expected.is_file():
            self.assertEqual(log.last_hash(), expected.read_text(encoding="utf-8").strip())
        log.record("appended_by_3f3", {})
        self.assertTrue(log.verify()[0])

    def test_report_exits_3_when_the_lock_times_out(self):
        cases.add_finding(self.case, title="t", severity="low", source="manual")
        with mock.patch.object(custody_mod, "LOCK_TIMEOUT", 0.4, create=True):
            with hold_lock_raw(self.lock):
                code, out, err = self.run_cli("report", "--case", "T3B", "--format", "html")
        self.assertEqual(code, 3, out + err)
        self.assertIn("not logged", err)
        self.assertTrue((self.case.dir / "reports" / "R0001" / "report.html").is_file())


if __name__ == "__main__":
    unittest.main()
