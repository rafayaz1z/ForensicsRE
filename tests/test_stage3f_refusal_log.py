"""Owner decision for G32 point 11 (session 2026-12-12b): a refused report ALWAYS prints its reasons and exits 2, also
when its report_refused custody entry cannot be written (disk full, lock timeout, any OSError). The screen then says
that the refusal could not be logged and why. "A report_refused entry was added" is printed only when it really was.
"""
import contextlib
import errno
import importlib
import io
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from test_stage3f3 import hold_lock_raw  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.core import custody as custody_mod  # noqa: E402

ADDED = "A report_refused entry was added"


@contextlib.contextmanager
def refusing():
    """Make the honesty check refuse: the code legend is left out (rule R3)."""
    doc = importlib.import_module("forensicsre.report.document")
    real = doc.build_segments
    with mock.patch.object(doc, "build_segments",
                           side_effect=lambda data: [s for s in real(data) if s.get("role") != "code_legend"]):
        yield


class Base(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.case = cases.analyzed_case(self.base)

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def report(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.base), "report", "--case", "T3B", "--format", "html"])
        return code, out.getvalue(), err.getvalue()

    def actions(self):
        return [e.get("action") for e in self.case.custody.entries()]

    def assert_refused_screen(self, code, out, err):
        self.assertEqual(code, 2, out + err)
        self.assertIn("Report refused by the honesty checks", err)
        self.assertIn("[R3]", err)                              # the reason is printed
        self.assertFalse(any((self.case.dir / "reports").iterdir()))


class RefusalLoggingTests(Base):
    def test_append_fails_reasons_still_printed(self):
        real = custody_mod.CustodyLog.record

        def failing(log, action, detail=None):
            if action == "report_refused":
                raise OSError(errno.ENOSPC, "No space left on device")
            return real(log, action, detail)
        before = self.case.custody.path.read_bytes()
        with refusing(), mock.patch.object(custody_mod.CustodyLog, "record", autospec=True, side_effect=failing):
            code, out, err = self.report()
        self.assert_refused_screen(code, out, err)
        self.assertNotIn(ADDED, err)
        self.assertIn("could not be logged", err)
        self.assertIn("No space left on device", err)
        self.assertEqual(self.case.custody.path.read_bytes(), before)

    def test_lock_timeout_reasons_still_printed(self):
        before = self.case.custody.path.read_bytes()
        with refusing(), mock.patch.object(custody_mod, "LOCK_TIMEOUT", 0.3), \
                hold_lock_raw(self.case.dir / "custody.lock"):
            code, out, err = self.report()
        self.assert_refused_screen(code, out, err)
        self.assertNotIn(ADDED, err)
        self.assertIn("could not be logged", err)
        self.assertIn("lock", err)
        self.assertEqual(self.case.custody.path.read_bytes(), before)

    def test_damaged_custody_line_entry_really_added(self):
        path = self.case.custody.path                           # line 2 becomes a really damaged line (not JSON)
        lines = path.read_bytes().split(b"\n")
        lines[1] = b'{"seq": 2, "half line \xff'
        path.write_bytes(b"\n".join(lines))
        with refusing():
            code, out, err = self.report()
        self.assert_refused_screen(code, out, err)
        self.assertIn(ADDED, err)                               # true here: record() appends after a damaged line
        self.assertEqual(self.actions()[-1], "report_refused")
        self.assertFalse(self.case.custody.verify()[0])         # the damage is still reported, never repaired

    def test_logged_normally(self):
        with refusing():
            code, out, err = self.report()
        self.assert_refused_screen(code, out, err)
        self.assertIn(ADDED, err)
        self.assertNotIn("could not be logged", err)


if __name__ == "__main__":
    unittest.main()
