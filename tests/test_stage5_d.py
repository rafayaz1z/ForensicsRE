"""Session 2026-12-13d, step 3 (owner's list a to h).

a) checks.article() is a fixed table: NTFS, exFAT, ext4 -> "an"; FAT12/16/32 -> "a"; anything else "a".
b) Disk images add-on 0.3.1.
c) G40 point 11 accepted: the report's code legend says a double quote inside a name from a disk image is shown as
   ' in findings and the work-file listing keeps the exact name.
d) case.json is written atomically (case.json.partial opened "xb", flush, fsync, rename); no .partial is left.
e) On Windows, Python older than 3.12 (no os.path.isjunction) is refused with a clear message; CLAUDE.md says 3.12.
f) the 2026-12-13 and 2026-12-13b run logs carry the PKT (UTC+5) note.
g) GAPS.md has the five new gaps of the Stage 3 review.
"""
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


class ArticleTableTests(unittest.TestCase):
    def test_fixed_table(self):
        from forensicsre.engines.disk import checks
        for kind in ("NTFS", "exFAT", "ext4"):
            self.assertEqual(checks.article(kind), "an", kind)
        for kind in ("FAT12", "FAT16", "FAT32"):
            self.assertEqual(checks.article(kind), "a", kind)
        for kind in ("Flash", "HFS+", "XFS", "", "unknown"):        # default "a", never guessed from the letter
            self.assertEqual(checks.article(kind), "a", kind)


class ManifestTests(unittest.TestCase):
    def test_disk_addon_version(self):
        m = json.loads((ROOT / "addons" / "disk" / "addon.json").read_text(encoding="utf-8"))
        self.assertEqual(m["version"], "0.9.0")


class LegendTests(unittest.TestCase):
    def test_legend_states_the_quote_rule(self):
        from forensicsre.report import document
        legend = document.CODE_LEGEND
        self.assertIn("A double quote inside a name from a disk image is shown as ' in findings", legend)
        self.assertIn("the work-file listing keeps the exact name", legend)


class AtomicCaseJsonTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fre-5d-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_case_json_written_through_partial_and_rename(self):
        from forensicsre.core.case import Case
        calls = []
        real = os.rename

        def spy(src, dst, *a, **kw):
            calls.append((Path(src).name, Path(dst).name))
            return real(src, dst, *a, **kw)

        with mock.patch("os.rename", side_effect=spy):
            case = Case.create(self.tmp, "T5D", "Lab Examiner", "title", authorized=True)
        self.assertIn(("case.json.partial", "case.json"), calls)
        self.assertEqual(list(case.dir.glob("*.partial")), [])
        meta = json.loads((case.dir / "case.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["case_id"], "T5D")

    def test_existing_partial_is_refused_not_overwritten(self):
        from forensicsre.core import case as case_mod
        d = self.tmp / "cases" / "T5E"
        with mock.patch.object(case_mod.Path, "mkdir", autospec=True,
                               side_effect=lambda self, *a, **kw: (os.makedirs(self, exist_ok=True),
                                                                   (self.parent / "case.json.partial").write_text("x")
                                                                   if self.name == "reports" else None)):
            with self.assertRaises(FileExistsError):
                case_mod.Case.create(self.tmp, "T5E", "Lab Examiner", "title", authorized=True)
        self.assertEqual((d / "case.json.partial").read_text(), "x")     # never replaced
        self.assertFalse((d / "case.json").exists())


class PythonVersionTests(unittest.TestCase):
    def test_windows_needs_312(self):
        from forensicsre.core import pycheck
        msg = pycheck.python_problem((3, 11, 9), "nt")
        self.assertIsNotNone(msg)
        self.assertIn("3.12", msg)
        self.assertIn("junction", msg)
        self.assertIsNone(pycheck.python_problem((3, 12, 0), "nt"))
        self.assertIsNone(pycheck.python_problem((3, 14, 6), "nt"))

    def test_entry_points_call_the_check(self):
        self.assertIn("python_problem", (ROOT / "run.py").read_text(encoding="utf-8"))
        from forensicsre import cli
        from forensicsre.core import pycheck
        with mock.patch.object(pycheck, "python_problem", return_value="too old"):
            with mock.patch("sys.stderr"):
                self.assertEqual(cli.main(["board"]), 1)

    def test_docs_say_312(self):
        self.assertIn("Python 3.12 or newer", (ROOT / "CLAUDE.md").read_text(encoding="utf-8"))
        self.assertIn("Python 3.12 or newer", (ROOT / "README.md").read_text(encoding="utf-8"))


class DocsTests(unittest.TestCase):
    def test_run_logs_have_the_time_zone_note(self):
        for name in ("RUN_LOG_2026-12-13.md", "RUN_LOG_2026-12-13b.md", "RUN_LOG_2026-12-13c.md"):
            text = (ROOT / "docs" / name).read_text(encoding="utf-8")
            self.assertIn("UTC+5", text, name)
            self.assertIn("Pakistan Standard Time", text, name)

    def test_new_gaps(self):
        text = (ROOT / "docs" / "GAPS.md").read_text(encoding="utf-8")
        for gid, words in (("G42", "outside anchor"), ("G43", "link check"), ("G44", "network drive"),
                           ("G45", "ID_RE"), ("G46", "resolved twice")):
            row = next((ln for ln in text.splitlines() if ln.startswith(f"| {gid} |")), "")
            self.assertIn(words, row, gid)

    def test_review_has_one_cli_line(self):
        text = (ROOT / "docs" / "review" / "stage3_review.txt").read_text(encoding="utf-8")
        self.assertEqual(sum(1 for ln in text.splitlines() if "cli.py:" in ln), 1)


if __name__ == "__main__":
    unittest.main()
