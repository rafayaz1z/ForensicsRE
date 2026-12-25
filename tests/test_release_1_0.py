"""Release 1.0: the version the tool reports, and `init` and `collect` without a keyboard (a clear message, no raw Python error)."""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(*args, root=None, stdin=subprocess.DEVNULL, text=None):
    where = ["--root", str(root)] if root else []
    given = {"input": text} if text is not None else {"stdin": stdin}
    return subprocess.run([sys.executable, str(ROOT / "run.py"), *where, *args], capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=ROOT, timeout=60, **given)


class Version(unittest.TestCase):
    def test_version_option(self):
        p = run("--version")
        self.assertEqual((p.returncode, p.stdout.strip()), (0, "ForensicsRE 1.2.0"))
        self.assertIn("ForensicsRE 1.2.0", run("--help").stdout)

    def test_case_custody_and_report(self):
        with tempfile.TemporaryDirectory() as box:
            self.assertEqual(run("init", "--case-id", "V1", "--examiner", "Examiner A", "--authorized", root=box).returncode, 0)
            case = Path(box) / "cases" / "V1"
            self.assertEqual(json.loads((case / "case.json").read_text(encoding="utf-8"))["tool"]["version"], "1.2.0")
            line = (case / "custody.jsonl").read_text(encoding="utf-8").splitlines()[0]
            self.assertEqual(json.loads(line)["tool"], {"name": "ForensicsRE", "version": "1.2.0"})
            self.assertEqual(run("report", "--case", "V1", "--format", "html", root=box).returncode, 0)
            page = next(case.glob("reports/**/*.html")).read_text(encoding="utf-8")
            self.assertIn("ForensicsRE 1.2.0", page)


class NoKeyboard(unittest.TestCase):
    def test_init(self):
        with tempfile.TemporaryDirectory() as box:
            p = run("init", "--case-id", "K1", "--examiner", "Examiner A", root=box)
            self.assertEqual(p.returncode, 1)
            self.assertNotIn("Traceback", p.stderr)
            self.assertNotIn("EOFError", p.stderr)
            self.assertIn("no keyboard input", p.stderr)
            self.assertIn("--authorized", p.stderr)
            self.assertFalse((Path(box) / "cases" / "K1").exists())

    def test_init_with_a_typed_answer(self):
        with tempfile.TemporaryDirectory() as box:
            self.assertEqual(run("init", "--case-id", "K2", "--examiner", "Examiner A", root=box, text="YES\n").returncode, 0)
            self.assertNotEqual(run("init", "--case-id", "K3", "--examiner", "Examiner A", root=box, text="no\n").returncode, 0)
            self.assertFalse((Path(box) / "cases" / "K3").exists())

    def test_collect(self):
        with tempfile.TemporaryDirectory() as box:
            shutil.copytree(ROOT / "addons" / "live_response", Path(box) / "addons" / "live_response")
            run("init", "--case-id", "K4", "--examiner", "Examiner A", "--authorized", root=box)
            p = run("collect", "--case", "K4", root=box)
            self.assertEqual(p.returncode, 1)
            self.assertNotIn("Traceback", p.stderr)
            self.assertIn("no keyboard input", p.stderr)
            self.assertIn("--yes", p.stderr)


if __name__ == "__main__":
    unittest.main()
