"""Carving is opt-in (owner decision 2026-12-14, replaces D-52): `run.py analyze --addon disk --carve`.

Off by default: no carving finding, no carved folder, the summary, the summary finding's "not checked" list, the
work file, the custody entry and the saved report say "carving not run". With --carve: the carving finding as before.
--carve with another add-on is refused (exit 2), never ignored silently.
"""
import contextlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import disk_builders as D  # noqa: E402
import image_builders as I  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.core import addons  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def image_with_png():
    img = bytearray(D.mbr_image([(0x83, 2048, 2048)], size_sectors=8192))
    png = I.png()
    img[6000 * 512:6000 * 512 + len(png)] = png
    return bytes(img)


class CarveOptInTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        shutil.copytree(ROOT / "addons", self.base / "addons")
        self.case = cases.new_case(self.base)
        cases.add_evidence(self.case, "d.img", image_with_png())

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def run_disk(self, **kw):
        module, manifest = addons.load_entry(ROOT, "disk")
        with cases.frozen_time():
            return module.run(self.case, "E001", root=self.base, manifest=manifest, **kw)

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(["--root", str(self.base), *argv])
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue() + err.getvalue()

    def test_off_by_default(self):
        r = self.run_disk()
        findings = self.case.findings.read()[0]
        self.assertEqual([f for f in findings if "carving" in f.tags], [])
        self.assertIn("Carving: not run", r["summary_text"])
        summary = next(f for f in findings if "summary" in f.tags)
        self.assertTrue(any(n.startswith("carving not run") for n in summary.not_checked), summary.not_checked)
        work = self.case.dir / "work"
        self.assertFalse((work / "E001-disk-001-carved").exists())
        report = json.loads((work / "E001-disk-001.json").read_text(encoding="utf-8"))
        self.assertEqual(report["carving"], {"run": False})
        entries = self.case.custody.entries()
        started = next(e for e in entries if e["action"] == "analysis_started")
        finished = entries[-1]
        self.assertIs(started["detail"]["carve"], False)
        self.assertEqual(finished["detail"]["carving"], "not run")
        self.assertIsNone(finished["detail"]["carved_files"])
        self.assertTrue(self.case.custody.verify()[0])

    def test_on_when_asked(self):
        r = self.run_disk(carve=True)
        f = next(f for f in self.case.findings.read()[0] if "carving" in f.tags)
        self.assertIn("Possible files found by carving: 1", f.title)
        self.assertNotIn("Carving: not run", r["summary_text"])
        entries = self.case.custody.entries()
        self.assertIs(next(e for e in entries if e["action"] == "analysis_started")["detail"]["carve"], True)
        self.assertEqual(entries[-1]["detail"]["carving"], "run")
        self.assertEqual(entries[-1]["detail"]["carved_files"], 1)

    def test_cli_flag_and_report_text(self):
        code, text = self.cli("analyze", "--case", "T3B", "--evidence", "E001", "--addon", "disk")
        self.assertEqual(code, 0, text)
        self.assertIn("Carving: not run", text)
        from forensicsre.report.save import save_report
        with cases.frozen_time():
            r = save_report(self.case, formats=("html",), recheck=True, share=False)
        self.assertEqual(r["status"], "saved", r)
        html = (self.case.dir / "reports" / "R0001" / "report.html").read_text(encoding="utf-8")
        self.assertIn("carving not run", html)
        code, text = self.cli("analyze", "--case", "T3B", "--evidence", "E001", "--addon", "disk", "--carve")
        self.assertEqual(code, 0, text)
        self.assertIn("Possible files found by carving: 1", "\n".join(
            f.title for f in self.case.findings.read()[0]))

    def test_carve_with_another_addon_is_refused(self):
        code, text = self.cli("analyze", "--case", "T3B", "--evidence", "E001", "--addon", "pictures", "--carve")
        self.assertEqual(code, 2)
        self.assertIn("--carve", text)
        self.assertEqual([e for e in self.case.custody.entries() if e["action"] == "analysis_started"], [])


if __name__ == "__main__":
    unittest.main()
