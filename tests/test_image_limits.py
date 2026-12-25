"""Demo build item 1 (docs/DEMO_PLAN.md): read-size and time limits of the disk add-on as options.

`run.py analyze --addon disk --max-read-mib N --max-seconds S` sets the read budget and the time budget of every
image reader the disk add-on opens (partition tables, each volume, carving). Without the options the defaults are
unchanged (tables 64 MiB / 10 s, volumes 256 MiB / 20 s, carving 256 MiB / 20 s). The limits used are always in the
analysis_started custody entry; when the examiner changed them, the summary finding (and so the saved report) says
so, with the defaults, and the summary finding is tagged "limits-changed". Bad values and the options with another
add-on are refused (exit 2), never ignored.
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
MIB = 1024 * 1024


def image_with_png():
    """MBR image of 4 MiB, one partition at sectors 2048..4095, a PNG in the unpartitioned space after it."""
    img = bytearray(D.mbr_image([(0x83, 2048, 2048)], size_sectors=8192))
    png = I.png()
    img[7900 * 512:7900 * 512 + len(png)] = png
    return bytes(img)


class ImageLimitTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        shutil.copytree(ROOT / "addons", self.base / "addons")
        self.case = cases.new_case(self.base)
        cases.add_evidence(self.case, "d.img", image_with_png())

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def module(self):
        return addons.load_entry(ROOT, "disk")

    def run_disk(self, **kw):
        module, manifest = self.module()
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

    def started(self):
        return next(e for e in self.case.custody.entries() if e["action"] == "analysis_started")["detail"]

    def summary(self):
        return next(f for f in self.case.findings.read()[0] if "summary" in f.tags)

    # --- defaults unchanged -------------------------------------------------------------------------------------
    def test_default_values_unchanged(self):
        module, _ = self.module()
        self.assertEqual(module.VOLUME_READ_BUDGET, 256 * MIB)
        self.assertEqual(module.VOLUME_SECONDS, 20.0)
        self.assertEqual(module.CARVE_READ_BUDGET, 256 * MIB)
        self.assertEqual(module.CARVE_SECONDS, 20.0)
        from forensicsre.engines.disk import reader
        self.assertEqual(reader.READ_BUDGET, 64 * MIB)
        self.assertEqual(reader.TIME_LIMIT, 10.0)

    def test_defaults_recorded_in_custody_and_not_flagged(self):
        r = self.run_disk(carve=True)
        limits = self.started()["limits"]
        self.assertIs(limits["changed"], False)
        self.assertEqual(limits["read_bytes"], {"tables": 64 * MIB, "volumes": 256 * MIB, "carving": 256 * MIB})
        self.assertEqual(limits["seconds"], {"tables": 10.0, "volumes": 20.0, "carving": 20.0})
        self.assertNotIn("Limits changed", r["summary_text"])
        self.assertNotIn("limits-changed", self.summary().tags)
        carved = next(f for f in self.case.findings.read()[0] if "carving" in f.tags)
        self.assertIn("Possible files found by carving: 1", carved.title)

    # --- changed limits ----------------------------------------------------------------------------------------
    def test_lower_read_limit_takes_effect(self):
        r = self.run_disk(carve=True, max_read_mib=1)
        limits = self.started()["limits"]
        self.assertIs(limits["changed"], True)
        self.assertEqual(limits["read_bytes"], {"tables": MIB, "volumes": MIB, "carving": MIB})
        self.assertEqual(limits["requested"], {"max_read_mib": 1, "max_seconds": None})
        report = json.loads((self.case.dir / "work" / "E001-disk-001.json").read_text(encoding="utf-8"))
        self.assertEqual(report["carving"]["files"], [])
        self.assertIn("read limit", [s["reason"] for s in report["carving"]["incomplete_steps"]])
        self.assertEqual(report["limits"], limits)
        self.assertIn("Limits changed by the examiner", r["summary_text"])

    def test_higher_limits_recorded_and_flagged(self):
        r = self.run_disk(max_read_mib=4096, max_seconds=300)
        limits = self.started()["limits"]
        self.assertEqual(limits["read_bytes"], {"tables": 4096 * MIB, "volumes": 4096 * MIB, "carving": 4096 * MIB})
        self.assertEqual(limits["seconds"], {"tables": 300.0, "volumes": 300.0, "carving": 300.0})
        line = next(x for x in r["summary_text"].splitlines() if x.startswith("Limits changed by the examiner"))
        self.assertIn("4,096 MiB", line)
        self.assertIn("300 seconds", line)
        self.assertIn("defaults", line)
        self.assertIn("64 MiB", line)
        s = self.summary()
        self.assertIn("limits-changed", s.tags)
        self.assertIn(line, s.detail)
        finished = self.case.custody.entries()[-1]
        self.assertEqual(finished["action"], "analysis_finished")
        self.assertEqual(finished["detail"]["limits_changed"], True)
        self.assertTrue(self.case.custody.verify()[0])

    def test_only_one_option_changes_only_that_value(self):
        self.run_disk(max_seconds=45)
        limits = self.started()["limits"]
        self.assertEqual(limits["read_bytes"], {"tables": 64 * MIB, "volumes": 256 * MIB, "carving": 256 * MIB})
        self.assertEqual(limits["seconds"], {"tables": 45.0, "volumes": 45.0, "carving": 45.0})
        self.assertIs(limits["changed"], True)

    def test_bad_values_refused_before_anything_is_logged(self):
        module, manifest = self.module()
        before = len(self.case.custody.entries())
        for kw in ({"max_read_mib": 0}, {"max_read_mib": -5}, {"max_read_mib": 2 ** 40}, {"max_seconds": 0},
                   {"max_seconds": -1}, {"max_seconds": 10 ** 9}, {"max_seconds": float("nan")},
                   {"max_read_mib": 1.5}, {"max_read_mib": True}):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                module.run(self.case, "E001", root=self.base, manifest=manifest, **kw)
        self.assertEqual(len(self.case.custody.entries()), before)

    def test_manifest_and_docs(self):
        m = json.loads((ROOT / "addons" / "disk" / "addon.json").read_text(encoding="utf-8"))
        self.assertEqual(m["version"], "0.9.0")
        self.assertIn("--max-read-mib", m["note"])
        doc = (ROOT / "docs" / "DISK_FORMAT.md").read_text(encoding="utf-8")
        self.assertIn("--max-read-mib", doc)
        self.assertIn("--max-seconds", doc)

    # --- command line ------------------------------------------------------------------------------------------
    def test_cli_options_and_report(self):
        code, out = self.cli("analyze", "--case", "T3B", "--evidence", "E001", "--addon", "disk",
                             "--max-read-mib", "2048", "--max-seconds", "120")
        self.assertEqual(code, 0, out)
        self.assertIn("Limits changed by the examiner", out)
        self.assertEqual(self.started()["limits"]["read_bytes"]["volumes"], 2048 * MIB)
        code, out = self.cli("report", "--case", "T3B", "--format", "html")
        self.assertEqual(code, 0, out)
        html = next((self.case.dir / "reports").glob("R*/report.html")).read_text(encoding="utf-8")
        self.assertIn("Limits changed by the examiner", html)
        self.assertIn("2,048 MiB", html)

    def test_cli_refuses_bad_values_and_other_addons(self):
        for argv in (["--max-read-mib", "0"], ["--max-read-mib", "abc"], ["--max-seconds", "-3"],
                     ["--max-seconds", "inf"]):
            with self.subTest(argv=argv):
                code, out = self.cli("analyze", "--case", "T3B", "--evidence", "E001", "--addon", "disk", *argv)
                self.assertEqual(code, 2, out)
        code, out = self.cli("analyze", "--case", "T3B", "--evidence", "E001", "--addon", "programs_malware",
                             "--max-read-mib", "100")
        self.assertEqual(code, 2, out)
        self.assertIn("only with --addon disk", out)
        self.assertEqual([e for e in self.case.custody.entries() if e["action"].startswith("analysis")], [])


if __name__ == "__main__":
    unittest.main()
