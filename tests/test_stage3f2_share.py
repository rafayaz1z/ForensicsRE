"""Stage 3 checkpoint 3f2: `run.py report --share` (report sharing).

A shared report:
  * leaves out the case folder line ("local path left out for sharing");
  * keeps only the file name of evidence paths and of finding locations that are paths;
  * says what was left out, that the full paths stay in the case folder, and that text from evidence elsewhere may
    still contain paths;
  * is recorded in custody with share true (a normal report with share false);
  * passes honesty rule R10: no drive-letter, home (/home/..., /Users/...) or UNC path in the fields the tool knows,
    and the share note is present (and absent from a normal report).
Fingerprints, ids and findings stay the same; the golden HTML of a normal report is unchanged.
"""
import contextlib
import copy
import importlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.report import document, honesty  # noqa: E402
from forensicsre.report.html import render_html  # noqa: E402
from forensicsre.report.model import build_report_data  # noqa: E402
from forensicsre.report.pdf import render_pdf  # noqa: E402
from test_stage3d_html import GOLDEN, synthetic_data  # noqa: E402

NOW = "2026-12-12T10:00:00+00:00"
LEFT_OUT = "local path left out for sharing"


def share():
    return importlib.import_module("forensicsre.report.share")


def hostile_paths_data():
    data = synthetic_data()
    data["case"]["folder"] = "C:\\Cases\\T3B"
    data["evidence"][0]["path"] = "D:\\evidence\\suspect\\tool.exe"
    data["findings"][0]["location"] = "\\\\fileserver\\share\\dir\\lib.dll"
    if len(data["findings"]) > 1:
        data["findings"][1]["location"] = "/home/alice/bin/backdoor.so"
    return data


def all_text(data):
    return "\n".join(s["text"] for s in document.build_segments(data))


class ShareDataTests(unittest.TestCase):
    def test_paths_are_shortened(self):
        data = share().share_data(hostile_paths_data())
        self.assertIsNone(data["case"]["folder"])
        self.assertEqual(data["evidence"][0]["path"], "tool.exe")
        self.assertEqual(data["findings"][0]["location"], "lib.dll")
        self.assertEqual(data["findings"][1]["location"], "backdoor.so")
        self.assertTrue(data["share"]["enabled"])
        self.assertTrue(data["share"]["left_out"])

    def test_original_data_not_changed(self):
        original = hostile_paths_data()
        before = copy.deepcopy(original)
        share().share_data(original)
        self.assertEqual(original, before)

    def test_non_path_location_kept(self):
        data = synthetic_data()
        data["findings"][0]["location"] = "offset 0x40, section .text"
        self.assertEqual(share().share_data(data)["findings"][0]["location"], "offset 0x40, section .text")

    def test_fingerprints_ids_and_findings_unchanged(self):
        normal = hostile_paths_data()
        shared = share().share_data(normal)
        for a, b in zip(normal["evidence"], shared["evidence"]):
            self.assertEqual((a["id"], a["sha256"], a["md5"], a["size"]), (b["id"], b["sha256"], b["md5"], b["size"]))
        strip = lambda fs: [{k: v for k, v in f.items() if k != "location"} for f in fs]  # noqa: E731
        self.assertEqual(strip(normal["findings"]), strip(shared["findings"]))
        self.assertEqual(normal["custody"], shared["custody"])
        self.assertEqual(normal["counts"], shared["counts"])

    def test_path_detector(self):
        bad = ["C:\\x", "d:/evidence/a", "\\\\server\\share", "//server/share/x", "/home/bob/a", "/Users/bob/a",
               "see C:\\Windows\\notepad.exe here"]
        good = ["notepad.exe", "offset 0x40", "/tmp/x", "http://example.org/a", "E001", "ratio 3:1"]
        for t in bad:
            self.assertTrue(share().path_problem(t), t)
        for t in good:
            self.assertIsNone(share().path_problem(t), t)


class ShareDocumentTests(unittest.TestCase):
    def test_shared_report_text(self):
        data = share().share_data(hostile_paths_data())
        text = all_text(data)
        self.assertIn(f"Case folder: {LEFT_OUT}", text)
        self.assertNotIn("C:\\Cases", text)
        self.assertNotIn("D:\\evidence", text)
        self.assertNotIn("fileserver", text)
        self.assertNotIn("/home/alice", text)
        self.assertIn("tool.exe", text)
        self.assertIn("full paths stay in the case folder", text)
        self.assertIn("may still contain paths", text)
        html, result = render_html(data)
        self.assertTrue(result["ok"])
        self.assertNotIn("D:\\evidence", html)
        pdf, result, _ = render_pdf(data)
        self.assertTrue(result["ok"])

    def test_normal_report_golden_unchanged(self):
        html, _ = render_html(synthetic_data())
        self.assertEqual(html, GOLDEN.read_text(encoding="utf-8"))

    def test_normal_report_has_no_share_note(self):
        self.assertNotIn("left out for sharing", all_text(synthetic_data()))


class ShareHonestyTests(unittest.TestCase):
    def problems(self, data, segments=None):
        segments = document.build_segments(data) if segments is None else segments
        return [p for p in honesty.check(data, segments)["problems"] if p["rule"] == "R10"]

    def test_clean_shared_report_passes(self):
        self.assertEqual(self.problems(share().share_data(hostile_paths_data())), [])

    def test_path_left_in_a_known_field_refused(self):
        for field in ("folder", "evidence", "location"):
            with self.subTest(field=field):
                data = share().share_data(hostile_paths_data())
                if field == "folder":
                    data["case"]["folder"] = "C:\\Cases\\T3B"
                elif field == "evidence":
                    data["evidence"][0]["path"] = "/Users/bob/tool.exe"
                else:
                    data["findings"][0]["location"] = "\\\\server\\share\\x"
                self.assertTrue(self.problems(data), field)
                with self.assertRaises(honesty.HonestyError):
                    render_html(data)

    def test_missing_share_note_refused(self):
        data = share().share_data(hostile_paths_data())
        segs = [s for s in document.build_segments(data) if s.get("role") != "share_note"]
        self.assertTrue(self.problems(data, segs))

    def test_share_note_in_a_normal_report_refused(self):
        data = synthetic_data()
        segs = document.build_segments(share().share_data(hostile_paths_data()))
        note = [s for s in segs if s.get("role") == "share_note"]
        self.assertTrue(note)
        self.assertTrue(self.problems(data, document.build_segments(data) + note))

    def test_paths_elsewhere_give_notes_not_refusals(self):
        data = hostile_paths_data()
        data["findings"][0]["detail"] = "copied from C:\\Users\\bob\\Desktop"
        data = share().share_data(data)
        result = honesty.check(data, document.build_segments(data))
        self.assertTrue(result["ok"], result["problems"])
        self.assertTrue(any("path" in n["text"] for n in result["notes"]), result["notes"])


class ShareSaveTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.case = cases.analyzed_case(self.base)

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.base), *args])
        return code, out.getvalue(), err.getvalue()

    def test_shared_report_saved_and_logged(self):
        code, out, err = self.run_cli("report", "--case", "T3B", "--share")
        self.assertEqual(code, 0, out + err)
        self.assertIn("shared", out.lower())
        e = self.case.custody.entries()[-1]
        self.assertEqual(e["action"], "report_created")
        self.assertIs(e["detail"]["share"], True)
        html = (self.case.dir / "reports" / "R0001" / "report.html").read_text(encoding="utf-8")
        ev = self.case.evidence.all()[0]
        self.assertNotIn(str(self.case.dir), html)
        self.assertNotIn(str(Path(ev["path"]).parent), html)
        self.assertIn(Path(ev["path"]).name, html)
        self.assertIn(LEFT_OUT, html)
        self.assertTrue(self.case.custody.verify()[0])

    def test_normal_report_logs_share_false(self):
        code, out, err = self.run_cli("report", "--case", "T3B", "--format", "html")
        self.assertEqual(code, 0, out + err)
        self.assertIs(self.case.custody.entries()[-1]["detail"]["share"], False)
        html = (self.case.dir / "reports" / "R0001" / "report.html").read_text(encoding="utf-8")
        self.assertNotIn(LEFT_OUT, html)

    def test_same_fingerprints_and_findings_as_a_normal_report(self):
        normal = build_report_data(self.case, NOW)
        shared = share().share_data(build_report_data(self.case, NOW))
        self.assertEqual([e["sha256"] for e in normal["evidence"]], [e["sha256"] for e in shared["evidence"]])
        self.assertEqual([f["id"] for f in normal["findings"]], [f["id"] for f in shared["findings"]])
        self.assertEqual(normal["custody"]["final_fingerprint"], shared["custody"]["final_fingerprint"])

    def test_full_evidence_path_in_a_warning_is_shortened(self):
        ev_file = self.case.evidence.all()[0]["path"]
        reg = self.case.dir / "evidence.json"
        items = json.loads(reg.read_text(encoding="utf-8"))
        lst = items if isinstance(items, list) else items.get("items", items)
        target = lst[0] if isinstance(lst, list) else None
        self.assertIsNotNone(target)
        target["path"] = str(Path(ev_file).with_name("moved-away.elf"))          # the file is now missing
        reg.write_text(json.dumps(items, indent=2), encoding="utf-8")
        data = share().share_data(build_report_data(self.case, NOW))
        w = [w for w in data["warnings"] if w["kind"] == "evidence_unreadable"]
        self.assertTrue(w)
        self.assertNotIn(str(Path(ev_file).parent), w[0]["text"])
        self.assertNotIn(str(Path(ev_file).parent).replace("\\", "\\\\"), w[0]["text"])
        self.assertIn("moved-away.elf", w[0]["text"])
        self.assertTrue(honesty.check(data, document.build_segments(data))["ok"])


if __name__ == "__main__":
    unittest.main()
