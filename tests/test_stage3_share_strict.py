"""Stage 3 session c, task 1: the strict share path rule (gap G35).

In a shared report every KNOWN path field must be only a file name after shortening:
  * the case folder line (fixed "Case folder: local path left out for sharing");
  * evidence paths ("File name: ...");
  * finding locations that are paths ("Location: ...");
  * work-file names (Work files section and work-file warnings).
"Only a file name" means: no "/" or "\\", no drive-letter prefix ("C:"), no "file:" URL and no "~" (home folder or
8.3 short name). A name that still breaks this after shortening is replaced by "(file name left out for sharing)".
Honesty rule R10 refuses a shared report whose known fields break it, so /root, /tmp, /var, /mnt, \\\\?\\, C:/Users,
file: URLs and 8.3 names cannot slip through (the 3f2 check only knew drive letters, UNC, /home and /Users).
The report says that free text elsewhere may still contain paths and that the examiner name, case title and
authorization statement are kept; `run.py report --share` prints that list of kept identity fields on screen.
The golden HTML of a normal (not shared) report is unchanged.
"""
import contextlib
import io
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.report import document, honesty, share  # noqa: E402
from forensicsre.report.html import render_html  # noqa: E402
from forensicsre.report.pdf import render_pdf  # noqa: E402
from test_stage3d_html import GOLDEN, synthetic_data  # noqa: E402

LEFT_OUT_NAME = "(file name left out for sharing)"

# (hostile value, file name expected after shortening)
HOSTILE = [
    ("/root/.cache/a.elf", "a.elf"),
    ("/tmp/x/a.elf", "a.elf"),
    ("/var/lib/docker/a.bin", "a.bin"),
    ("/mnt/usb/case/a.img", "a.img"),
    ("\\\\?\\C:\\Evidence\\a.exe", "a.exe"),
    ("\\\\?\\UNC\\server\\share\\a.exe", "a.exe"),
    ("C:/Users/bob/Desktop/a.exe", "a.exe"),
    ("C:\\PROGRA~1\\Tool\\a.exe", "a.exe"),
    ("C:\\PROGRA~1\\APPLIC~1.EXE", LEFT_OUT_NAME),
    ("APPLIC~1.EXE", LEFT_OUT_NAME),
    ("file:///C:/Evidence/a.exe", "a.exe"),
    ("FILE:a.exe", LEFT_OUT_NAME),
    ("~/samples/a.elf", "a.elf"),
    ("~bob", LEFT_OUT_NAME),
    ("C:a.exe", "a.exe"),
    ("relative/dir/a.elf", "a.elf"),
    ("..\\..\\a.exe", "a.exe"),
    ("D:", LEFT_OUT_NAME),
]


def hostile_data(value):
    data = synthetic_data()
    data["case"]["folder"] = "/root/cases/T3B"
    data["evidence"][0]["path"] = value
    data["findings"][0]["location"] = value
    data["work_files"][0]["name"] = value
    return data


def all_text(data):
    return "\n".join(s["text"] for s in document.build_segments(data))


class FileNameRuleTests(unittest.TestCase):
    def test_file_name_problem(self):
        for value, _ in HOSTILE:
            with self.subTest(value=value):
                self.assertTrue(share.file_name_problem(value), value)
        for value in ("a.exe", "notepad.exe", "offset 0x40, section .text", "E001-programs_malware-001.json",
                      "ratio 3:1", LEFT_OUT_NAME):
            with self.subTest(value=value):
                self.assertIsNone(share.file_name_problem(value), value)


class ShareDataStrictTests(unittest.TestCase):
    def test_every_known_field_becomes_a_file_name(self):
        for value, expected in HOSTILE:
            with self.subTest(value=value):
                data = share.share_data(hostile_data(value))
                self.assertIsNone(data["case"]["folder"])
                self.assertEqual(data["evidence"][0]["path"], expected)
                self.assertEqual(data["findings"][0]["location"], expected)
                self.assertEqual(data["work_files"][0]["name"], expected)
                result = honesty.check(data, document.build_segments(data))
                self.assertEqual([p for p in result["problems"] if p["rule"] == "R10"], [])

    def test_shared_report_renders_without_the_path(self):
        for value, _ in HOSTILE:
            with self.subTest(value=value):
                data = share.share_data(hostile_data(value))
                html, result = render_html(data)
                self.assertTrue(result["ok"])
                self.assertNotIn("/root/cases", html)
                if "\\" in value or "/" in value:
                    self.assertNotIn(value.replace("\\", "/").rsplit("/", 1)[0] + "/", html.replace("\\", "/"))
                pdf, result, _ = render_pdf(data)
                self.assertTrue(result["ok"])

    def test_work_file_name_in_a_warning_is_shortened(self):
        data = hostile_data("/tmp/work/E001-x.json")
        data["warnings"].append({"kind": "work_file_missing", "text": 'Work file "/tmp/work/E001-x.json" (custody '
                                 'line 5) is missing.', "parts": [
                                     {"origin": "tool", "text": "Work file "},
                                     {"origin": "evidence", "text": '"/tmp/work/E001-x.json"'},
                                     {"origin": "tool", "text": " (custody line 5) is missing."}]})
        data["counts"]["warnings"] = len(data["warnings"])
        data = share.share_data(data)
        w = data["warnings"][-1]
        self.assertNotIn("/tmp/work", w["text"])
        self.assertIn("E001-x.json", w["text"])


class ShareHonestyStrictTests(unittest.TestCase):
    def problems(self, data):
        return [p for p in honesty.check(data, document.build_segments(data))["problems"] if p["rule"] == "R10"]

    def test_hostile_value_left_in_a_known_field_is_refused(self):
        for value, _ in HOSTILE:
            for field in ("evidence", "location", "work_file"):
                with self.subTest(value=value, field=field):
                    data = share.share_data(synthetic_data())
                    if field == "evidence":
                        data["evidence"][0]["path"] = value
                    elif field == "location":
                        data["findings"][0]["location"] = value
                    else:
                        data["work_files"][0]["name"] = value
                    self.assertTrue(self.problems(data), (value, field))
                    with self.assertRaises(honesty.HonestyError):
                        render_html(data)

    def test_case_folder_value_is_refused(self):
        data = share.share_data(synthetic_data())
        data["case"]["folder"] = "cases"
        self.assertTrue(self.problems(data))


class ShareNoticeTests(unittest.TestCase):
    def test_report_says_identity_fields_are_kept(self):
        text = all_text(share.share_data(synthetic_data()))
        self.assertIn("may still contain paths", text)
        self.assertIn("examiner name, case title and authorization statement are kept", text)
        self.assertEqual(share.KEPT_FIELDS, ("examiner name", "case title", "authorization statement"))

    def test_normal_report_golden_unchanged(self):
        html, _ = render_html(synthetic_data())
        self.assertEqual(html, GOLDEN.read_text(encoding="utf-8"))
        self.assertNotIn("are kept", all_text(synthetic_data()))


class ShareScreenTests(unittest.TestCase):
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

    def test_share_prints_the_kept_identity_fields(self):
        code, out, err = self.run_cli("report", "--case", "T3B", "--share", "--format", "html")
        self.assertEqual(code, 0, out + err)
        self.assertIn("Kept in the shared version: examiner name, case title, authorization statement", out)

    def test_normal_report_does_not_print_it(self):
        code, out, err = self.run_cli("report", "--case", "T3B", "--format", "html")
        self.assertEqual(code, 0, out + err)
        self.assertNotIn("Kept in the shared version", out)


if __name__ == "__main__":
    unittest.main()
