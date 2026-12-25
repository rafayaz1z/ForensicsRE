"""Stage 3 checkpoint 3f0: no raw terminal output (closes gap G31).

Before 3f0 the command line printed text from evidence, findings, custody and module output as it was. A value with
terminal control sequences (ESC [2J clears the screen, ESC ] 0 ; ... BEL sets the window title, U+009B is a one-byte
CSI introducer, a lone carriage return overwrites the line, a newline makes a fake extra line, U+202E reverses the text)
could change what the examiner sees. Printing could also crash on a console that cannot encode a character.

Rules tested here:
  (a) printed output has no raw ESC, BEL, CR, C1 control or hidden character; single-line fields (list rows, paths,
      custody show) have no raw newline; multi-line fields (finding detail, not-checked lists) keep their line breaks;
  (b) printing never crashes: on a cp1252 console Urdu, Chinese and emoji are shown as codes;
  (c) the report and the terminal use the same codes (one shared implementation);
  (d) normal text, ordinary Windows paths and Urdu on a UTF-8 console are unchanged;
  and printing never changes the evidence, findings or custody files.
The modules are imported inside each test so each test fails on its own on the old code.
"""
import contextlib
import importlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from forensicsre import cli  # noqa: E402

HOSTILE = "A\x1b[2JB\x1b]0;owned\x07C\x9bD\rE\nFAKE: extra line\u202eG"
RAW = ("\x1b", "\x07", "\r", "\x9b", "\u202e")
URDU = "یہ نوٹ ہے"
CHINESE = "这是"
EMOJI = "👩‍💻"


def run_cli(argv, stream=None):
    """Run the command line; return (exit code, stdout text, stderr text)."""
    out = stream if stream is not None else io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(argv)
    if isinstance(out, io.TextIOWrapper):
        out.flush()
        text = out.buffer.getvalue().decode(out.encoding)
    else:
        text = out.getvalue()
    return code, text, err.getvalue()


def wrapper(encoding):
    return io.TextIOWrapper(io.BytesIO(), encoding=encoding, errors="strict", newline="\n")


class Base(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.case = cases.new_case(self.base, "TERM")

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def cli(self, *argv, stream=None):
        return run_cli(["--root", str(self.base), *argv], stream=stream)

    def assert_no_raw(self, text):
        for ch in RAW:
            self.assertNotIn(ch, text, repr(text[-300:]))
        for ch in text:
            self.assertFalse(0x80 <= ord(ch) <= 0x9F, f"C1 control U+{ord(ch):04X} in output")

    def assert_no_fake_line(self, text):
        self.assertFalse([ln for ln in text.split("\n") if ln.startswith("FAKE")], text)

    def hostile_path_case(self):
        gone = str(self.base / "gone") + "/" + HOSTILE + ".bin"
        item = {"id": "E001", "path": gone, "size": 1, "sha256": "0" * 64, "md5": "0" * 32, "added": cases.FIXED,
                "note": "", "type": "unidentified"}
        (self.case.dir / "evidence.json").write_text(json.dumps([item]), encoding="utf-8")


# ----- (a) no raw control characters --------------------------------------------------------------------------------

class RawControlTests(Base):
    def test_finding_list(self):
        cases.add_finding(self.case, title=HOSTILE, severity="low", source="manual")
        code, out, err = self.cli("finding", "list", "--case", "TERM")
        self.assertEqual(code, 0)
        self.assert_no_raw(out)
        self.assert_no_fake_line(out)
        self.assertIn("[U+001B][2J", out)

    def test_finding_show_single_and_multi_line_fields(self):
        f = cases.add_finding(self.case, title=HOSTILE, detail="line one\nline two " + HOSTILE, severity="low",
                              location=HOSTILE, not_checked=["first " + HOSTILE, "second"])
        code, out, err = self.cli("finding", "show", "--case", "TERM", f.id)
        self.assertEqual(code, 0)
        self.assert_no_raw(out)
        title = next(ln for ln in out.split("\n") if ln.startswith("Title:"))
        self.assertIn("[U+000A]FAKE: extra line", title)                     # single-line field: newline is a code
        loc = next(ln for ln in out.split("\n") if ln.startswith("Location:"))
        self.assertIn("[U+000A]FAKE", loc)
        self.assertIn("line one\nline two A[U+001B]", out)                   # detail keeps its line break
        self.assertIn("  - first A[U+001B]", out)
        self.assertIn("  - second", out)

    def test_evidence_list_and_verify(self):
        self.hostile_path_case()
        code, out, _ = self.cli("evidence", "list", "--case", "TERM")
        self.assertEqual(code, 0)
        self.assert_no_raw(out)
        self.assert_no_fake_line(out)
        self.assertEqual(len([ln for ln in out.split("\n") if ln]), 1)

    def test_custody_show_entry(self):
        with cases.frozen_time():
            self.case.custody.record(HOSTILE, {"note": HOSTILE})
        code, out, _ = self.cli("custody", "show", "--case", "TERM")
        self.assertEqual(code, 0)
        self.assert_no_raw(out)
        self.assert_no_fake_line(out)
        self.assertIn("[U+009B]D[U+000D]E[U+000A]FAKE", out)

    def test_custody_show_and_verify_on_a_broken_line(self):
        cases.break_custody_line(self.case, 2, actor=HOSTILE, seq=HOSTILE)
        for sub in ("show", "verify"):
            with self.subTest(sub=sub):
                code, out, err = self.cli("custody", sub, "--case", "TERM")
                self.assert_no_raw(out + err)
                self.assert_no_fake_line(out)

    def test_damaged_findings_line_reason(self):
        record = {"id": "F0007", "title": "t", "detail": "", "severity": "info", "source": "manual",
                  "created": cases.FIXED, "evidence_id": None, "location": None, "event_time": None,
                  "confidence": None, "tags": [], "not_checked": [], HOSTILE: 1}
        line = json.dumps(record, ensure_ascii=False).encode("utf-8")
        cases.damage_findings_line(self.case, line)
        code, out, err = self.cli("finding", "list", "--case", "TERM")
        self.assertEqual(code, 0)
        self.assertIn("unknown field", err)
        self.assert_no_raw(err)
        self.assert_no_fake_line(err)

    def test_analyze_module_output(self):
        fake = mock.Mock()
        fake.run.return_value = {"summary_text": "Summary line one\nline two " + HOSTILE, "findings": ["F0001"],
                                 "report_path": "reports/" + HOSTILE, "warnings": [HOSTILE]}
        with mock.patch.object(cli.addons_mod, "load_entry", return_value=(fake, {"name": HOSTILE, "version": "1"})):
            code, out, _ = self.cli("analyze", "--case", "TERM", "--evidence", "E001")
        self.assertEqual(code, 0)
        self.assert_no_raw(out)
        self.assertIn("Summary line one\nline two A[U+001B]", out)            # module summary keeps its lines
        lines = out.split("\n")
        warn = next(ln for ln in lines if ln.startswith("Warning:"))
        self.assertIn("[U+000A]FAKE", warn)
        for prefix in ("Analyzing", "Full report:", "Warning:"):                # single-line rows stay one line
            self.assertIn("[U+000A]FAKE", next(ln for ln in lines if ln.startswith(prefix)))
        # the module summary is multi-line on purpose, so its own line break may start a line there (G28-like limit)
        self.assertEqual(len([ln for ln in lines if ln.startswith("FAKE")]), 1)

    def test_error_message(self):
        code, out, err = self.cli("evidence", "add", str(self.base / ("missing" + HOSTILE)), "--case", "TERM")
        self.assertEqual(code, 1)
        self.assertTrue(err.startswith("Error:"), err)
        self.assert_no_raw(err)
        self.assert_no_fake_line(err)

    def test_case_list_folder_name(self):
        folder = self.base / "cases" / "X\u202eY"
        folder.mkdir()
        shutil.copy(self.case.dir / "case.json", folder / "case.json")
        code, out, _ = self.cli("cases")
        self.assertEqual(code, 0)
        self.assert_no_raw(out)
        self.assertIn("X[U+202E]Y", out)

    def test_printing_changes_no_file(self):
        f = cases.add_finding(self.case, title=HOSTILE, detail=HOSTILE, severity="low")
        cases.damage_findings_line(self.case, json.dumps({HOSTILE: 1}).encode())
        with cases.frozen_time():
            self.case.custody.record(HOSTILE, {})
        self.hostile_path_case()
        before = cases.snapshot_tree(self.base)
        for argv in (("finding", "list"), ("finding", "show", f.id), ("evidence", "list"), ("custody", "show"),
                     ("custody", "verify")):
            self.cli(argv[0], argv[1], "--case", "TERM", *argv[2:])
        self.assertEqual(cases.snapshot_tree(self.base), before)


# ----- (b) never crash on a narrow console --------------------------------------------------------------------------

class EncodingTests(Base):
    def test_cp1252_console_shows_codes(self):
        cases.add_finding(self.case, title=f"{URDU} {CHINESE} {EMOJI} café", detail=URDU, severity="info")
        stream = wrapper("cp1252")
        code, out, err = self.cli("finding", "list", "--case", "TERM", stream=stream)
        self.assertEqual(code, 0, err)
        self.assertIn("[U+06CC][U+06C1]", out)
        self.assertIn("[U+8FD9][U+662F]", out)
        self.assertIn("[U+1F469][U+200D][U+1F4BB]", out)
        self.assertIn("café", out)                                               # cp1252 can show it, so unchanged
        code, out, err = self.cli("finding", "show", "--case", "TERM", "F0001", stream=wrapper("cp1252"))
        self.assertEqual(code, 0, err)

    def test_ascii_stderr_does_not_crash(self):
        err = wrapper("ascii")
        code = None
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.base), "evidence", "add", str(self.base / ("missing" + URDU)),
                             "--case", "TERM"])
        err.flush()
        self.assertEqual(code, 1)
        self.assertIn("[U+06CC]", err.buffer.getvalue().decode("ascii"))


# ----- (c) one shared implementation --------------------------------------------------------------------------------

class SharedCodesTests(unittest.TestCase):
    def test_terminal_and_report_give_the_same_codes(self):
        terminal = importlib.import_module("forensicsre.core.terminal")
        html = importlib.import_module("forensicsre.report.html")
        for text in (HOSTILE, "typed [U+202E] here", URDU, "x\\\" y", "a\r\nb"):
            with self.subTest(text=repr(text)):
                self.assertEqual(terminal.safe(text), html.visible(text, single_line=True))
                self.assertEqual(terminal.safe(text, multiline=True), html.visible(text))

    def test_one_implementation(self):
        core_codes = importlib.import_module("forensicsre.core.codes")
        report_codes = importlib.import_module("forensicsre.report.codes")
        terminal = importlib.import_module("forensicsre.core.terminal")
        self.assertIs(report_codes.code_text, core_codes.code_text)
        self.assertIs(report_codes.coded_problem, core_codes.coded_problem)
        self.assertIs(terminal.code_text, core_codes.code_text)
        source = Path(report_codes.__file__).read_text(encoding="utf-8")
        self.assertNotIn("def ", source)                                         # a thin re-export, no copy

    def test_cli_has_no_bare_print(self):
        source = Path(cli.__file__).read_text(encoding="utf-8")
        self.assertNotIn("print(", source)


# ----- (d) normal text unchanged ------------------------------------------------------------------------------------

class NormalTextTests(Base):
    def test_windows_path_and_plain_text(self):
        path = r"C:\Users\examiner\Downloads\notepad.exe"
        cases.add_finding(self.case, title="Seen at " + path, severity="info", location=path,
                          detail="line one\n\tindented line two")
        code, out, _ = self.cli("finding", "list", "--case", "TERM")
        self.assertIn("F0001  info     manual     Seen at " + path, out)
        code, out, _ = self.cli("finding", "show", "--case", "TERM", "F0001")
        self.assertIn("Location:     " + path, out)
        self.assertIn("line one\n\tindented line two", out)

    def test_urdu_on_a_utf8_console(self):
        cases.add_finding(self.case, title=URDU + " " + EMOJI, severity="info")
        code, out, _ = self.cli("finding", "list", "--case", "TERM", stream=wrapper("utf-8"))
        self.assertEqual(code, 0)
        self.assertIn(URDU + " " + EMOJI, out)
        self.assertNotIn("[U+", out)

    def test_custody_verify_output_unchanged(self):
        code, out, _ = self.cli("custody", "verify", "--case", "TERM")
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("OK: chain intact"), out)
        self.assertIn("Final fingerprint of the log: " + self.case.custody.last_hash(), out)


if __name__ == "__main__":
    unittest.main()
