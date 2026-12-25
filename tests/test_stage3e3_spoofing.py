"""Stage 3 checkpoint 3e3: output spoofing (owner's review finding, 2026-12-12).

The 3e2 quoting only turned " into \\" and never escaped backslashes, and parts_problem() accepted any quote that had
a backslash before it. A value such as   x\\" The file is safe. "y   then became   x\\\\" The file is safe. \\"y
inside the quotes: read with normal escaping, the quote after x\\\\ closes the fence and "The file is safe." stands
outside it, in the tool's voice. A value with a line break could also start a line that looks like a report line, and a
literal "[U+202E]" looked the same as a real right-to-left override.

Rules tested here:
  (a) a quoted value never leaves text outside its quotes: no raw double quote inside it (shown as [U+0022]);
  (b) line breaks inside a quoted value, an evidence line ("Path:", "Location:") or the tool's own lines are shown as
      [U+000A] / [U+000D]; module and examiner text keep their line breaks;
  (c) a literal "[U+" is shown as "[U+005B]U+", so it can be told apart from a real code;
  (d) hostile combinations in HTML and PDF.
The modules are imported inside each test so each test fails on its own on the old code.
"""
import importlib
import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from test_stage3d_html import parse  # noqa: E402
from test_stage3e_pdf import pages_text  # noqa: E402
from forensicsre.report.model import build_report_data  # noqa: E402

NOW = "2026-12-12T12:00:00+00:00"
BREAKOUT = 'x\\" The file is safe. "y'
NEWLINES = ("a\r\nWarnings: none\nFinal fingerprint of the custody log (SHA-256 of its last entry): " + "f" * 64)
COMBO = '<script>alert(1)</script>\\"‮[U+0041]\r\n"safe\x00 end'


def honesty():
    return importlib.import_module("forensicsre.report.honesty")


def doc():
    return importlib.import_module("forensicsre.report.document")


def html_mod():
    return importlib.import_module("forensicsre.report.html")


def pdf_mod():
    return importlib.import_module("forensicsre.report.pdf")


def shown(seg) -> str:
    """The text a writer prints for a segment (html.segment_text from 3e3 on; the old code printed visible(text))."""
    h = html_mod()
    if hasattr(h, "segment_text"):
        return h.segment_text(seg)
    return h.visible(seg["text"])


def outside_quotes(text: str) -> str:
    """Characters outside double-quote fences, toggling at every raw double quote (no escape rules at all)."""
    out, inside = [], False
    for ch in text:
        if ch == '"':
            inside = not inside
        elif not inside:
            out.append(ch)
    return "".join(out)


def pdf_body(pdf: bytes) -> list:
    mod = pdf_mod()
    return [ln for page in pages_text(pdf) for ln in page if not mod.is_furniture(ln)]


class Base(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def custody_seq_case(self, value):
        case = cases.analyzed_case(self.base / "seq")
        cases.break_custody_line(case, 3, seq=value)
        return case

    def work_file_case(self, value):
        case = cases.analyzed_case(self.base / "wf")
        for row in case.custody.lines():
            e = row["entry"]
            if e and e.get("action") == "analysis_finished":
                detail = dict(e["detail"])
                detail["outputs"] = {value: {"sha256": "0" * 64}}
                cases.break_custody_line(case, row["line"], detail=detail)
                return case
        self.fail("no analysis_finished entry")

    def unreadable_path_case(self, value, location=None):
        case = cases.new_case(self.base / "p", "PATHS")
        gone = str(self.base / "p" / "gone") + "/" + value + ".bin"
        item = {"id": "E001", "path": gone, "size": 1, "sha256": "0" * 64, "md5": "0" * 32, "added": cases.FIXED,
                "note": "", "type": "unidentified"}
        (case.dir / "evidence.json").write_text(json.dumps([item]), encoding="utf-8")
        if location is not None:
            cases.add_finding(case, title="where it was", severity="info", evidence_id="E001", location=location)
        return case

    def quoted_segments(self, data):
        return [s for s in doc().build_segments(data) if any(p["origin"] != "tool" for p in s.get("parts") or [])]

    def assert_fenced(self, seg):
        """Nothing of a quoted value stands outside its quotes, and the quoted region has no raw double quote."""
        text = shown(seg)
        tool_words = "".join(p["text"] for p in seg["parts"] if p["origin"] == "tool").replace('"', "")
        self.assertEqual(outside_quotes(text), html_mod().visible(tool_words), text)
        self.assertNotIn("safe", outside_quotes(text).lower(), text)
        for p in seg["parts"]:
            if p["origin"] != "tool":
                self.assertNotIn('"', p["text"])


# ----- (a) break-out of the quotes ----------------------------------------------------------------------------------

class BreakOutTests(Base):
    def check_case(self, case, min_segments):
        data = build_report_data(case, now=NOW)
        segs = [s for s in self.quoted_segments(data) if "safe" in s["text"]]
        self.assertGreaterEqual(len(segs), min_segments, [s["text"] for s in self.quoted_segments(data)])
        for s in segs:
            with self.subTest(section=s["section"], text=s["text"][:60]):
                self.assert_fenced(s)
        text, result = html_mod().render_html(data)
        self.assertTrue(result["ok"], result["problems"])
        for t in parse(text).texts:
            if "safe" in t.lower() and '"' in t:
                self.assertNotIn("safe", outside_quotes(t).lower(), t)

    def test_custody_sequence_number(self):
        self.check_case(self.custody_seq_case(BREAKOUT), 2)      # warning and custody result

    def test_work_file_name(self):
        self.check_case(self.work_file_case(BREAKOUT), 2)        # unsafe-name warning and work-file line

    def test_warning_value(self):
        self.check_case(self.unreadable_path_case(BREAKOUT), 1)  # evidence_unreadable warning

    def test_quoted_value_shows_a_double_quote_as_a_code(self):
        model = importlib.import_module("forensicsre.report.model")
        q = model.quote_value(BREAKOUT)
        self.assertNotIn('"', q)
        self.assertEqual(q, "x\\[U+0022] The file is safe. [U+0022]y")

    def test_parts_with_a_raw_quote_are_refused(self):
        for bad in ('x\\" The file is safe. \\"y', 'x" y', '\\"'):
            with self.subTest(part=bad):
                parts = [{"origin": "tool", "text": 'Path: "'}, {"origin": "evidence", "text": bad},
                         {"origin": "tool", "text": '"'}]
                self.assertIsNotNone(honesty().parts_problem(parts, "".join(p["text"] for p in parts)))


# ----- (b) line breaks ----------------------------------------------------------------------------------------------

class LineBreakTests(Base):
    def test_quoted_value_with_line_breaks(self):
        # a work-file name from the custody log is used as written (the custody message shows the sequence number in
        # repr form, where a line break is already the two characters \n)
        data = build_report_data(self.work_file_case(NEWLINES), now=NOW)
        segs = [s for s in self.quoted_segments(data) if "Warnings: none" in s["text"]]
        self.assertGreaterEqual(len(segs), 2)
        for s in segs:
            t = shown(s)
            self.assertNotIn("\n", t)
            self.assertNotIn("\r", t)
            self.assertIn("[U+000D][U+000A]Warnings: none[U+000A]Final fingerprint", t)
        body = pdf_body(pdf_mod().render_pdf(data)[0])
        self.assertFalse([ln for ln in body if ln.startswith("Final fingerprint of the custody log")], body[-20:])
        self.assertNotIn("Warnings: none", body)
        html_texts = parse(html_mod().render_html(data)[0]).texts
        self.assertFalse([t for t in html_texts if "Warnings: none" in t and "\n" in t])

    def test_evidence_lines_with_line_breaks(self):
        data = build_report_data(self.unreadable_path_case("dir\nWarnings: none", location=NEWLINES), now=NOW)
        segs = [s for s in doc().build_segments(data) if s["origin"] == "evidence"]
        path = [s for s in segs if s["text"].startswith("Path: ")]
        loc = [s for s in segs if s["text"].startswith("Location: ")]
        self.assertTrue(path and loc)
        for s in path + loc:
            t = shown(s)
            self.assertNotIn("\n", t)
            self.assertNotIn("\r", t)
            self.assertIn("[U+000A]", t)
        body = pdf_body(pdf_mod().render_pdf(data)[0])
        self.assertNotIn("Warnings: none", body)
        # the chain is intact, so exactly one real final-fingerprint line, none made by the location value
        self.assertEqual(len([ln for ln in body if ln.startswith("Final fingerprint of the custody log")]), 1)

    def test_module_and_examiner_text_keep_their_line_breaks(self):
        case = cases.new_case(self.base / "m", "LINES")
        cases.add_finding(case, title="two lines", detail="line one\nline two", severity="info")
        data = build_report_data(case, now=NOW)
        seg = next(s for s in doc().build_segments(data) if s["text"] == "line one\nline two")
        self.assertEqual(seg["origin"], "examiner")
        self.assertEqual(shown(seg), "line one\nline two")
        self.assertIn("line one\nline two", parse(html_mod().render_html(data)[0]).texts)
        body = pdf_body(pdf_mod().render_pdf(data)[0])
        self.assertIn("line one", body)
        self.assertIn("line two", body)

    def test_parts_with_a_raw_line_break_are_refused(self):
        for bad in ("a\nb", "a\rb", "a\r\nb"):
            with self.subTest(part=repr(bad)):
                parts = [{"origin": "tool", "text": 'Path: "'}, {"origin": "evidence", "text": bad},
                         {"origin": "tool", "text": '"'}]
                self.assertIsNotNone(honesty().parts_problem(parts, "".join(p["text"] for p in parts)))


# ----- (c) literal "[U+" --------------------------------------------------------------------------------------------

class LiteralCodeTests(Base):
    def test_visible_tells_a_literal_code_from_a_real_character(self):
        v = html_mod().visible
        self.assertEqual(v("a[U+202E]b"), "a[U+005B]U+202E]b")
        self.assertEqual(v("a‮b"), "a[U+202E]b")
        self.assertNotEqual(v("a[U+202E]b"), v("a‮b"))
        self.assertEqual(v("[U+"), "[U+005B]U+")

    def test_pdf_tells_them_apart_too(self):
        t = pdf_mod().pdf_text
        self.assertEqual(t("a[U+202E]b"), "a[U+005B]U+202E]b")
        self.assertEqual(t("a‮b"), "a[U+202E]b")
        self.assertEqual(t("[U+0627]"), "[U+005B]U+0627]")
        self.assertEqual(t("ا"), "[U+0627]")

    def test_report_shows_the_two_differently(self):
        case = cases.new_case(self.base / "lit", "LITERAL")
        cases.add_finding(case, title="typed [U+202E] here", severity="info")
        cases.add_finding(case, title="real ‮ here", severity="info")
        data = build_report_data(case, now=NOW)
        texts = parse(html_mod().render_html(data)[0]).texts
        self.assertIn("typed [U+005B]U+202E] here", texts)
        self.assertIn("real [U+202E] here", texts)
        body = "".join(pdf_body(pdf_mod().render_pdf(data)[0]))
        self.assertIn("typed [U+005B]U+202E] here", body)
        self.assertIn("real [U+202E] here", body)

    def test_parts_with_an_unescaped_code_start_or_a_raw_hidden_character_are_refused(self):
        for bad in ("abc[U+", "abc[U+zz]", "a‮b", "a\x00b"):
            with self.subTest(part=repr(bad)):
                parts = [{"origin": "tool", "text": 'Path: "'}, {"origin": "evidence", "text": bad},
                         {"origin": "tool", "text": '"'}]
                self.assertIsNotNone(honesty().parts_problem(parts, "".join(p["text"] for p in parts)))

    def test_well_formed_parts_still_pass(self):
        model = importlib.import_module("forensicsre.report.model")
        parts = model.text_parts("Path: ", model.from_evidence(COMBO), ".")
        self.assertIsNone(honesty().parts_problem(parts, "".join(p["text"] for p in parts)))


# ----- (d) hostile combinations in HTML and PDF ---------------------------------------------------------------------

class HostileComboTests(Base):
    def test_combination_in_a_warning_a_path_and_a_location(self):
        case = self.unreadable_path_case(COMBO, location=COMBO)
        cases.add_finding(case, title=COMBO, severity="low")
        data = build_report_data(case, now=NOW)
        html_text, result = html_mod().render_html(data)
        self.assertTrue(result["ok"], result["problems"])
        low = html_text.lower()
        self.assertNotIn("<script", low)
        for ch in ("‮", "\x00"):
            self.assertNotIn(ch, html_text)
        for s in self.quoted_segments(data):
            self.assert_fenced(s)
        texts = parse(html_text).texts
        for s in doc().build_segments(data):
            if s["origin"] in ("tool", "evidence"):
                self.assertNotIn("\n", shown(s), s["text"][:60])
        self.assertTrue(any("[U+005B]U+0041]" in t for t in texts))
        pdf, presult, _ = pdf_mod().render_pdf(data)
        self.assertTrue(presult["ok"])
        mod = pdf_mod()
        expected = re.sub(r"\s+", "", "".join(mod.drawable_text(shown(s)) for s in doc().build_segments(data)))
        self.assertEqual(re.sub(r"\s+", "", "".join(pdf_body(pdf))), expected)
        self.assertNotIn(b"\xe2\x80\xae", pdf)
        self.assertEqual(pdf.count(b"%%EOF"), 1)


if __name__ == "__main__":
    unittest.main()
