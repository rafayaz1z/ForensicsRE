"""Stage 3 checkpoint 3f1: report text and honesty changes before `run.py report` (3f).

  1. The code legend among the report's limits, the new PDF note and a visible " [shortened]" marker for error
     messages cut to 200 characters (docs/STAGE3_PLAN.md, row "3f (additions)").
  2. The legend contains a literal "[U+", which every tool line would code as "[U+005B]U+". Design: the legend is a
     segment marked "exact" with role "code_legend"; its text is printed as written only when it equals the fixed
     sentence in document.EXACT_TOOL_TEXTS (checked by the honesty rules and again by html.segment_text). The same text
     in a finding, a warning value or an evidence line is coded as usual and cannot pass as the tool's sentence.
  3. The report time is ISO 8601 with offset +00:00 (honesty rule R6); pdf._pdf_date gives None for a naive time.
  4. The intact-chain fingerprint line says the value is from before this report was logged (honesty rule).
  5. A line "Report R000N" with the report number from the data (or a preview line without a number).
  6. main() catches every OSError and prints it through warn().
The modules are imported inside each test so each test fails on its own on the old code.
"""
import contextlib
import copy
import importlib
import io
import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from test_stage3d_html import parse, synthetic_data  # noqa: E402
from test_stage3e_pdf import pages_text  # noqa: E402
from forensicsre.report.model import build_report_data  # noqa: E402

NOW = "2026-12-12T12:00:00+00:00"
LEGEND = ("Codes such as [U+202E] stand for a character shown as its code: one that is hidden or controls the text, "
          "one this report cannot show, or one coded on purpose (a double quote or a line break inside a quoted "
          "value). Text that itself contains \"[U+\" is shown as \"[U+005B]U+\". A double quote inside a name from "
          "a disk image is shown as ' in findings; the work-file listing keeps the exact name.")
NOTE = ("Note: [U+XXXX] = a character shown as its code: one this PDF cannot draw, or one coded on purpose (see "
        "\"Limits of this report\"). The HTML report shows the real text of the characters this PDF cannot draw.")
FP_WORDS = ("Final fingerprint of the custody log (SHA-256 of its last entry) before this report was logged: {fp}. "
            "Saving this report adds a \"report_created\" entry after it, so the log's current final fingerprint is "
            "different; that entry records this value.")
CODED_LEGEND = LEGEND.replace("[U+", "[U+005B]U+")


def document():
    return importlib.import_module("forensicsre.report.document")


def honesty():
    return importlib.import_module("forensicsre.report.honesty")


def html_mod():
    return importlib.import_module("forensicsre.report.html")


def pdf_mod():
    return importlib.import_module("forensicsre.report.pdf")


def squash(text):
    return re.sub(r"\s+", "", text)


def pdf_body(pdf):
    mod = pdf_mod()
    return [ln for page in pages_text(pdf) for ln in page if not mod.is_furniture(ln)]


class Base(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def html_texts(self, data):
        text, result = html_mod().render_html(data)
        self.assertTrue(result["ok"], result["problems"])
        return parse(text).texts

    def unreadable_case(self, name):
        case = cases.new_case(self.base / "u", "UNREAD")
        gone = str(self.base / "u" / "gone") + "/" + name
        item = {"id": "E001", "path": gone, "size": 1, "sha256": "0" * 64, "md5": "0" * 32, "added": cases.FIXED,
                "note": "", "type": "unidentified"}
        (case.dir / "evidence.json").write_text(json.dumps([item]), encoding="utf-8")
        return case

    def problems(self, data, segments):
        return honesty().check(data, segments)["problems"]


# ----- 1 and 2: the legend --------------------------------------------------------------------------------------------

class LegendTests(Base):
    def test_legend_text_is_the_planned_sentence(self):
        self.assertEqual(document().CODE_LEGEND, LEGEND)
        self.assertEqual(document().EXACT_TOOL_TEXTS, {"code_legend": LEGEND})
        self.assertEqual(honesty().verdict_words(LEGEND), [])

    def test_legend_reads_exactly_in_html(self):
        data = synthetic_data()
        segs = document().build_segments(data)
        legend = [s for s in segs if s.get("role") == "code_legend"]
        self.assertEqual(len(legend), 1)
        self.assertEqual(legend[0]["section"], "limits")
        self.assertIs(legend[0].get("exact"), True)
        self.assertEqual(html_mod().segment_text(legend[0]), LEGEND)
        texts = self.html_texts(data)
        self.assertEqual(texts.count(LEGEND), 1)
        self.assertNotIn(CODED_LEGEND, texts)

    def test_legend_reads_exactly_in_pdf_and_is_not_a_placeholder(self):
        pdf, result, info = pdf_mod().render_pdf(synthetic_data())
        body = "".join(pdf_body(pdf))
        self.assertIn(squash(LEGEND), squash(body))
        self.assertNotIn("[U+005B]U+202E]", body)
        self.assertEqual(info["placeholders"], 0)                     # the legend's examples are not placeholders
        self.assertFalse(any(pdf_mod().NOTE_LINES[0] in ln for p in pages_text(pdf) for ln in p))

    def test_legend_text_in_a_finding_is_coded(self):
        case = cases.new_case(self.base / "f", "LEGF")
        cases.add_finding(case, title=LEGEND, detail=LEGEND, severity="info", not_checked=[LEGEND])
        data = build_report_data(case, now=NOW)
        texts = self.html_texts(data)
        self.assertEqual(texts.count(LEGEND), 1)                       # only the tool's own sentence
        self.assertGreaterEqual(texts.count(CODED_LEGEND), 3)          # title, detail, not checked entry
        body = squash("".join(pdf_body(pdf_mod().render_pdf(data)[0])))
        self.assertEqual(body.count(squash(LEGEND)), 1)

    def test_legend_text_in_a_warning_value_and_an_evidence_line_is_coded(self):
        data = build_report_data(self.unreadable_case(LEGEND), now=NOW)
        texts = self.html_texts(data)
        self.assertEqual(texts.count(LEGEND), 1)
        path = next(t for t in texts if t.startswith("Path: "))
        self.assertIn("[U+005B]U+202E]", path)
        warn = next(t for t in texts if t.startswith("Evidence E001 could not be read"))
        self.assertIn("[U+005B]U+202E]", warn)

    def test_honesty_refuses_a_fake_exact_segment(self):
        data = build_report_data(cases.new_case(self.base / "h", "LEGH"), now=NOW)
        segs = document().build_segments(data)
        self.assertEqual(self.problems(data, segs), [])
        variants = {
            "other text": {"section": "limits", "origin": "tool", "kind": "p", "role": "code_legend", "exact": True,
                           "text": LEGEND + " The file is fine."},
            "examiner origin": {"section": "limits", "origin": "examiner", "kind": "p", "role": "code_legend",
                                "exact": True, "text": LEGEND},
            "unknown role": {"section": "limits", "origin": "tool", "kind": "p", "role": "warning", "exact": True,
                             "text": LEGEND},
            "wrong section": {"section": "finding:F0001", "origin": "tool", "kind": "p", "role": "code_legend",
                              "exact": True, "text": LEGEND},
        }
        for name, fake in variants.items():
            with self.subTest(name=name):
                self.assertTrue(self.problems(data, segs + [fake]))
        # and a forged exact segment is not printed raw by the writers either
        fake = variants["other text"]
        self.assertNotEqual(html_mod().segment_text(fake), fake["text"])

    def test_honesty_requires_the_legend(self):
        data = build_report_data(cases.new_case(self.base / "m", "LEGM"), now=NOW)
        segs = [s for s in document().build_segments(data) if s.get("role") != "code_legend"]
        self.assertTrue(any("legend" in p["text"] for p in self.problems(data, segs)))


class PdfNoteTests(Base):
    def test_new_note_wording(self):
        mod = pdf_mod()
        self.assertEqual(mod.PLACEHOLDER_NOTE, NOTE)
        self.assertEqual(honesty().verdict_words(NOTE), [])
        self.assertTrue(mod.is_furniture(NOTE))

    def test_a_page_with_only_a_quote_code_carries_the_note(self):
        data = build_report_data(self.unreadable_case('he said "hi".bin'), now=NOW)
        pdf, _, info = pdf_mod().render_pdf(data)
        pages = pages_text(pdf)
        with_quote = [p for p in pages if any("[U+0022]" in ln for ln in p)]
        self.assertTrue(with_quote)
        for p in with_quote:
            self.assertTrue(pdf_mod().has_note(p), p[-6:])


class ShortenedTests(Base):
    def test_long_error_message_gets_a_visible_marker(self):
        data = build_report_data(self.unreadable_case("x" * 400 + ".bin"), now=NOW)
        w = next(w for w in data["warnings"] if w["kind"] == "evidence_unreadable")
        ev = [p for p in w["parts"] if p["origin"] == "evidence"]
        self.assertEqual(len(ev), 1)
        after = w["parts"][w["parts"].index(ev[0]) + 1]
        self.assertEqual(after["origin"], "tool")
        self.assertTrue(after["text"].startswith('" [shortened]'), after["text"])
        self.assertEqual(len(ev[0]["text"]), 200)                       # plain ASCII here, so 200 characters
        self.assertIn('" [shortened].', w["text"])

    def test_short_error_message_has_no_marker(self):
        data = build_report_data(self.unreadable_case("short.bin"), now=NOW)
        w = next(w for w in data["warnings"] if w["kind"] == "evidence_unreadable")
        if len(w["parts"][1]["text"]) < 200:
            self.assertNotIn("[shortened]", w["text"])


# ----- 3: report time -------------------------------------------------------------------------------------------------

class ReportTimeTests(Base):
    def test_time_must_have_offset_zero(self):
        data = synthetic_data()
        segs = document().build_segments(data)
        self.assertEqual(self.problems(data, segs), [])
        for bad in ("2026-12-12T12:00:00", "2026-12-12T17:00:00+05:00", "2026-12-12T12:00:00Z", "12 December",
                    "2026-12-12T12:00:00-00:30"):
            with self.subTest(time=bad):
                d = copy.deepcopy(data)
                d["generated"]["time"] = bad
                problems = self.problems(d, document().build_segments(d))
                self.assertTrue(any(p["rule"] == "R6" and "+00:00" in p["text"] for p in problems), problems)

    def test_pdf_refuses_a_naive_time(self):
        d = synthetic_data()
        d["generated"]["time"] = "2026-12-12T12:00:00"
        with self.assertRaises(honesty().HonestyError):
            pdf_mod().render_pdf(d)

    def test_pdf_date_of_a_naive_time_is_none(self):
        mod = pdf_mod()
        self.assertIsNone(mod._pdf_date("2026-12-12T12:00:00"))
        self.assertEqual(mod._pdf_date("2026-12-12T12:00:00+00:00"), "D:20261212120000+00'00'")
        self.assertIsNone(mod._pdf_date(None))


# ----- 4: fingerprint wording -----------------------------------------------------------------------------------------

class FingerprintWordingTests(Base):
    def test_intact_chain_line(self):
        data = synthetic_data()
        seg = next(s for s in document().build_segments(data) if s.get("role") == "final_fingerprint")
        self.assertEqual(seg["text"], FP_WORDS.format(fp=data["custody"]["final_fingerprint"]))
        self.assertIn(seg["text"], self.html_texts(data))

    def test_honesty_requires_before_this_report_was_logged(self):
        data = synthetic_data()
        segs = document().build_segments(data)
        fp = data["custody"]["final_fingerprint"]
        changed = [dict(s, text=f"Final fingerprint of the custody log: {fp}") if s.get("role") == "final_fingerprint"
                   else s for s in segs]
        self.assertTrue(any("before this report was logged" in p["text"] for p in self.problems(data, changed)))


# ----- 5: report number -----------------------------------------------------------------------------------------------

class ReportNumberTests(Base):
    def test_report_number_line(self):
        case = cases.new_case(self.base / "n", "NUM")
        data = build_report_data(case, now=NOW, report_id="R0007")
        self.assertEqual(data["generated"]["report_id"], "R0007")
        seg = next(s for s in document().build_segments(data) if s.get("role") == "report_id")
        self.assertEqual((seg["section"], seg["text"]), ("header", "Report R0007"))
        self.assertIn("Report R0007", self.html_texts(data))
        self.assertIn("Report R0007", pdf_body(pdf_mod().render_pdf(data)[0]))

    def test_preview_without_a_number(self):
        data = build_report_data(cases.new_case(self.base / "p", "PREV"), now=NOW)
        self.assertIsNone(data["generated"]["report_id"])
        seg = next(s for s in document().build_segments(data) if s.get("role") == "report_id")
        self.assertEqual(seg["text"], "Report number: none (preview, not saved)")

    def test_bad_or_hidden_report_number_is_refused(self):
        data = build_report_data(cases.new_case(self.base / "b", "BAD"), now=NOW, report_id="R0001")
        segs = document().build_segments(data)
        self.assertEqual(self.problems(data, segs), [])
        for bad in ("R1", "../x", "R0001\n", "r0001", 7):
            with self.subTest(report_id=bad):
                d = copy.deepcopy(data)
                d["generated"]["report_id"] = bad
                self.assertTrue(self.problems(d, segs))
        hidden = [s for s in segs if s.get("role") != "report_id"]
        self.assertTrue(self.problems(data, hidden))
        wrong = [dict(s, text="Report R0002") if s.get("role") == "report_id" else s for s in segs]
        self.assertTrue(self.problems(data, wrong))


# ----- 6: main() and OSError ------------------------------------------------------------------------------------------

class MainOSErrorTests(Base):
    def run_main(self, argv):
        from forensicsre import cli
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_evidence_add_with_a_directory(self):
        cases.new_case(self.base, "DIR")
        folder = self.base / "a folder"
        folder.mkdir()
        code, out, err = self.run_main(["--root", str(self.base), "evidence", "add", str(folder), "--case", "DIR"])
        self.assertEqual(code, 1)
        self.assertTrue(err.startswith("Error: "), err)
        self.assertNotIn("Traceback", err)

    def test_any_oserror_is_caught_and_coded(self):
        cases.new_case(self.base, "OSE")
        target = self.base / "x.bin"
        target.write_bytes(b"x")
        for exc in (OSError(5, "I/O error \x1b[2J"), IsADirectoryError(21, "Is a directory"),
                    NotADirectoryError(20, "Not a directory"), TimeoutError("timed out")):
            with self.subTest(exc=type(exc).__name__):
                with mock.patch("forensicsre.core.evidence.EvidenceStore.add", side_effect=exc):
                    code, out, err = self.run_main(["--root", str(self.base), "evidence", "add", str(target),
                                                    "--case", "OSE"])
                self.assertEqual(code, 1)
                self.assertTrue(err.startswith("Error: "), err)
                self.assertNotIn("\x1b", err)


if __name__ == "__main__":
    unittest.main()
