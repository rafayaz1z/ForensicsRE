"""Stage 3 checkpoint 3d: HTML report (docs/STAGE3_PLAN.md, docs/OVERNIGHT_LOG.md decisions D2 to D4).

document.build_segments(data) gives the report text as honesty-checked segments; html.render_html(data) returns
(html_text, honesty_result) and prints ONLY those segments, one element each, everything escaped. No file is written.

Hostile text from evidence or examiners (script tags, broken attributes, right-to-left override, NUL, lone surrogates,
very long lines, Urdu, Chinese, emoji) must always come out as visible text, never as markup.
The modules are imported inside each test so every test fails on its own while they do not exist.
"""
import copy
import importlib
import json
import shutil
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from forensicsre.report.model import build_report_data  # noqa: E402

NOW = "2026-12-12T12:00:00+00:00"
GOLDEN = Path(__file__).resolve().parent / "data" / "golden_report_3d.html"
FP = "ab" * 32
HOSTILE = {
    "script": "<script>alert('x')</script>",
    "attr": "\"><img src=x onerror=alert(1)>",
    "rlo": "invoice\u202Egpj.exe",
    "nul": "before\x00after",
    "long": "A" * 20000,
    "urdu": "یہ ایک نوٹ ہے",
    "chinese": "这是一个说明",
    "emoji": "check 🔍 done 👩‍💻",
    "js_url": "javascript:alert(1)",
    "comment": "--><!--",
    "amp": "Tom & Jerry &amp; &lt;b&gt;",
}
ALLOWED_TAGS = {"html", "head", "meta", "title", "style", "body", "header", "main", "section", "footer",
                "h1", "h2", "h3", "p"}
ALLOWED_ATTRS = {"class", "lang", "charset", "http-equiv", "content", "name"}
TEXT_TAGS = {"h1", "h2", "h3", "p"}


def doc():
    return importlib.import_module("forensicsre.report.document")


def html_mod():
    return importlib.import_module("forensicsre.report.html")


class Collector(HTMLParser):
    """Collects every tag, attribute and the text of each text element (in order)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags, self.attrs, self.texts, self.loose = [], [], [], []
        self._buf, self._in_text, self._in_body = None, None, False
        self.comments, self.decls = [], []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs += [(tag, k, v) for k, v in attrs]
        if tag == "body":
            self._in_body = True
        if tag in TEXT_TAGS and self._in_body:
            self._in_text, self._buf = tag, []

    def handle_endtag(self, tag):
        if tag == self._in_text:
            self.texts.append("".join(self._buf))
            self._in_text, self._buf = None, None

    def handle_data(self, data):
        if self._in_text:
            self._buf.append(data)
        elif self._in_body and data.strip():
            self.loose.append(data)

    def handle_comment(self, data):
        self.comments.append(data)

    def handle_decl(self, decl):
        self.decls.append(decl)


def parse(text):
    c = Collector()
    c.feed(text)
    c.close()
    return c


def synthetic_data():
    """A complete, fixed report data dictionary (no temporary paths, no clock): used for the golden file."""
    findings = [
        {"id": "F0001", "title": "Program summary: a test program", "detail": "Line one.\nLine two.",
         "severity": "info", "source": "programs_malware", "created": "2026-12-12T09:00:00+00:00",
         "evidence_id": "E001", "location": "D:\\case\\tool.exe", "event_time": None, "confidence": "medium",
         "tags": ["summary", "attention:none found"], "not_checked": ["did not run the file"], "corrects": None,
         "confidence_recorded": True, "not_checked_recorded": True, "corrected_by": []},
        {"id": "F0002", "title": "Manual note", "detail": "", "severity": "low", "source": "manual",
         "created": "2026-12-12T09:05:00+00:00", "evidence_id": "E001", "location": None,
         "event_time": "2026-12-01T10:00:00+00:00", "confidence": None, "tags": [], "not_checked": [],
         "corrects": None, "confidence_recorded": False, "not_checked_recorded": False, "corrected_by": ["F0003"]},
        {"id": "F0003", "title": "Correction of the manual note", "detail": "Seen in Downloads.", "severity": "low",
         "source": "manual", "created": "2026-12-12T09:06:00+00:00", "evidence_id": "E001", "location": None,
         "event_time": None, "confidence": "high", "tags": ["manual"], "not_checked": ["who copied it there"],
         "corrects": "F0002", "confidence_recorded": True, "not_checked_recorded": True, "corrected_by": []},
    ]
    findings.sort(key=lambda f: (("critical", "high", "medium", "low", "info").index(f["severity"]), f["id"]))
    return {
        "format": "forensicsre-report-data/1",
        "generated": {"time": NOW, "tool": {"name": "ForensicsRE", "version": "1.2.0"},
                      "packs": {"capabilities-core": "0.5.0", "starter-guides": "0.1.0"}},
        "case": {"id": "SYN3D", "title": "Synthetic case", "examiner": "Test Examiner",
                 "created": "2026-12-12T08:00:00+00:00", "folder": "D:\\cases\\SYN3D",
                 "authorization": {"confirmed": True, "statement": "I confirm that I am authorized to examine this "
                                   "evidence.", "time": "2026-12-12T08:00:00+00:00"}},
        "evidence": [{"id": "E001", "path": "D:\\case\\tool.exe", "size": 1234, "sha256": "cd" * 32, "md5": "ef" * 16,
                      "added": "2026-12-12T08:30:00+00:00", "note": "test file", "type": "unidentified",
                      "recheck": {"status": "unchanged", "sha256_now": "cd" * 32, "error": None},
                      "attention": [{"finding_id": "F0001", "level": "none found"}]}],
        "findings": findings,
        "findings_by_evidence": {"E001": [f["id"] for f in findings]},
        "not_checked": [{"text": "who copied it there", "finding_ids": ["F0003"]},
                        {"text": "did not run the file", "finding_ids": ["F0001"]}],
        "general_limits": ["This report only repeats what is recorded in this case.",
                           "Findings are indicators with a confidence level, not proof."],
        "custody": {"intact": True, "message": "chain intact", "lines": 9, "final_fingerprint": FP,
                    "last_readable_fingerprint": FP, "damaged_lines": [],
                    "pack_versions_used": [{"packs": {"capabilities-core": "0.5.0", "starter-guides": "0.1.0"},
                                            "lines": [5]}],
                    "first_time": "2026-12-12T08:00:00+00:00", "last_time": "2026-12-12T09:06:00+00:00"},
        "work_files": [{"name": "E001-programs_malware-001.json", "evidence_id": "E001", "custody_line": 5,
                        "sha256_recorded": "12" * 32, "status": "matches", "sha256_now": "12" * 32}],
        "warnings": [],
        "counts": {"evidence": 1, "findings": 3, "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 2,
                                                                  "info": 1},
                   "warnings": 0, "findings_lines_skipped": 0},
    }


class Base(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def render(self, data):
        return html_mod().render_html(data)


class SegmentTests(Base):
    def test_segments_pass_the_honesty_checks(self):
        honesty = importlib.import_module("forensicsre.report.honesty")
        for data in (synthetic_data(), build_report_data(cases.analyzed_case(self.base), now=NOW)):
            r = honesty.check(data, doc().build_segments(data))
            self.assertTrue(r["ok"], r["problems"])

    def test_plain_and_technical_parts_exist(self):
        segs = doc().build_segments(synthetic_data())
        texts = [s["text"] for s in segs]
        self.assertIn("Summary", texts)
        self.assertIn("Findings in detail", texts)
        self.assertTrue(any("does not mean the file is safe" in t for t in texts))
        self.assertTrue(any("Confidence: not recorded" in t for t in texts))
        self.assertTrue(any(t.startswith("Not checked: not recorded") for t in texts))
        self.assertTrue(any("Corrected by: F0003" in t for t in texts))
        self.assertTrue(any("Corrects: F0002" in t for t in texts))

    def test_origins_are_honest(self):
        segs = doc().build_segments(synthetic_data())
        by_text = {s["text"]: s["origin"] for s in segs}
        self.assertEqual(by_text["Manual note"], "examiner")
        self.assertEqual(by_text["Program summary: a test program"], "module")
        self.assertEqual(by_text["Path: D:\\case\\tool.exe"], "evidence")
        self.assertEqual(by_text["Case name: Synthetic case"], "examiner")      # label added in 3e2

    def test_no_empty_segments(self):
        self.assertTrue(all(s["text"].strip() for s in doc().build_segments(synthetic_data())))


class HtmlTests(Base):
    def test_basic_page(self):
        text, result = self.render(synthetic_data())
        self.assertTrue(text.startswith("<!DOCTYPE html>"))
        self.assertIn("Content-Security-Policy", text)
        self.assertIn("default-src 'none'", text)
        self.assertTrue(result["ok"])
        text.encode("utf-8")

    def test_only_the_checked_segments_are_printed_in_order(self):
        data = synthetic_data()
        segs = doc().build_segments(data)
        c = parse(self.render(data)[0])
        # 3f1: the writer prints segment_text (the code legend is an exact sentence, printed as written)
        self.assertEqual(c.texts, [html_mod().segment_text(s) for s in segs])
        self.assertEqual(c.loose, [])

    def test_only_safe_tags_and_attributes(self):
        c = parse(self.render(synthetic_data())[0])
        self.assertLessEqual(set(c.tags), ALLOWED_TAGS)
        self.assertLessEqual({k for _, k, _ in c.attrs}, ALLOWED_ATTRS)
        self.assertEqual(c.comments, [])

    def test_no_outside_resources(self):
        text = self.render(synthetic_data())[0].lower()
        for bad in ("<script", "<link", "<img", "<iframe", "<object", "<a ", "url(", "@import", "src="):
            self.assertNotIn(bad, text)

    def test_same_data_same_html(self):
        self.assertEqual(self.render(synthetic_data())[0], self.render(synthetic_data())[0])

    def test_golden_synthetic_report(self):
        self.assertEqual(self.render(synthetic_data())[0], GOLDEN.read_text(encoding="utf-8").replace("\r\n", "\n"))

    def test_dishonest_document_is_refused(self):
        honesty = importlib.import_module("forensicsre.report.honesty")
        real = doc().build_segments

        def bad(data):
            return real(data) + [{"section": "summary", "origin": "tool", "text": "The file is safe."}]
        with mock.patch.object(doc(), "build_segments", bad):
            with self.assertRaises(honesty.HonestyError):
                self.render(synthetic_data())

    def test_data_is_not_changed(self):
        data = synthetic_data()
        before = copy.deepcopy(data)
        self.render(data)
        self.assertEqual(data, before)

    def test_rendering_writes_no_file(self):
        case = cases.analyzed_case(self.base)
        data = build_report_data(case, now=NOW)
        snap = cases.snapshot_tree(self.base)
        self.render(data)
        self.assertEqual(cases.snapshot_tree(self.base), snap)


class VisibleTests(Base):
    def test_control_and_direction_characters_become_codes(self):
        v = html_mod().visible
        self.assertEqual(v("a\u202Eb"), "a[U+202E]b")
        self.assertEqual(v("a\x00b"), "a[U+0000]b")
        self.assertEqual(v("a\x1bb"), "a[U+001B]b")
        self.assertEqual(v("a\u2066b\u2069"), "a[U+2066]b[U+2069]")
        self.assertEqual(v("a\ud800b"), "a[U+D800]b")
        self.assertEqual(v("line1\nline2\tx"), "line1\nline2\tx")
        self.assertEqual(v(HOSTILE["emoji"]), HOSTILE["emoji"])        # joiner U+200D kept
        self.assertEqual(v(HOSTILE["urdu"]), HOSTILE["urdu"])


class HostileTextTests(Base):
    def hostile_case(self):
        case = cases.new_case(self.base, "HOSTILE", title=HOSTILE["script"] + " " + HOSTILE["attr"])
        ev = cases.add_evidence(case, "sample.bin", b"plain bytes", note=HOSTILE["attr"] + HOSTILE["rlo"])
        for name, text in HOSTILE.items():
            cases.add_finding(case, title=f"{name}: {text}", detail=f"detail {text}\nsecond line {text}",
                              severity="low", evidence_id=ev["id"], location=text, tags=[name, text],
                              not_checked=[f"{name} {text}"])
        # a lone surrogate written the way JSON allows it (\ud800 escape)
        line = {"id": "F0099", "title": "surrogate \ud800 here", "detail": "", "severity": "info",
                "source": "manual", "created": cases.FIXED, "evidence_id": None, "location": None,
                "event_time": None, "confidence": None, "tags": [], "not_checked": []}
        with open(case.findings.path, "a", encoding="ascii", newline="\n") as fh:
            fh.write(json.dumps(line, ensure_ascii=True) + "\n")
        return case

    def test_hostile_text_never_becomes_markup(self):
        case = self.hostile_case()
        text, result = self.render(build_report_data(case, now=NOW))
        self.assertTrue(result["ok"], result["problems"])
        c = parse(text)
        self.assertLessEqual(set(c.tags), ALLOWED_TAGS)
        self.assertLessEqual({k for _, k, _ in c.attrs}, ALLOWED_ATTRS)
        self.assertEqual(c.comments, [])
        low = text.lower()
        self.assertNotIn("<script", low)
        self.assertNotIn("<img", low)
        self.assertNotIn("<!--", low)
        self.assertIn("&lt;script&gt;", text)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", text)
        self.assertIn("Tom &amp; Jerry &amp;amp; &amp;lt;b&amp;gt;", text)

    def test_hostile_text_is_shown_not_dropped(self):
        case = self.hostile_case()
        data = build_report_data(case, now=NOW)
        c = parse(self.render(data)[0])
        joined = "\n".join(c.texts)
        self.assertIn(HOSTILE["script"], joined)          # visible as text after parsing
        self.assertIn(HOSTILE["attr"], joined)
        self.assertIn(HOSTILE["long"], joined)            # not shortened
        self.assertIn(HOSTILE["urdu"], joined)
        self.assertIn(HOSTILE["chinese"], joined)
        self.assertIn(HOSTILE["emoji"], joined)
        self.assertIn("invoice[U+202E]gpj.exe", joined)
        self.assertIn("before[U+0000]after", joined)
        self.assertIn("surrogate [U+D800] here", joined)
        self.assertIn(HOSTILE["js_url"], joined)
        self.assertIn(HOSTILE["comment"], joined)

    def test_raw_dangerous_characters_never_reach_the_page(self):
        text = self.render(build_report_data(self.hostile_case(), now=NOW))[0]
        for ch in ("\u202E", "\x00", "\u2066"):
            self.assertNotIn(ch, text)
        text.encode("utf-8")                              # no lone surrogate left

    def test_hostile_evidence_id_in_a_damaged_register(self):
        case = cases.new_case(self.base, "BADID")
        item = {"id": HOSTILE["attr"], "path": str(self.base / "nothing.bin"), "size": 1, "sha256": "0" * 64,
                "md5": "0" * 32, "added": cases.FIXED, "note": HOSTILE["script"], "type": "unidentified"}
        (case.dir / "evidence.json").write_text(json.dumps([item]), encoding="utf-8")
        text, result = self.render(build_report_data(case, now=NOW))
        c = parse(text)
        self.assertLessEqual(set(c.tags), ALLOWED_TAGS)
        self.assertLessEqual({k for _, k, _ in c.attrs}, ALLOWED_ATTRS)
        self.assertNotIn("<img", text.lower())


class CaseReportTests(Base):
    def test_broken_case_report_shows_the_warnings(self):
        case = cases.analyzed_case(self.base)
        cases.damage_findings_line(case)
        cases.break_custody_line(case, 3, action="changed by hand")
        data = build_report_data(case, now=NOW)
        joined = "\n".join(parse(self.render(data)[0]).texts)
        self.assertIn("NOT intact", joined)
        for w in data["warnings"]:
            self.assertIn(w["text"], joined)
        self.assertNotIn("Final fingerprint of the custody log", joined)

    def test_empty_case_report(self):
        data = build_report_data(cases.new_case(self.base), now=NOW)
        text, result = self.render(data)
        joined = "\n".join(parse(text).texts)
        self.assertIn("No evidence is registered in this case.", joined)
        self.assertIn("No findings are recorded in this case.", joined)
        self.assertIn("Warnings: none", joined)

    def test_notes_are_returned_not_printed(self):
        case = cases.analyzed_case(self.base)
        data = build_report_data(case, now=NOW)
        text, result = self.render(data)
        self.assertIsInstance(result["notes"], list)
        for n in result["notes"]:
            self.assertNotIn(n["text"], text)


if __name__ == "__main__":
    unittest.main()      # the golden file is written by lab/write_golden_3d.py
