"""Stage 3 checkpoint 3e2: fixes from the read-only review of the overnight run (owner, 2026-12-12).

1. HTML headings wrap like paragraphs (overflow-wrap, unicode-bidi); nothing is cut; the case name line is labelled.
2. The PDF /Producer field is fixed text, never unchecked data.
3. G28 point 1: a listed word inside a QUOTED value from evidence (file path, error message, custody message) does not
   refuse the report. Such values are segment "parts" with origin "evidence", shown escaped and between double quotes.
   The strict word check stays for the tool's own wording; module wording still gives notes.
4. Word check (whole words): add-on names from the manifests are approved names ("Safe Run Box"); "safety",
   "safeguard", "cleanup" pass; "is safe", "this proves", "clean install" are refused; "tamper-proof" only inside
   "not tamper-proof".
5. A broken custody chain: the pack versions and work-file fingerprints that rely on it carry a sentence saying they
   cannot be trusted. Intact chains are unchanged.
The modules are imported inside each test so each test fails on its own on the old code.
"""
import copy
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
from test_stage3c_honesty import good_segments, seg  # noqa: E402
from test_stage3d_html import HOSTILE, parse, synthetic_data  # noqa: E402
from test_stage3e_pdf import read_objects  # noqa: E402
from forensicsre.report.model import build_report_data  # noqa: E402

NOW = "2026-12-12T12:00:00+00:00"
ROOT = Path(__file__).resolve().parent.parent


def honesty():
    return importlib.import_module("forensicsre.report.honesty")


def doc():
    return importlib.import_module("forensicsre.report.document")


def html_mod():
    return importlib.import_module("forensicsre.report.html")


def pdf_mod():
    return importlib.import_module("forensicsre.report.pdf")


def css_rules(style: str) -> list:
    """[(set of selectors, {property: value})] from a plain CSS text (no nesting except @media blocks)."""
    out = []
    flat = re.sub(r"@media[^{]*\{((?:[^{}]*\{[^{}]*\})*)\s*\}", r"\1", style)
    for sel, body in re.findall(r"([^{}]+)\{([^{}]*)\}", flat):
        props = {}
        for decl in body.split(";"):
            if ":" in decl:
                k, v = decl.split(":", 1)
                props[k.strip()] = v.strip()
        out.append(({s.strip() for s in sel.split(",")}, props))
    return out


class Base(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def broken_case(self):
        case = cases.analyzed_case(self.base / "broken")
        cases.break_custody_line(case, 3, action="changed by hand")
        return case

    def unreadable_evidence_case(self, folder_words=("safe", "clean")):
        """A case whose registered evidence path now points into folders named with listed words (and is gone)."""
        case = cases.new_case(self.base / "c", "WORDS")
        gone = self.base.joinpath(*folder_words) / "malicious-proof.bin"
        item = {"id": "E001", "path": str(gone), "size": 1, "sha256": "0" * 64, "md5": "0" * 32,
                "added": cases.FIXED, "note": "", "type": "unidentified"}
        (case.dir / "evidence.json").write_text(json.dumps([item]), encoding="utf-8")
        return case, gone


# ----- 1. HTML headings and the case name label ----------------------------------------------------------------------

class HtmlLayoutTests(Base):
    def test_headings_wrap_like_paragraphs(self):
        rules = css_rules(html_mod().STYLE)
        for tag in ("h1", "h2", "h3", "p"):
            with self.subTest(tag=tag):
                props = {}
                for sels, p in rules:
                    if tag in sels:
                        props.update(p)
                self.assertEqual(props.get("overflow-wrap"), "anywhere", tag)
                self.assertEqual(props.get("unicode-bidi"), "plaintext", tag)

    def test_no_css_rule_cuts_text(self):
        style = html_mod().STYLE.replace(" ", "")
        for bad in ("text-overflow", "overflow:hidden", "white-space:nowrap", "max-height", "-webkit-line-clamp"):
            self.assertNotIn(bad, style)

    def test_a_20000_character_finding_title_is_whole_in_the_page(self):
        case = cases.new_case(self.base, "LONG")
        cases.add_finding(case, title="long: " + HOSTILE["long"], severity="low")
        text, result = html_mod().render_html(build_report_data(case, now=NOW))
        self.assertTrue(result["ok"], result["problems"])
        self.assertIn("long: " + HOSTILE["long"], parse(text).texts)

    def test_case_name_line_is_labelled(self):
        segs = doc().build_segments(synthetic_data())
        line = [s for s in segs if s["section"] == "case" and "Synthetic case" in s["text"]]
        self.assertEqual([s["text"] for s in line], ["Case name: Synthetic case"])
        self.assertEqual(line[0]["origin"], "examiner")


# ----- 2. PDF /Producer ---------------------------------------------------------------------------------------------

class PdfProducerTests(Base):
    def producer(self, pdf: bytes) -> str:
        info = read_objects(pdf)[int(re.search(rb"/Info (\d+) 0 R", pdf).group(1))]
        m = re.search(rb"/Producer\s*<([0-9A-Fa-f]*)>", info)
        self.assertIsNotNone(m, info)
        return bytes.fromhex(m.group(1).decode("ascii")).decode("cp1252")

    def test_producer_is_fixed_text(self):
        self.assertEqual(self.producer(pdf_mod().render_pdf(synthetic_data())[0]), "ForensicsRE")

    def test_producer_never_comes_from_the_data(self):
        data = synthetic_data()
        data["generated"]["tool"]["name"] = "Other-Writer-XYZ"
        data["generated"]["tool"]["version"] = "9.8.7"
        pdf = pdf_mod().render_pdf(data)[0]
        self.assertEqual(self.producer(pdf), "ForensicsRE")
        info = read_objects(pdf)[int(re.search(rb"/Info (\d+) 0 R", pdf).group(1))]
        self.assertNotIn("Other-Writer-XYZ".encode("cp1252").hex().upper().encode(), info)
        self.assertNotIn("9.8.7".encode("cp1252").hex().upper().encode(), info)


# ----- 3. G28 point 1: quoted values from evidence -------------------------------------------------------------------

class QuotedValueTests(Base):
    def test_listed_words_in_an_unreadable_evidence_path_do_not_refuse_the_report(self):
        case, gone = self.unreadable_evidence_case()
        data = build_report_data(case, now=NOW)
        w = next(w for w in data["warnings"] if w["kind"] == "evidence_unreadable")
        # the OS error message shows the path in Python's repr form (doubled backslashes on Windows)
        for word in (gone.name, "safe", "clean"):
            self.assertIn(word, w["text"])
        text, result = html_mod().render_html(data)                  # the old code raised HonestyError here
        self.assertTrue(result["ok"], result["problems"])
        pdf_mod().render_pdf(data)
        joined = "\n".join(parse(text).texts)
        self.assertIn(w["text"], joined)

    def test_the_quoted_value_is_an_evidence_part_between_double_quotes(self):
        case, gone = self.unreadable_evidence_case()
        data = build_report_data(case, now=NOW)
        w = next(w for w in data["warnings"] if w["kind"] == "evidence_unreadable")
        parts = w["parts"]
        self.assertEqual("".join(p["text"] for p in parts), w["text"])
        ev = [i for i, p in enumerate(parts) if p["origin"] == "evidence"]
        self.assertEqual(len(ev), 1)
        i = ev[0]
        self.assertIn(gone.name, parts[i]["text"])
        self.assertIn("clean", parts[i]["text"])
        self.assertTrue(parts[i - 1]["text"].endswith('"') and parts[i + 1]["text"].startswith('"'))
        self.assertEqual({p["origin"] for p in parts}, {"tool", "evidence"})
        seg_ = next(s for s in doc().build_segments(data) if s.get("role") == "warning")
        self.assertEqual(seg_["parts"], parts)
        self.assertEqual(seg_["text"], w["text"])

    def test_listed_words_in_a_custody_message_do_not_refuse_the_report(self):
        case = cases.analyzed_case(self.base / "seq")
        cases.break_custody_line(case, 3, seq="clean safe proof")
        data = build_report_data(case, now=NOW)
        self.assertIn("clean safe proof", data["custody"]["message"])
        text, result = html_mod().render_html(data)
        self.assertTrue(result["ok"], result["problems"])
        res = next(s for s in doc().build_segments(data) if s.get("role") == "custody_result")
        self.assertTrue(any(p["origin"] == "evidence" and "clean safe proof" in p["text"] for p in res["parts"]))
        self.assertIn('"', res["text"])

    def test_a_double_quote_inside_a_value_is_escaped(self):
        case, gone = self.unreadable_evidence_case(folder_words=('he said "hi"',))
        data = build_report_data(case, now=NOW)
        w = next(w for w in data["warnings"] if w["kind"] == "evidence_unreadable")
        ev = next(p for p in w["parts"] if p["origin"] == "evidence")
        # 3e3: a double quote inside a value is shown as the code [U+0022] (the 3e2 form \" could break the fence)
        self.assertIn("[U+0022]hi[U+0022]", ev["text"])
        self.assertNotIn('"', ev["text"])
        text = html_mod().render_html(data)[0]
        self.assertIn("[U+0022]hi[U+0022]", text)

    def test_tool_words_around_a_quoted_value_are_still_refused(self):
        d = build_report_data(cases.analyzed_case(self.base), now=NOW)
        s = seg("summary", "tool", 'The file is safe: "x"')
        s["parts"] = [{"origin": "tool", "text": "The file is safe: \""}, {"origin": "evidence", "text": "x"},
                      {"origin": "tool", "text": "\""}]
        r = honesty().check(d, good_segments(d) + [s])
        self.assertFalse(r["ok"])
        self.assertIn("verdict or proof word", " | ".join(p["text"] for p in r["problems"]))

    def test_module_part_gives_a_note(self):
        d = build_report_data(cases.analyzed_case(self.base), now=NOW)
        s = seg("summary", "tool", 'Rule text: "harmless test set"')
        s["parts"] = [{"origin": "tool", "text": 'Rule text: "'}, {"origin": "module", "text": "harmless test set"},
                      {"origin": "tool", "text": '"'}]
        r = honesty().check(d, good_segments(d) + [s])
        self.assertTrue(r["ok"], r["problems"])
        self.assertEqual(len(r["notes"]), 1)

    def test_parts_must_join_to_the_text(self):
        d = build_report_data(cases.analyzed_case(self.base), now=NOW)
        s = seg("summary", "tool", "The file is safe.")
        s["parts"] = [{"origin": "tool", "text": 'Path: "'}, {"origin": "evidence", "text": "x"},
                      {"origin": "tool", "text": '"'}]
        r = honesty().check(d, good_segments(d) + [s])
        self.assertFalse(r["ok"])
        self.assertIn("parts", " | ".join(p["text"] for p in r["problems"]))

    def test_an_evidence_part_must_be_quoted(self):
        d = build_report_data(cases.analyzed_case(self.base), now=NOW)
        s = seg("summary", "tool", "Result: the file is safe")
        s["parts"] = [{"origin": "tool", "text": "Result: "}, {"origin": "evidence", "text": "the file is safe"}]
        r = honesty().check(d, good_segments(d) + [s])
        self.assertFalse(r["ok"])
        self.assertIn("quoted", " | ".join(p["text"] for p in r["problems"]))

    def test_a_warning_with_bad_parts_in_the_data_is_refused(self):
        case, _ = self.unreadable_evidence_case()
        d = build_report_data(case, now=NOW)
        w = next(w for w in d["warnings"] if w["kind"] == "evidence_unreadable")
        w["parts"] = [{"origin": "tool", "text": "something else"}]
        r = honesty().check(d, doc().build_segments(d))
        self.assertFalse(r["ok"])
        self.assertIn("parts", " | ".join(p["text"] for p in r["problems"]))


# ----- 4. word check ------------------------------------------------------------------------------------------------

class WordTests(Base):
    def setUp(self):
        super().setUp()
        self.data = build_report_data(cases.analyzed_case(self.base), now=NOW)

    def check_tool(self, text):
        return honesty().check(self.data, good_segments(self.data) + [seg("summary", "tool", text)])

    def test_allowed_words_and_names(self):
        for text in ("Suggested add-on: Safe Run Box (runs a copy in an isolated VM).", "for your safety",
                     "a safeguard", "cleanup of the work folder", "The custody log is tamper-evident, not tamper-proof."):
            with self.subTest(text=text):
                r = self.check_tool(text)
                self.assertTrue(r["ok"], r["problems"])

    def test_refused_wording(self):
        for text in ("The program is safe.", "This proves the attack.", "Use a clean install.",
                     "The log is tamper-proof.", "This is proof.", "The safe run box"):
            with self.subTest(text=text):
                r = self.check_tool(text)
                self.assertFalse(r["ok"], text)
                self.assertIn("verdict or proof word", " | ".join(p["text"] for p in r["problems"]))

    def test_every_add_on_name_from_the_manifests_is_allowed(self):
        names = [json.loads(p.read_text(encoding="utf-8"))["name"] for p in sorted((ROOT / "addons").glob("*/addon.json"))]
        self.assertGreaterEqual(len(names), 25)
        for name in names:
            with self.subTest(name=name):
                self.assertEqual(honesty().verdict_words(name), [])

    def test_an_approved_name_does_not_hide_another_word(self):
        self.assertEqual(honesty().verdict_words("Safe Run Box says the file is clean"), ["clean"])


# ----- 5. broken custody chain: what relies on it -------------------------------------------------------------------

class CustodyRelianceTests(Base):
    def test_broken_chain_marks_pack_versions_and_work_files(self):
        data = build_report_data(self.broken_case(), now=NOW)
        self.assertFalse(data["custody"]["intact"])
        self.assertTrue(data["custody"]["pack_versions_used"] and data["work_files"])
        segs = doc().build_segments(data)
        for section, after in (("custody", "Analyses at custody line"), ("work_files", "custody line")):
            with self.subTest(section=section):
                sec = [s for s in segs if s["section"] == section]
                caveat = [i for i, s in enumerate(sec) if s.get("role") == "custody_caveat"]
                self.assertEqual(len(caveat), 1)
                text = sec[caveat[0]]["text"]
                self.assertIn("failed verification", text)
                self.assertIn("cannot be trusted", text)
                self.assertEqual(sec[caveat[0]]["origin"], "tool")
                self.assertIn(after, sec[caveat[0] - 1]["text"])     # right after the lines it is about
        text, result = html_mod().render_html(data)
        self.assertTrue(result["ok"], result["problems"])
        self.assertEqual(sum("cannot be trusted" in t for t in parse(text).texts), 2)

    def test_intact_chain_has_no_caveat(self):
        for data in (synthetic_data(), build_report_data(cases.analyzed_case(self.base), now=NOW)):
            segs = doc().build_segments(data)
            self.assertFalse([s for s in segs if s.get("role") == "custody_caveat"])
            self.assertFalse([s for s in segs if "cannot be trusted" in s["text"]])

    def test_honesty_requires_the_caveat_for_a_broken_chain(self):
        data = build_report_data(self.broken_case(), now=NOW)
        segs = [s for s in doc().build_segments(data) if s.get("role") != "custody_caveat"]
        r = honesty().check(data, segs)
        self.assertFalse(r["ok"])
        self.assertIn("cannot be trusted", " | ".join(p["text"] for p in r["problems"]))

    def test_honesty_refuses_a_caveat_on_an_intact_chain(self):
        data = synthetic_data()
        segs = doc().build_segments(data) + [seg("custody", "tool", "These cannot be trusted.", "custody_caveat")]
        r = honesty().check(data, segs)
        self.assertFalse(r["ok"])

    def test_good_reference_document_still_passes(self):
        data = build_report_data(self.broken_case(), now=NOW)
        r = honesty().check(data, good_segments(data))
        self.assertTrue(r["ok"], r["problems"])

    def test_data_is_not_changed(self):
        data = build_report_data(self.broken_case(), now=NOW)
        before = copy.deepcopy(data)
        html_mod().render_html(data)
        pdf_mod().render_pdf(data)
        self.assertEqual(data, before)


if __name__ == "__main__":
    unittest.main()
