"""Stage 3 checkpoint 3c: honesty checks in code (docs/STAGE3_PLAN.md section 6, docs/OVERNIGHT_LOG.md).

honesty.check(data, segments) returns {"ok", "problems", "notes"}; honesty.enforce() raises HonestyError when there is
any problem. `segments` is the report text as a list of {"section", "origin", "text", optional "role"}.

good_segments() below is a hand-written reference document that follows every rule; each test breaks ONE rule.
The module is imported inside each test so every test fails on its own while the module does not exist.
"""
import copy
import importlib
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from forensicsre.report.model import build_report_data  # noqa: E402

NOW = "2026-12-12T12:00:00+00:00"


def honesty():
    return importlib.import_module("forensicsre.report.honesty")


def seg(section, origin, text, role=None):
    d = {"section": section, "origin": origin, "text": text}
    if role:
        d["role"] = role
    return d


LEGEND_3F1 = ("Codes such as [U+202E] stand for a character shown as its code: one that is hidden or controls the "
              "text, one this report cannot show, or one coded on purpose (a double quote or a line break inside a "
              "quoted value). Text that itself contains \"[U+\" is shown as \"[U+005B]U+\". A double quote inside a "
              "name from a disk image is shown as ' in findings; the work-file listing keeps the exact name.")


def good_segments(data):
    """A minimal document that follows every honesty rule (what a renderer must produce, at least)."""
    s = [seg("header", "tool", "Forensic report"),
         seg("header", "tool", f"Tool: {data['generated']['tool']['name']} {data['generated']['tool']['version']}",
             "tool_version"),
         seg("header", "tool", "Packs: " + ", ".join(f"{k} {v}" for k, v in sorted(data["generated"]["packs"].items()))
             or "Packs: none installed", "pack_versions"),
         seg("case", "examiner", f"Case title: {data['case']['title']}")]
    # 3f1: the report number line (or the preview line)
    rid = data["generated"].get("report_id")
    s.append(seg("header", "tool", f"Report {rid}" if rid else "Report number: none (preview, not saved)",
                 "report_id"))
    for ev in data["evidence"]:
        s.append(seg(f"evidence:{ev['id']}", "evidence", f"Path: {ev['path']}"))
        for a in ev["attention"]:
            text = f"Attention: {a['level'].upper()}"
            if a["level"] == "none found":
                text += ". No warning signs matched. This does not mean the file is safe."
            s.append(seg(f"evidence:{ev['id']}", "tool", text, "attention"))
    for f in data["findings"]:
        sec = f"finding:{f['id']}"
        s.append(seg(sec, "examiner" if f["source"] == "manual" else "module", f["title"]))
        s.append(seg(sec, "tool", f"Severity: {f['severity']}", "severity"))
        s.append(seg(sec, "tool", f"Confidence: {f['confidence'] if f['confidence_recorded'] else 'not recorded'}",
                     "confidence"))
        s.append(seg(sec, "tool", "Not checked: " + ("; ".join(f["not_checked"]) if f["not_checked_recorded"]
                                                     else "not recorded"), "not_checked"))
    s.append(seg("not_checked", "tool", "Not checked"))
    for n in data["not_checked"]:
        s.append(seg("not_checked", "module", n["text"]))
    s.append(seg("limits", "tool", "Limits of this report"))
    for t in data["general_limits"]:
        s.append(seg("limits", "tool", t))
    legend = seg("limits", "tool", LEGEND_3F1, "code_legend")            # 3f1: the code legend, an exact sentence
    legend["exact"] = True
    s.append(legend)
    s.append(seg("warnings", "tool", "Warnings" if data["warnings"] else "Warnings: none"))
    for w in data["warnings"]:
        s.append(seg("warnings", "tool", w["text"], "warning"))
    c = data["custody"]
    s.append(seg("custody", "tool", f"Custody check: {c['message']}", "custody_result"))
    if c["intact"]:
        s.append(seg("custody", "tool", f"Final fingerprint of the custody log before this report was logged: "
                     f"{c['final_fingerprint']}", "final_fingerprint"))
    else:      # 3e2: what relies on a broken chain says so
        if c["pack_versions_used"]:
            s.append(seg("custody", "tool", "These pack versions cannot be trusted.", "custody_caveat"))
        if data["work_files"]:
            s.append(seg("work_files", "tool", "These fingerprints cannot be trusted.", "custody_caveat"))
    return s


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = Path(tempfile.mkdtemp())
        case = cases.analyzed_case(cls.base / "clean")
        cls.data = build_report_data(case, now=NOW)
        bad = cases.analyzed_case(cls.base / "bad")
        cases.damage_findings_line(bad)
        cases.break_custody_line(bad, 3, action="changed by hand")
        cls.bad_data = build_report_data(bad, now=NOW)
        empty = cases.new_case(cls.base / "empty")
        cls.empty_data = build_report_data(empty, now=NOW)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.base, ignore_errors=True)

    def check(self, data, segments):
        return honesty().check(data, segments)

    def assert_problem(self, data, segments, part):
        r = self.check(data, segments)
        self.assertFalse(r["ok"])
        joined = " | ".join(p["text"] for p in r["problems"])
        self.assertIn(part, joined)
        return r


class GoodReportTests(Base):
    def test_good_documents_pass(self):
        for d in (self.data, self.bad_data, self.empty_data):
            r = self.check(d, good_segments(d))
            self.assertTrue(r["ok"], r["problems"])
            self.assertEqual(r["problems"], [])

    def test_enforce_returns_quietly_on_a_good_report(self):
        honesty().enforce(self.data, good_segments(self.data))

    def test_enforce_raises_with_every_problem(self):
        segs = [x for x in good_segments(self.data) if x["section"] not in ("limits", "warnings")]
        with self.assertRaises(honesty().HonestyError) as ctx:
            honesty().enforce(self.data, segs)
        self.assertGreaterEqual(len(ctx.exception.problems), 2)

    def test_check_never_changes_its_inputs(self):
        d, s = copy.deepcopy(self.bad_data), good_segments(self.bad_data)
        before = copy.deepcopy((d, s))
        self.check(d, s)
        self.assertEqual((d, s), before)

    def test_problems_name_a_rule(self):
        r = self.check(self.data, [])
        self.assertTrue(r["problems"])
        self.assertTrue(all(p["rule"] and p["text"] for p in r["problems"]))


class DataRuleTests(Base):
    def broken(self, mutate, part, data=None):
        d = copy.deepcopy(data or self.data)
        mutate(d)
        return self.assert_problem(d, good_segments(d) if "findings" in d else [], part)

    def test_wrong_format(self):
        self.broken(lambda d: d.update(format="something-else/9"), "format")

    def test_tool_version_missing(self):
        self.broken(lambda d: d["generated"]["tool"].update(version=""), "tool version")

    def test_report_time_missing(self):
        self.broken(lambda d: d["generated"].update(time=None), "report time")

    def test_general_limits_missing(self):
        self.broken(lambda d: d.update(general_limits=[]), "general limits")

    def test_invented_confidence(self):
        def m(d):
            f = next(f for f in d["findings"] if not f["confidence_recorded"])
            f["confidence_recorded"] = True
        self.broken(m, "confidence")

    def test_invented_not_checked(self):
        def m(d):
            f = next(f for f in d["findings"] if not f["not_checked_recorded"])
            f["not_checked_recorded"] = True
        self.broken(m, "not checked")

    def test_broken_chain_with_a_final_fingerprint(self):
        self.broken(lambda d: d["custody"].update(final_fingerprint="a" * 64), "final fingerprint",
                    data=self.bad_data)

    def test_broken_chain_without_its_warning(self):
        def m(d):
            d["warnings"] = [w for w in d["warnings"] if w["kind"] != "custody_not_intact"]
            d["counts"]["warnings"] = len(d["warnings"])
        self.broken(m, "custody_not_intact", data=self.bad_data)

    def test_intact_chain_without_fingerprint(self):
        self.broken(lambda d: d["custody"].update(final_fingerprint=None), "final fingerprint")

    def test_changed_evidence_without_warning(self):
        def m(d):
            d["evidence"][0]["recheck"]["status"] = "changed"
        self.broken(m, "evidence_changed")

    def test_skipped_lines_without_warnings(self):
        def m(d):
            d["warnings"] = [w for w in d["warnings"] if w["kind"] != "findings_line_skipped"]
            d["counts"]["warnings"] = len(d["warnings"])
        self.broken(m, "findings_line_skipped", data=self.bad_data)

    def test_counts_do_not_match(self):
        self.broken(lambda d: d["counts"].update(findings=999), "count")

    def test_unconfirmed_authorization_without_warning(self):
        self.broken(lambda d: d["case"]["authorization"].update(confirmed=False), "authorization")


class DocumentRuleTests(Base):
    def without(self, data, pred):
        return [x for x in good_segments(data) if not pred(x)]

    def test_missing_not_checked_section(self):
        self.assert_problem(self.data, self.without(self.data, lambda x: x["section"] == "not_checked"),
                            "Not checked")

    def test_missing_limits_section(self):
        self.assert_problem(self.data, self.without(self.data, lambda x: x["section"] == "limits"), "Limits")

    def test_missing_warnings_section_even_without_warnings(self):
        self.assert_problem(self.data, self.without(self.data, lambda x: x["section"] == "warnings"), "Warnings")

    def test_one_not_checked_entry_left_out(self):
        first = self.data["not_checked"][0]["text"]
        self.assert_problem(self.data, self.without(self.data, lambda x: x["section"] == "not_checked"
                                                    and x["text"] == first), "not shown")

    def test_one_general_limit_left_out(self):
        first = self.data["general_limits"][0]
        self.assert_problem(self.data, self.without(self.data, lambda x: x["text"] == first), "not shown")

    def test_a_warning_hidden(self):
        hidden = self.bad_data["warnings"][0]["text"]
        self.assert_problem(self.bad_data, self.without(self.bad_data, lambda x: x["text"] == hidden), "hidden")

    def test_finding_without_confidence_shown(self):
        fid = self.data["findings"][0]["id"]
        self.assert_problem(self.data, self.without(self.data, lambda x: x["section"] == f"finding:{fid}"
                                                    and x.get("role") == "confidence"), "confidence")

    def test_finding_without_not_checked_shown(self):
        fid = self.data["findings"][0]["id"]
        self.assert_problem(self.data, self.without(self.data, lambda x: x["section"] == f"finding:{fid}"
                                                    and x.get("role") == "not_checked"), "not checked")

    def test_missing_confidence_must_say_not_recorded(self):
        f = next(f for f in self.data["findings"] if not f["confidence_recorded"])
        segs = good_segments(self.data)
        for x in segs:
            if x["section"] == f"finding:{f['id']}" and x.get("role") == "confidence":
                x["text"] = "Confidence: medium"
        self.assert_problem(self.data, segs, "not recorded")

    def test_empty_not_checked_must_say_not_recorded(self):
        f = next(f for f in self.data["findings"] if not f["not_checked_recorded"])
        segs = good_segments(self.data)
        for x in segs:
            if x["section"] == f"finding:{f['id']}" and x.get("role") == "not_checked":
                x["text"] = "Not checked: nothing"
        self.assert_problem(self.data, segs, "not recorded")

    def test_final_fingerprint_shown_for_a_broken_chain(self):
        segs = good_segments(self.bad_data) + [seg("custody", "tool", "Final fingerprint: " + "b" * 64,
                                                   "final_fingerprint")]
        self.assert_problem(self.bad_data, segs, "final fingerprint")

    def test_final_fingerprint_missing_for_an_intact_chain(self):
        self.assert_problem(self.data, self.without(self.data, lambda x: x.get("role") == "final_fingerprint"),
                            "final fingerprint")

    def test_tool_and_pack_versions_must_be_shown(self):
        self.assert_problem(self.data, self.without(self.data, lambda x: x.get("role") == "tool_version"),
                            "tool version")
        self.assert_problem(self.data, self.without(self.data, lambda x: x.get("role") == "pack_versions"),
                            "pack versions")

    def test_custody_result_must_be_shown(self):
        self.assert_problem(self.data, self.without(self.data, lambda x: x.get("role") == "custody_result"),
                            "custody")

    def test_none_found_needs_the_not_safe_sentence(self):
        d = copy.deepcopy(self.data)
        d["evidence"][0]["attention"] = [{"finding_id": "F0001", "level": "none found"}]
        segs = good_segments(d)
        for x in segs:
            if x.get("role") == "attention":
                x["text"] = "Attention: NONE FOUND"
        self.assert_problem(d, segs, "does not mean the file is safe")

    def test_unknown_origin(self):
        segs = good_segments(self.data) + [seg("header", "somebody", "text")]
        self.assert_problem(self.data, segs, "origin")


class WordRuleTests(Base):
    def with_tool_text(self, text, origin="tool"):
        return good_segments(self.data) + [seg("summary", origin, text)]

    def test_verdict_words_in_the_tool_text_are_refused(self):
        for text in ("The file is safe.", "This program is malicious.", "The disk is clean.", "Infected file.",
                     "This proves the attack.", "It was definitely the suspect.", "Confirmed malware.",
                     "The sample is harmless.", "Benign program.", "This is proof of guilt.", "Guaranteed result.",
                     "SAFE", "Proven by the scan."):
            with self.subTest(text=text):
                self.assert_problem(self.data, self.with_tool_text(text), "verdict or proof word")

    def test_approved_honest_phrases_pass(self):
        for text in ("No warning signs matched. This does not mean the file is safe.",
                     "Findings are indicators with a confidence level, not proof.",
                     "The custody log is tamper-evident, not tamper-proof."):
            with self.subTest(text=text):
                r = self.check(self.data, self.with_tool_text(text))
                self.assertTrue(r["ok"], r["problems"])

    def test_approved_phrase_does_not_hide_another_word(self):
        self.assert_problem(self.data, self.with_tool_text("This does not mean the file is safe, but it is malicious."),
                            "malicious")

    def test_words_inside_other_words_are_fine(self):
        r = self.check(self.data, self.with_tool_text("Safeguard, cleanup step, proofreading, unsafe-looking name."))
        self.assertTrue(r["ok"], r["problems"])

    def test_evidence_content_is_not_judged(self):
        r = self.check(self.data, self.with_tool_text("C:\\Users\\a\\safe_mode\\malicious.txt", origin="evidence"))
        self.assertTrue(r["ok"], r["problems"])
        self.assertEqual(r["notes"], [])

    def test_module_and_examiner_text_give_notes_not_problems(self):
        for origin in ("module", "examiner"):
            with self.subTest(origin=origin):
                r = self.check(self.data, self.with_tool_text("0 of 4,233 harmless Ubuntu files", origin=origin))
                self.assertTrue(r["ok"], r["problems"])
                self.assertEqual(len(r["notes"]), 1)
                self.assertIn("harmless", r["notes"][0]["text"])

    def test_real_rule_pack_text_only_gives_notes(self):
        d = self.data
        segs = good_segments(d) + [seg(f"finding:{f['id']}", "module", f["detail"]) for f in d["findings"]]
        r = self.check(d, segs)
        self.assertTrue(r["ok"], r["problems"])


if __name__ == "__main__":
    unittest.main()
