"""Stage 3 checkpoint 3b: report data (docs/STAGE3_PLAN.md).

The report data is ONE dictionary with everything a report will show, built only by READING the case. It never writes
a file, never adds a custody entry, never calls EvidenceStore.verify() (that one logs), never crashes on damaged files
(problems become warnings) and never shows a final custody fingerprint for a broken chain.

The module is imported inside each test so every test fails on its own while the module does not exist.
"""
import importlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from forensicsre.core import packs  # noqa: E402
from forensicsre.core.evidence import EvidenceStore  # noqa: E402

NOW = "2026-12-12T12:00:00+00:00"


def build(case, **kw):
    model = importlib.import_module("forensicsre.report.model")
    return model.build_report_data(case, now=NOW, **kw)


def kinds(data):
    return [w["kind"] for w in data["warnings"]]


class Base(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)


class EmptyCaseTests(Base):
    def test_empty_case(self):
        case = cases.new_case(self.base)
        d = build(case)
        self.assertEqual(d["format"], "forensicsre-report-data/1")
        self.assertEqual(d["generated"]["time"], NOW)
        self.assertEqual(d["generated"]["tool"]["name"], "ForensicsRE")
        self.assertEqual(d["generated"]["packs"], packs.snapshot(cases.ROOT))
        self.assertEqual(d["case"]["id"], "T3B")
        self.assertEqual(d["case"]["examiner"], "Test Examiner")
        self.assertTrue(d["case"]["authorization"]["confirmed"])
        self.assertIn("authorized", d["case"]["authorization"]["statement"])
        self.assertEqual((d["evidence"], d["findings"], d["work_files"], d["not_checked"]), ([], [], [], []))
        self.assertTrue(d["custody"]["intact"])
        self.assertEqual(d["custody"]["message"], "chain intact")
        self.assertEqual(d["custody"]["lines"], 2)
        self.assertEqual(d["custody"]["final_fingerprint"], case.custody.last_hash())
        self.assertEqual(d["warnings"], [])
        self.assertTrue(d["general_limits"])
        self.assertEqual(d["counts"]["findings"], 0)
        self.assertEqual(d["counts"]["by_severity"], {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})

    def test_result_is_plain_json(self):
        d = build(cases.new_case(self.base))
        self.assertEqual(json.loads(json.dumps(d)), d)


class AnalyzedCaseTests(Base):
    def setUp(self):
        super().setUp()
        self.case = cases.analyzed_case(self.base)
        self.d = build(self.case)

    def test_no_warnings_on_a_clean_case(self):
        self.assertEqual(self.d["warnings"], [], self.d["warnings"])

    def test_evidence_rechecked_read_only(self):
        (ev,) = self.d["evidence"]
        self.assertEqual(ev["id"], "E001")
        self.assertEqual(ev["recheck"]["status"], "unchanged")
        self.assertEqual(ev["recheck"]["sha256_now"], ev["sha256"])

    def test_attention_from_the_summary_finding(self):
        (ev,) = self.d["evidence"]
        self.assertEqual(len(ev["attention"]), 1)
        self.assertIn(ev["attention"][0]["level"], ("high", "medium", "low", "none found"))

    def test_every_readable_finding_is_present_once(self):
        ids = [f["id"] for f in self.d["findings"]]
        self.assertEqual(sorted(ids), sorted(f.id for f in self.case.findings.all()))
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(self.d["counts"]["findings"], len(ids))
        self.assertEqual(sum(self.d["counts"]["by_severity"].values()), len(ids))

    def test_findings_order_most_severe_first_within_evidence(self):
        order = ("critical", "high", "medium", "low", "info")
        ranks = [order.index(f["severity"]) for f in self.d["findings"] if f["evidence_id"] == "E001"]
        self.assertEqual(ranks, sorted(ranks))
        self.assertEqual(self.d["findings_by_evidence"]["E001"], [f["id"] for f in self.d["findings"]])

    def test_confidence_and_not_checked_are_never_invented(self):
        by_id = {f["id"]: f for f in self.d["findings"]}
        manual = next(f for f in by_id.values() if f["title"].startswith("Manual note"))
        self.assertIsNone(manual["confidence"])
        self.assertFalse(manual["confidence_recorded"])
        self.assertEqual(manual["not_checked"], [])
        self.assertFalse(manual["not_checked_recorded"])
        fix = next(f for f in by_id.values() if f["title"].startswith("Correction"))
        self.assertTrue(fix["confidence_recorded"])
        self.assertTrue(fix["not_checked_recorded"])

    def test_corrections_both_ways(self):
        by_id = {f["id"]: f for f in self.d["findings"]}
        manual = next(f for f in by_id.values() if f["title"].startswith("Manual note"))
        fix = next(f for f in by_id.values() if f["title"].startswith("Correction"))
        self.assertEqual(fix["corrects"], manual["id"])
        self.assertEqual(manual["corrected_by"], [fix["id"]])
        self.assertIsNone(manual["corrects"])

    def test_case_wide_not_checked_lists_every_entry_once_with_sources(self):
        texts = [n["text"] for n in self.d["not_checked"]]
        self.assertEqual(len(texts), len(set(texts)))
        index = {n["text"]: n["finding_ids"] for n in self.d["not_checked"]}
        for f in self.d["findings"]:
            for t in f["not_checked"]:
                self.assertIn(f["id"], index[t])

    def test_work_files_match_their_custody_fingerprints(self):
        names = sorted(w["name"] for w in self.d["work_files"])
        self.assertEqual(names, ["E001-programs_malware-001-indicators.json", "E001-programs_malware-001-strings.json",
                                 "E001-programs_malware-001.json"])
        self.assertTrue(all(w["status"] == "matches" for w in self.d["work_files"]), self.d["work_files"])

    def test_custody_result_and_pack_versions_used(self):
        c = self.d["custody"]
        self.assertTrue(c["intact"])
        self.assertEqual(c["final_fingerprint"], self.case.custody.last_hash())
        self.assertEqual(c["damaged_lines"], [])
        used = [u["packs"] for u in c["pack_versions_used"]]
        self.assertIn(packs.snapshot(cases.ROOT), used)

    def test_same_input_same_output(self):
        self.assertEqual(build(self.case), self.d)


class ReadOnlyTests(Base):
    def test_nothing_in_the_case_or_evidence_is_written(self):
        case = cases.analyzed_case(self.base)
        cases.damage_findings_line(case)
        before = cases.snapshot_tree(self.base)
        lines_before = len(case.custody.lines())
        build(case)
        self.assertEqual(cases.snapshot_tree(self.base), before)
        self.assertEqual(len(case.custody.lines()), lines_before)

    def test_evidence_verify_that_logs_is_never_called(self):
        case = cases.analyzed_case(self.base)
        with mock.patch.object(EvidenceStore, "verify", side_effect=AssertionError("must not be called")):
            build(case)


class WarningTests(Base):
    def test_damaged_findings_line_is_a_warning_not_a_crash(self):
        case = cases.analyzed_case(self.base)
        n = cases.damage_findings_line(case)
        d = build(case)
        w = [x for x in d["warnings"] if x["kind"] == "findings_line_skipped"]
        self.assertEqual(len(w), 1)
        self.assertIn(f"line {n}", w[0]["text"])
        self.assertEqual(d["counts"]["findings_lines_skipped"], 1)
        self.assertEqual(len(d["findings"]), len(case.findings.all()))

    def test_broken_custody_chain(self):
        case = cases.analyzed_case(self.base)
        cases.break_custody_line(case, 3, action="something else")
        d = build(case)
        self.assertFalse(d["custody"]["intact"])
        self.assertTrue(d["custody"]["message"].startswith("at line 3:"), d["custody"]["message"])
        self.assertIsNone(d["custody"]["final_fingerprint"])
        self.assertIn("custody_not_intact", kinds(d))
        self.assertIn("line 3", next(w["text"] for w in d["warnings"] if w["kind"] == "custody_not_intact"))

    def test_half_custody_line(self):
        case = cases.analyzed_case(self.base)
        with open(case.custody.path, "ab") as fh:
            fh.write(b'{"seq": 99, "ti')
        d = build(case)
        self.assertFalse(d["custody"]["intact"])
        self.assertIsNone(d["custody"]["final_fingerprint"])
        self.assertEqual(len(d["custody"]["damaged_lines"]), 1)
        self.assertIn("custody_not_intact", kinds(d))

    def test_changed_and_missing_evidence(self):
        case = cases.analyzed_case(self.base)
        path = Path(case.evidence.all()[0]["path"])
        path.write_bytes(path.read_bytes() + b"x")
        d = build(case)
        self.assertEqual(d["evidence"][0]["recheck"]["status"], "changed")
        self.assertIn("evidence_changed", kinds(d))
        path.unlink()
        d = build(case)
        self.assertEqual(d["evidence"][0]["recheck"]["status"], "could_not_read")
        self.assertIn("evidence_unreadable", kinds(d))

    def test_evidence_not_rechecked_is_said(self):
        case = cases.analyzed_case(self.base)
        d = build(case, recheck_evidence=False)
        self.assertEqual(d["evidence"][0]["recheck"]["status"], "not_rechecked")
        self.assertIn("evidence_not_rechecked", kinds(d))

    def test_changed_and_missing_work_files(self):
        case = cases.analyzed_case(self.base)
        work = case.dir / "work"
        (work / "E001-programs_malware-001-strings.json").write_text("[]", encoding="utf-8")
        (work / "E001-programs_malware-001-indicators.json").unlink()
        d = build(case)
        status = {w["name"]: w["status"] for w in d["work_files"]}
        self.assertEqual(status["E001-programs_malware-001-strings.json"], "changed")
        self.assertEqual(status["E001-programs_malware-001-indicators.json"], "missing")
        self.assertEqual(kinds(d).count("work_file_changed"), 1)
        self.assertEqual(kinds(d).count("work_file_missing"), 1)

    def test_unsafe_work_file_name_is_not_followed(self):
        case = cases.new_case(self.base)
        outside = self.base / "outside.json"
        outside.write_text("{}", encoding="utf-8")
        case.custody.record("analysis_finished", {"evidence_id": "E001",
                                                  "outputs": {"../../outside.json": {"sha256": "0" * 64}}})
        d = build(case)
        self.assertEqual(d["work_files"][0]["status"], "unsafe_name")
        self.assertIsNone(d["work_files"][0]["sha256_now"])
        self.assertIn("work_file_unsafe_name", kinds(d))

    def test_correction_target_missing_and_unknown_evidence(self):
        case = cases.new_case(self.base)
        line = {"id": "F0001", "title": "Fix", "detail": "", "severity": "low", "source": "manual",
                "created": cases.FIXED, "evidence_id": "E099", "location": None, "event_time": None,
                "confidence": None, "tags": [], "not_checked": [], "corrects": "F0042"}
        case.findings.path.write_text(json.dumps(line) + "\n", encoding="utf-8")
        d = build(case)
        self.assertIn("correction_target_missing", kinds(d))
        self.assertIn("finding_unknown_evidence", kinds(d))

    def test_evidence_register_unreadable(self):
        case = cases.new_case(self.base)
        (case.dir / "evidence.json").write_text("{ not json", encoding="utf-8")
        d = build(case)
        self.assertEqual(d["evidence"], [])
        self.assertIn("evidence_register_unreadable", kinds(d))

    def test_installed_rule_pack_differs_from_the_one_used(self):
        case = cases.analyzed_case(self.base)
        real = packs.snapshot(cases.ROOT)
        changed = dict(real, **{"capabilities-core": "9.9.9"})
        with mock.patch("forensicsre.core.packs.snapshot", return_value=changed):
            d = build(case)
        self.assertIn("pack_version_differs", kinds(d))
        self.assertEqual(d["generated"]["packs"], changed)

    def test_all_problems_together_never_crash(self):
        case = cases.analyzed_case(self.base)
        cases.damage_findings_line(case, b"\xff\xfe not utf-8")
        cases.break_custody_line(case, 2, actor="someone else")
        Path(case.evidence.all()[0]["path"]).unlink()
        d = build(case)
        self.assertTrue({"findings_line_skipped", "custody_not_intact", "evidence_unreadable"} <= set(kinds(d)))
        self.assertEqual(d["counts"]["warnings"], len(d["warnings"]))


if __name__ == "__main__":
    unittest.main()
