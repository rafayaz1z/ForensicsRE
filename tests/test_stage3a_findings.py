"""Stage 3 checkpoint 3a: findings notebook hardening.

Owner decisions (2026-12-12, docs/STAGE3_PLAN.md): fix the crash on a damaged findings line ("fail safely",
CLAUDE.md section 4 rule 7); corrections through ONE optional field `corrects`, backward compatible, with a test that
old findings files still read; filters and `finding show`; tags and event time in the CLI.

tests/data/findings_stage1_sample.jsonl was written by the OLD code (commit 127a7f4) before any 3a change: a real case
with two analyzed hand-built programs (ELF and PE) and one manual finding with Arabic, Chinese and a dash.
"""
import io
import json
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from forensicsre import cli  # noqa: E402
from forensicsre.core.case import Case  # noqa: E402
from forensicsre.core.findings import Finding, FindingStore  # noqa: E402

OLD_FILE = ROOT / "tests" / "data" / "findings_stage1_sample.jsonl"
GOOD = {"id": "F0001", "title": "A finding", "detail": "", "severity": "low", "source": "manual",
        "created": "2026-12-12T10:00:00+00:00", "evidence_id": None, "location": None, "event_time": None,
        "confidence": "medium", "tags": [], "not_checked": []}


def line(**changes):
    d = dict(GOOD, **changes)
    for k in [k for k, v in changes.items() if v is DROP]:
        del d[k]
    return json.dumps(d, ensure_ascii=False)


DROP = object()


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.path = self.tmp / "findings.jsonl"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, *lines, end="\n"):
        data = b""
        for i, ln in enumerate(lines):
            data += (ln if isinstance(ln, bytes) else ln.encode("utf-8"))
            if i < len(lines) - 1 or end:
                data += b"\n"
        self.path.write_bytes(data)
        return FindingStore(self.path)


class DamagedLineTests(Tmp):
    """A damaged line is reported with its line number and skipped. Never a crash, never a guess."""

    def check(self, bad, reason_part):
        store = self.write(line(id="F0001"), bad, line(id="F0003", title="Third"))
        findings, problems = store.read()
        self.assertEqual([f.id for f in findings], ["F0001", "F0003"])
        self.assertEqual(len(problems), 1, problems)
        self.assertEqual(problems[0]["line"], 2)
        self.assertIn(reason_part, problems[0]["reason"])
        self.assertEqual([f.id for f in store.all()], ["F0001", "F0003"])   # all() keeps working, skips the line

    def test_not_json(self):
        self.check("this is not json {", "not valid JSON")

    def test_json_but_not_an_object(self):
        self.check("[1, 2, 3]", "not a JSON object")

    def test_half_line_from_a_power_cut(self):
        self.check(line(id="F0002")[:40], "not valid JSON")

    def test_bad_utf8(self):
        self.check(b'{"id": "F0002", "title": "\xff\xfe"}', "not valid UTF-8")

    def test_missing_required_field(self):
        self.check(line(id="F0002", title=DROP), "missing field 'title'")

    def test_unknown_field(self):
        self.check(line(id="F0002", colour="red"), "unknown field 'colour'")

    def test_wrong_severity(self):
        self.check(line(id="F0002", severity="severe"), "severity")

    def test_wrong_confidence(self):
        self.check(line(id="F0002", confidence="sure"), "confidence")

    def test_wrong_type(self):
        self.check(line(id="F0002", tags="manual"), "'tags' must be a list of text")
        self.check(line(id="F0002", title=5), "'title' must be text")

    def test_bad_id(self):
        self.check(line(id="X2"), "id")

    def test_blank_lines_are_not_problems(self):
        store = self.write(line(id="F0001"), "", "   ", line(id="F0002"))
        findings, problems = store.read()
        self.assertEqual(([f.id for f in findings], problems), (["F0001", "F0002"], []))

    def test_missing_file_is_empty(self):
        self.assertEqual(FindingStore(self.tmp / "none.jsonl").read(), ([], []))

    def test_problem_does_not_echo_the_whole_line(self):
        store = self.write("x" * 5000)
        _, problems = store.read()
        self.assertLess(len(problems[0]["reason"]), 300)


class AddAfterDamageTests(Tmp):
    def test_next_id_never_repeats_an_id_on_a_damaged_line(self):
        store = self.write(line(id="F0001"), line(id="F0002", severity="severe"), line(id="F0003"))
        self.assertEqual(store.add("New").id, "F0004")

    def test_next_id_counts_unreadable_lines(self):
        store = self.write(line(id="F0001"), "garbage", "more garbage")
        self.assertEqual(store.add("New").id, "F0004")

    def test_append_after_a_half_last_line_starts_a_new_line(self):
        store = self.write(line(id="F0001"), line(id="F0002")[:30], end="")
        new = store.add("After the power cut")
        findings, problems = store.read()
        self.assertEqual([f.id for f in findings], ["F0001", new.id])
        self.assertEqual([p["line"] for p in problems], [2])
        self.assertEqual(new.id, "F0003")

    def test_add_never_rewrites_existing_bytes(self):
        store = self.write(line(id="F0001"), "garbage")
        before = self.path.read_bytes()
        store.add("New")
        self.assertTrue(self.path.read_bytes().startswith(before))


class CorrectionTests(Tmp):
    def test_correction_points_to_the_old_finding(self):
        store = FindingStore(self.path)
        old = store.add("Wrong title", severity="high", confidence="low")
        fix = store.add("Corrected: the right title", severity="low", corrects=old.id)
        self.assertEqual(fix.corrects, old.id)
        again = {f.id: f for f in store.all()}
        self.assertEqual(again[fix.id].corrects, old.id)
        self.assertIsNone(again[old.id].corrects)
        self.assertEqual([f.id for f in store.corrected_by(old.id)], [fix.id])

    def test_correction_must_point_to_an_existing_readable_finding(self):
        store = FindingStore(self.path)
        store.add("One")
        with self.assertRaises(ValueError):
            store.add("Fix", corrects="F0099")
        with self.assertRaises(ValueError):
            store.add("Fix", corrects="not an id")

    def test_the_old_finding_is_never_changed(self):
        store = FindingStore(self.path)
        store.add("One")
        before = self.path.read_bytes()
        store.add("Fix", corrects="F0001")
        self.assertTrue(self.path.read_bytes().startswith(before))

    def test_field_is_left_out_when_not_used(self):
        store = FindingStore(self.path)
        store.add("Plain")
        self.assertNotIn("corrects", json.loads(self.path.read_text(encoding="utf-8")))

    def test_corrects_must_be_text_or_absent_on_read(self):
        store = self.write(line(id="F0001"), line(id="F0002", corrects=7))
        _, problems = store.read()
        self.assertEqual([p["line"] for p in problems], [2])


class OldFileTests(unittest.TestCase):
    """Backward compatibility: a findings file written by the old code reads the same, and writes back byte-identical."""

    def test_old_file_reads_completely(self):
        findings, problems = FindingStore(OLD_FILE).read()
        self.assertEqual(problems, [])
        self.assertEqual(len(findings), 10)
        self.assertTrue(all(f.corrects is None for f in findings))

    def test_old_file_values_are_unchanged(self):
        raw = [json.loads(x) for x in OLD_FILE.read_text(encoding="utf-8").splitlines() if x.strip()]
        findings = FindingStore(OLD_FILE).all()
        self.assertEqual([f.to_dict() for f in findings], raw)

    def test_old_lines_write_back_byte_identical(self):
        old_lines = [x.rstrip("\r") for x in OLD_FILE.read_text(encoding="utf-8").splitlines() if x.strip()]
        new_lines = [json.dumps(f.to_dict(), ensure_ascii=False) for f in FindingStore(OLD_FILE).all()]
        self.assertEqual(new_lines, old_lines)

    def test_manual_finding_with_non_latin_text(self):
        f = FindingStore(OLD_FILE).get("F0010")
        self.assertIn("ملاحظة", f.title)
        self.assertEqual(f.event_time, "2026-12-01T10:00:00+00:00")


class FilterTests(Tmp):
    def setUp(self):
        super().setUp()
        s = FindingStore(self.path)
        s.add("a", severity="info", evidence_id="E001", tags=["summary"])
        s.add("b", severity="high", evidence_id="E001", tags=["capability", "T1059"], source="programs_malware")
        s.add("c", severity="medium", evidence_id="E002", tags=["capability"], source="programs_malware")
        self.store = s

    def ids(self, **kw):
        return [f.id for f in self.store.filter(**kw)]

    def test_filters(self):
        self.assertEqual(self.ids(), ["F0001", "F0002", "F0003"])
        self.assertEqual(self.ids(severity="high"), ["F0002"])
        self.assertEqual(self.ids(min_severity="medium"), ["F0002", "F0003"])
        self.assertEqual(self.ids(tag="capability"), ["F0002", "F0003"])
        self.assertEqual(self.ids(evidence_id="E001"), ["F0001", "F0002"])
        self.assertEqual(self.ids(source="programs_malware", evidence_id="E002"), ["F0003"])

    def test_bad_filter_values(self):
        with self.assertRaises(ValueError):
            self.store.filter(severity="severe")
        with self.assertRaises(ValueError):
            self.store.filter(min_severity="huge")

    def test_get(self):
        self.assertEqual(self.store.get("F0002").title, "b")
        self.assertIsNone(self.store.get("F0099"))


class AddValidationTests(Tmp):
    def test_event_time_must_be_iso_8601(self):
        s = FindingStore(self.path)
        self.assertEqual(s.add("x", event_time="2026-12-01T10:00:00+00:00").event_time, "2026-12-01T10:00:00+00:00")
        with self.assertRaises(ValueError):
            s.add("y", event_time="yesterday")

    def test_tags_and_not_checked_must_be_text(self):
        s = FindingStore(self.path)
        with self.assertRaises(ValueError):
            s.add("x", tags=[1])
        with self.assertRaises(ValueError):
            s.add("x", not_checked="one string")

    def test_finding_dataclass_keeps_old_positional_order(self):
        f = Finding("F0001", "t", "", "info", "manual", "2026-12-12T00:00:00+00:00")
        self.assertIsNone(f.corrects)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        Case.create(self.root, "C3A", "Examiner", "3a", True)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--root", str(self.root), *argv])
        return code, out.getvalue(), err.getvalue()

    def case(self):
        return Case(self.root, "C3A")

    def test_add_with_tags_event_time_and_correction(self):
        self.assertEqual(self.run_cli("finding", "add", "--case", "C3A", "--title", "First", "--severity", "high")[0], 0)
        code, out, _ = self.run_cli("finding", "add", "--case", "C3A", "--title", "Fixed", "--corrects", "F0001",
                                    "--tags", "manual", "usb", "--event-time", "2026-12-01T10:00:00+00:00")
        self.assertEqual(code, 0, out)
        f = self.case().findings.get("F0002")
        self.assertEqual((f.corrects, f.tags, f.event_time), ("F0001", ["manual", "usb"], "2026-12-01T10:00:00+00:00"))
        entry = self.case().custody.entries()[-1]
        self.assertEqual((entry["action"], entry["detail"]["corrects"]), ("finding_added", "F0001"))
        self.assertTrue(self.case().custody.verify()[0])

    def test_bad_values_give_a_clear_error_and_save_nothing(self):
        for extra in (["--event-time", "yesterday"], ["--corrects", "F0042"], ["--severity", "severe"]):
            code, _, err = self.run_cli("finding", "add", "--case", "C3A", "--title", "x", *extra)
            self.assertEqual(code, 1, extra)
            self.assertIn("Error:", err)
        self.assertEqual(self.case().findings.all(), [])

    def test_show(self):
        self.run_cli("finding", "add", "--case", "C3A", "--title", "First", "--not-checked", "did not run the file")
        self.run_cli("finding", "add", "--case", "C3A", "--title", "Fixed", "--corrects", "F0001")
        code, out, _ = self.run_cli("finding", "show", "--case", "C3A", "F0001")
        self.assertEqual(code, 0)
        self.assertIn("First", out)
        self.assertIn("did not run the file", out)
        self.assertIn("Corrected by: F0002", out)
        code, out, _ = self.run_cli("finding", "show", "--case", "C3A", "F0002")
        self.assertIn("Corrects:     F0001", out)
        code, _, err = self.run_cli("finding", "show", "--case", "C3A", "F0009")
        self.assertEqual(code, 1)
        self.assertIn("F0009", err)

    def test_list_filters_and_marks_corrections(self):
        self.run_cli("finding", "add", "--case", "C3A", "--title", "Low one", "--severity", "low")
        self.run_cli("finding", "add", "--case", "C3A", "--title", "High one", "--severity", "high", "--tags", "x")
        self.run_cli("finding", "add", "--case", "C3A", "--title", "Fix", "--corrects", "F0001")
        _, out, _ = self.run_cli("finding", "list", "--case", "C3A", "--min-severity", "medium")
        self.assertIn("High one", out)
        self.assertNotIn("Low one", out)
        _, out, _ = self.run_cli("finding", "list", "--case", "C3A")
        self.assertIn("corrected by F0003", out)
        _, out, _ = self.run_cli("finding", "list", "--case", "C3A", "--tag", "x")
        self.assertEqual([ln.split()[0] for ln in out.strip().splitlines()], ["F0002"])

    def test_list_and_show_survive_a_damaged_line(self):
        self.run_cli("finding", "add", "--case", "C3A", "--title", "Good")
        with open(self.case().findings.path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write('{"id": "F0002", "title": \n')
        code, out, err = self.run_cli("finding", "list", "--case", "C3A")
        self.assertEqual(code, 0)
        self.assertIn("Good", out)
        self.assertIn("could not read line 2", err)
        code, out, _ = self.run_cli("finding", "add", "--case", "C3A", "--title", "Next")
        self.assertEqual(code, 0)
        self.assertIn("F0003", out)


if __name__ == "__main__":
    unittest.main()
