"""Stage 3 checkpoint 3a2: gap G24, the custody log on a damaged line.

Owner decision (2026-12-12): `custody verify` reports "FAILED at line N" with the reason for a damaged line (bad JSON,
bad UTF-8, half line, missing field, wrong chain hash). It never crashes, never skips or repairs the line, never changes
the file, and never reports the chain as intact when any line is damaged. An append after a half line starts on a fresh
line.

tests/data/custody_stage1_sample.jsonl was written by the OLD custody code (commit aa364f5) before any 3a2 change: a real
case (created, authorization, evidence added, analysis started and finished, a manual finding, evidence re-check).
"""
import hashlib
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
from forensicsre.core.custody import CustodyLog  # noqa: E402

OLD_LOG = ROOT / "tests" / "data" / "custody_stage1_sample.jsonl"
OLD_LAST = (ROOT / "tests" / "data" / "custody_stage1_sample.last_hash.txt").read_text(encoding="utf-8").strip()


def state(path: Path):
    st = path.stat()
    return hashlib.sha256(path.read_bytes()).hexdigest(), st.st_size, st.st_mtime_ns


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.path = self.tmp / "custody.jsonl"
        log = CustodyLog(self.path, "tester")
        for action in ("one", "two", "three"):
            log.record(action, {"n": action})
        self.lines = self.path.read_bytes().split(b"\n")[:-1]      # 3 complete lines

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def put(self, lines, end=b"\n"):
        self.path.write_bytes(b"\n".join(lines) + end)
        return CustodyLog(self.path, "tester")

    def edit(self, index, **changes):
        d = json.loads(self.lines[index])
        for k, v in changes.items():
            if v is DROP:
                del d[k]
            else:
                d[k] = v
        return json.dumps(d, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def assert_failed(self, log, line, *reason_parts):
        before = state(self.path)
        ok, message, _count = log.verify()
        self.assertFalse(ok, message)
        self.assertTrue(message.startswith(f"at line {line}:"), message)
        for part in reason_parts:
            self.assertIn(part, message)
        log.entries()                   # reading never crashes
        log.last_hash()
        log.lines()
        self.assertEqual(state(self.path), before, "reading or verifying changed the file")
        return message


DROP = object()


class DamagedLineTests(Base):
    def test_intact_log_is_still_intact(self):
        log = CustodyLog(self.path, "tester")
        self.assertEqual(log.verify(), (True, "chain intact", 3))

    def test_bad_json(self):
        self.assert_failed(self.put([self.lines[0], b"this is not json {", self.lines[2]]), 2, "not valid JSON")

    def test_bad_utf8(self):
        self.assert_failed(self.put([self.lines[0], b'{"seq": 2, "action": "\xff\xfe"}', self.lines[2]]), 2, "UTF-8")

    def test_half_line_at_the_end(self):
        self.assert_failed(self.put([self.lines[0], self.lines[1], self.lines[2][:50]], end=b""), 3, "half line")

    def test_complete_entry_without_line_ending_is_not_intact(self):
        self.assert_failed(self.put(self.lines, end=b""), 3, "line break")

    def test_half_line_in_the_middle(self):
        self.assert_failed(self.put([self.lines[0], self.lines[1][:50], self.lines[2]]), 2, "not valid JSON")

    def test_missing_field(self):
        for name in ("prev_hash", "entry_hash", "seq", "action"):
            with self.subTest(field=name):
                self.assert_failed(self.put([self.lines[0], self.edit(1, **{name: DROP}), self.lines[2]]),
                                   2, f"missing field '{name}'")

    def test_wrong_chain_hash(self):
        self.assert_failed(self.put([self.lines[0], self.edit(1, prev_hash="a" * 64), self.lines[2]]),
                           2, "link to the previous entry is broken")

    def test_changed_content(self):
        self.assert_failed(self.put([self.lines[0], self.edit(1, action="something else"), self.lines[2]]),
                           2, "content was changed")

    def test_not_an_object(self):
        self.assert_failed(self.put([self.lines[0], b"[1, 2]", self.lines[2]]), 2, "not a JSON object")

    def test_empty_line_is_damage_not_skipped(self):
        self.assert_failed(self.put([self.lines[0], b"", self.lines[1], self.lines[2]]), 2, "empty line")

    def test_reordered_and_deleted_lines(self):
        self.assert_failed(self.put([self.lines[0], self.lines[2], self.lines[1]]), 2, "sequence number")
        self.assert_failed(self.put([self.lines[0], self.lines[2]]), 2, "sequence number")

    def test_damage_after_a_long_good_chain_is_found(self):
        log = CustodyLog(self.path, "tester")
        for i in range(20):
            log.record("more", {"i": i})
        good = self.path.read_bytes()
        self.path.write_bytes(good + b'{"seq": 24, "time"')
        self.assert_failed(CustodyLog(self.path, "tester"), 24, "half line")

    def test_first_damaged_line_is_reported(self):
        self.assert_failed(self.put([self.lines[0], b"garbage", b"more garbage"]), 2)

    def test_lines_shows_every_line_in_place(self):
        log = self.put([self.lines[0], b"garbage", self.lines[2]])
        rows = log.lines()
        self.assertEqual([r["line"] for r in rows], [1, 2, 3])
        self.assertIsNone(rows[1]["entry"])
        self.assertIn("not valid JSON", rows[1]["reason"])
        self.assertEqual(rows[2]["entry"]["action"], "three")


class AppendTests(Base):
    def test_append_after_a_half_line_starts_a_fresh_line(self):
        self.put([self.lines[0], self.lines[1], self.lines[2][:50]], end=b"")
        before = self.path.read_bytes()
        log = CustodyLog(self.path, "tester")
        new = log.record("after the power cut")
        after = self.path.read_bytes()
        self.assertTrue(after.startswith(before), "the damaged line was changed or repaired")
        self.assertEqual(after.split(b"\n")[3], json.dumps(new, sort_keys=True, separators=(",", ":"),
                                                            ensure_ascii=False).encode("utf-8"))
        self.assertEqual(log.entries()[-1]["action"], "after the power cut")
        ok, message, _ = log.verify()
        self.assertFalse(ok)
        self.assertTrue(message.startswith("at line 3:"), message)   # the half line still fails the chain

    def test_append_after_a_damaged_middle_line_does_not_crash(self):
        log = self.put([self.lines[0], b"garbage", self.lines[2]])
        new = log.record("next")
        self.assertEqual(new["seq"], 4)
        self.assertFalse(log.verify()[0])

    def test_normal_append_unchanged(self):
        log = CustodyLog(self.path, "tester")
        new = log.record("four")
        self.assertEqual(new["seq"], 4)
        self.assertEqual(new["prev_hash"], json.loads(self.lines[2])["entry_hash"])
        self.assertEqual(log.verify(), (True, "chain intact", 4))


class OldLogTests(unittest.TestCase):
    """The old-format log reads and verifies as intact, and nothing is written."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.copy = self.tmp / "custody.jsonl"
        shutil.copy2(OLD_LOG, self.copy)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_old_log_verifies_as_intact_and_nothing_is_written(self):
        before = state(self.copy)
        log = CustodyLog(self.copy, "someone else")
        self.assertEqual(log.verify(), (True, "chain intact", 7))
        self.assertEqual(log.last_hash(), OLD_LAST)
        self.assertEqual([e["action"] for e in log.entries()],
                         ["case_created", "authorization_confirmed", "evidence_added", "analysis_started",
                          "analysis_finished", "finding_added", "evidence_verified"])
        self.assertEqual(all(r["reason"] is None for r in log.lines()), True)
        self.assertEqual(state(self.copy), before)

    def test_old_log_in_place_is_not_written(self):
        before = state(OLD_LOG)
        CustodyLog(OLD_LOG, "x").verify()
        self.assertEqual(state(OLD_LOG), before)

    def test_old_log_entries_equal_the_raw_lines(self):
        raw = [json.loads(x) for x in OLD_LOG.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(CustodyLog(self.copy, "x").entries(), raw)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.case = Case.create(self.root, "C3A2", "Examiner", "3a2", True)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--root", str(self.root), *argv])
        return code, out.getvalue(), err.getvalue()

    def test_verify_intact(self):
        code, out, _ = self.run_cli("custody", "verify", "--case", "C3A2")
        self.assertEqual(code, 0)
        self.assertIn("OK: chain intact (2 entries)", out)

    def test_verify_and_show_on_a_half_line(self):
        path = self.case.custody.path
        with open(path, "ab") as fh:
            fh.write(b'{"seq": 3, "ti')
        before = state(path)
        code, out, err = self.run_cli("custody", "verify", "--case", "C3A2")
        self.assertEqual(code, 2, out + err)
        self.assertIn("FAILED at line 3:", out)
        self.assertIn("half line", out)
        self.assertNotIn("chain intact", out)
        self.assertNotIn("OK:", out)
        self.assertIn("NOT intact", out)
        code, out, err = self.run_cli("custody", "show", "--case", "C3A2")
        self.assertEqual(code, 0, err)
        self.assertIn("case_created", out)
        self.assertIn("line 3: could not read", out)
        self.assertEqual(state(path), before)


if __name__ == "__main__":
    unittest.main()
