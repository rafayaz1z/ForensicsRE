"""re-20 (gap G9): files over the memory limit are looked at through a read-only memory map. The limit is lowered here, so the test file stays small;
lab/bigfile_make.py and lab/bigfile_time.py did it with real sizes (docs/oracle/big-files-2-2026-12-19.txt)."""
import base64
import hashlib
import importlib.util
import io
import random
from collections import Counter
import re
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import builders  # noqa: E402
import cases  # noqa: E402

from forensicsre.engines.binary import entropy, strings  # noqa: E402
from forensicsre.engines.rules import engine  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("pm_big", ROOT / "addons" / "programs_malware" / "analyze.py")
addon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(addon)


class BigFileTests(unittest.TestCase):
    def analyze(self, data, limit):
        with tempfile.TemporaryDirectory() as box:
            path = Path(box) / "big.bin"
            path.write_bytes(data)
            case = cases.new_case(Path(box) / "case", "BIG")
            item = case.evidence.add(path)
            with mock.patch.object(addon, "MAX_FILE", limit):
                result = addon.run(case, item["id"], root=ROOT)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), hashlib.sha256(data).hexdigest())
            found = [f for f in case.findings.all()]
            path.unlink()                                          # nothing holds the file open any more
            return result, found

    def test_same_main_results_through_the_map(self):
        program = builders.build_pe()
        data = program + bytes(50000) + b"http://late.example.com/x" + bytes(100)
        small, all_steps = self.analyze(data, 1 << 24)
        big, main_steps = self.analyze(data, 1 << 14)
        self.assertEqual((big["file_type"], big["attention"]), (small["file_type"], small["attention"]))
        get = lambda fs: next(f for f in fs if "summary" in f.tags)  # noqa: E731
        self.assertEqual(get(main_steps).title, get(all_steps).title)
        self.assertTrue(any("for a file this large" in n for n in get(main_steps).not_checked))
        self.assertFalse(any("for a file this large" in n for n in get(all_steps).not_checked))
        self.assertTrue(any("late.example.com" in f.detail for f in main_steps))

    def test_deep_steps_give_the_same_findings(self):
        """re-33: hidden texts, obfuscation, lookups, resources, files inside, UPX, documents: the same through the map as from the bytes."""
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("a.exe", builders.build_pe())
        hidden = base64.b64encode(b"powershell -nop -w hidden http://late.example.com/stage")
        files = {"zip": archive.getvalue() + bytes(9000), "hidden": builders.build_pe() + bytes(5000) + hidden + bytes(9000),
                 "xor": builders.build_pe() + bytes(x ^ 0x5A for x in b"  cmd.exe /c start http://xor.example.com/a  ") + bytes(9000)}
        for name in ("signed/signed-pages.exe", "packed/rar4.rar", "flow/shapes64-stripped"):
            files[name] = (ROOT / "tests" / "data" / name).read_bytes()
        for name, data in files.items():
            with self.subTest(name):
                both = []
                for limit in (1 << 24, 1024):
                    _, found = self.analyze(data, limit)
                    both.append([(f.title, f.severity, None if "summary" in f.tags else re.sub(r"\S*tmp\S*", "", f.detail)) for f in found])
                self.assertEqual(*both)
        self.assertTrue(any("late.example.com" in f.detail for f in self.analyze(files["hidden"], 1024)[1] if "summary" not in f.tags))

    def test_other_files(self):
        for data in (b"just text " * 5000, b"PK\3\4" + bytes(40000), b"\x7fELF" + bytes(40000)):
            result, found = self.analyze(data, 1 << 14)
            self.assertTrue(found)

    def test_very_large_files(self):
        """rx-11: no upper limit any more. rx-30: above MAX_ALL the middle is searched too (it was left out); only the randomness
        is measured on samples, and the summary says so."""
        data = builders.build_pe() + bytes(20000) + b"http://middle.example.com/x" + bytes(20000) + b"http://late.example.com/x" + bytes(100)
        with mock.patch.object(addon, "MAX_ALL", 1 << 14):
            result, found = self.analyze(data, 1 << 13)
        self.assertEqual(result["file_type"], "pe")
        notes = " ".join(next(f for f in found if "summary" in f.tags).not_checked)
        self.assertNotIn("texts and rules between byte", notes)
        self.assertIn("samples spread over the whole file", notes)
        shown = " ".join(f.detail for f in found)
        self.assertIn("late.example.com", shown)
        self.assertIn("middle.example.com", shown)

    def test_skipped_middle(self):
        rng = random.Random(11)
        for _ in range(40):
            data = bytes(rng.choice(b"abc \0") for _ in range(3000)) + b"http://one.example.com/a\0" + bytes(500)
            a, b = sorted(rng.randrange(len(data)) for _ in range(2))
            got = {(s["offset"], s["text"]) for s in strings.extract(data, skip=(a, b))["strings"]}
            want = {(s["offset"], s["text"]) for s in strings.extract(data[:a])["strings"]} | {(s["offset"] + b, s["text"]) for s in strings.extract(data[b:])["strings"]}
            self.assertEqual({x for x in got if x[1].isascii()}, want)
        early = b"abcdefgh\0" * 30
        data = early + b"http://in.example.com/\0" * 3 + b"\0" * 99 + b"http://end.example.com/\0"
        late = strings.extract(data, max_strings=5, skip=(len(early), len(early) + 80))
        self.assertEqual([s["text"] for s in late["strings"][5:]], ["http://end.example.com/"])

    def test_rules_leave_the_middle_out(self):
        rules = engine.compile_rules([{"id": "t.word", "title": "word", "severity": "info", "scope": ["any"], "description": "d", "strings": {"$a": {"text": "needle-word"}}, "condition": "$a"}])
        data = bytearray(6 << 10)
        with mock.patch.object(engine, "PART", 1024), mock.patch.object(engine, "OVERLAP", 16):
            for at, hit in ((100, True), (2500, False), (5500, True)):
                one = bytearray(data)
                one[at:at + 11] = b"needle-word"
                self.assertEqual(bool(rules.match(bytes(one), skip=(1024, 5120))["matches"]), hit, at)

    def test_parts_of_one_repeated_byte_give_the_same_matches(self):
        """rx-30: matches in parts that are one byte value repeated are taken over from the first such part; the result must be
        the same as when every part is searched (TAKE_OVER off). (Searched in one piece, a pattern of a repeated run such as
        \\x00{40} is counted from another starting point in each part: that was so before rx-30 too, G9.)"""
        rules = engine.compile_rules([
            {"id": "t.zeros", "title": "zeros", "severity": "info", "scope": ["any"], "description": "d", "strings": {"$a": {"hex": "00 00 00 00 41"}}, "condition": "#a > 1"},
            {"id": "t.run", "title": "run", "severity": "info", "scope": ["any"], "description": "d", "strings": {"$a": {"regex": "\\x00{40}"}}, "condition": "#a > 3"},
            {"id": "t.word", "title": "word", "severity": "info", "scope": ["any"], "description": "d", "strings": {"$a": {"text": "Needle", "nocase": True}}, "condition": "$a"},
            {"id": "t.ff", "title": "ff", "severity": "info", "scope": ["any"], "description": "d", "strings": {"$a": {"hex": "ff ff ff ff"}}, "condition": "#a > 2"}])
        rng, seen = random.Random(30), set()
        for _ in range(30):
            data = bytearray()
            while len(data) < 12 << 10:
                data += rng.choice([bytes(rng.randrange(500, 3000)), b"\xff" * rng.randrange(100, 2000), b"A", b"needle", rng.randbytes(rng.randrange(10, 300))])
            with mock.patch.object(engine, "PART", 1024), mock.patch.object(engine, "OVERLAP", 64):
                parted = rules.match(bytes(data))
                with mock.patch.object(engine, "TAKE_OVER", False):
                    whole = rules.match(bytes(data))
            self.assertEqual(sorted(m["id"] for m in parted["matches"]), sorted(m["id"] for m in whole["matches"]))
            self.assertEqual([m["matched_strings"] for m in parted["matches"]], [m["matched_strings"] for m in whole["matches"]])
            seen.update(m["id"] for m in whole["matches"])
        self.assertEqual(seen, {"t.zeros", "t.run", "t.word", "t.ff"})

    def test_blocks_of_one_byte_value_are_counted_quickly_and_right(self):
        for block in (bytes(5000), b"\xab" * 77, b"", b"a", b"ab" * 9, random.Random(3).randbytes(999)):
            self.assertEqual(entropy.block_counts(block), Counter(block))
        data = bytes(3 << 20) + random.Random(4).randbytes(1 << 20) + b"\x90" * (2 << 20) + b"xyz"
        self.assertEqual(entropy.ByteCounts(data).entropy(0, len(data)), entropy.shannon(data))

    def test_samples_of_the_randomness(self):
        data = random.Random(1).randbytes(4096) * 64
        with mock.patch.object(entropy, "SAMPLE_OVER", 1 << 16), mock.patch.object(entropy, "BLOCK", 4096), mock.patch.object(entropy, "SAMPLES", 8):
            counts = entropy.ByteCounts(data)
            self.assertAlmostEqual(counts.entropy(0, len(data)), entropy.shannon(data), 3)
            self.assertEqual(len(counts.blocks), 8)


if __name__ == "__main__":
    unittest.main()
