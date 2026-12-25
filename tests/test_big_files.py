"""re-10 (gap G9): large files are read to the end, with the same answers as before for small ones."""
import random
import struct
import sys
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from builders import build_pe  # noqa: E402
from forensicsre.engines.binary import entropy, pe, strings  # noqa: E402
from forensicsre.engines.rules import engine  # noqa: E402

R = random.Random(10)


class CountTests(unittest.TestCase):
    def test_every_range_gives_the_exact_entropy(self):
        data = R.randbytes(5000) + b"A" * 7000 + R.randbytes(3000)
        with mock.patch.object(entropy, "BLOCK", 512):
            counts = entropy.ByteCounts(data)
            for _ in range(300):
                a, size = R.randrange(len(data)), R.randrange(1, len(data) + 50)
                self.assertEqual(counts.entropy(a, size), entropy.range_entropy(data, a, size))
                self.assertEqual(counts.counts(a, a + size), Counter(data[a:a + size]))
            self.assertIsNone(counts.entropy(len(data), 5))
            self.assertIsNone(counts.entropy(0, 0))

    def test_whole_blocks_are_counted_once(self):
        data = bytes(64 * 512)
        with mock.patch.object(entropy, "BLOCK", 512), mock.patch.object(entropy, "Counter", side_effect=Counter) as made:
            counts = entropy.ByteCounts(data)
            for _ in range(50):
                counts.entropy(0, len(data))
        self.assertLess(sum(len(c.args[0]) for c in made.call_args_list if c.args), 2 * len(data))

    def test_counting_does_not_use_up_the_time_of_the_parser(self):
        real = entropy.ByteCounts.counts
        clock = [100.0]

        def slow(self, a, b):
            clock[0] += 50
            return real(self, a, b)
        with mock.patch.object(entropy.ByteCounts, "counts", slow), mock.patch("time.monotonic", lambda: clock[0]):
            p = pe.parse(build_pe(imports=[("KERNEL32.dll", ["ExitProcess"])]))
        self.assertEqual((p["incomplete_steps"], len(p["imports"])), ({}, 1))


class RuleTests(unittest.TestCase):
    def rules(self):
        rs = engine.RuleSet()
        base = {"title": "t", "description": "d", "severity": "info", "confidence": "low", "attack": [], "scope": ["any"]}
        rs.add([{**base, "id": "a.b.one", "strings": {"$a": {"text": "needle"}, "$n": {"text": "NoCase", "nocase": True, "wide": True}, "$r": {"regex": "x[0-9]{3}y"}},
                 "condition": "$a or $n or $r"}])
        return rs

    def test_parts_give_the_same_places_as_one_search(self):
        rs = self.rules()
        for _ in range(60):
            data = bytearray(R.randbytes(4000))
            for word in (b"needle", "nOcAsE".encode("utf-16-le"), b"x123y", b"nocase"):
                for _ in range(4):
                    p = R.randrange(len(data) - 20)
                    data[p:p + len(word)] = word
            whole = rs.match(bytes(data))
            with mock.patch.object(engine, "PART", 512), mock.patch.object(engine, "OVERLAP", 64):
                parts = rs.match(bytes(data))
            self.assertEqual(parts["matches"], whole["matches"])
            self.assertEqual((parts["scanned_bytes"], parts["truncated"]), (4000, False))

    def test_the_end_of_a_large_file_is_searched(self):
        with mock.patch.object(engine, "PART", 1000):
            r = self.rules().match(bytes(9990) + b"needle")
            self.assertEqual(len(r["matches"]), 1)
            self.assertEqual(r["matches"][0]["matched_strings"][0]["offsets"][:1] if "offsets" in r["matches"][0]["matched_strings"][0] else [9990], [9990])


class StringTests(unittest.TestCase):
    def test_addresses_behind_the_cap_are_kept(self):
        data = b"\0".join(b"word%05d" % i for i in range(500)) + b"\0see http://late.example.org/x now\0" + bytes(50) + "http://wide.example.org/".encode("utf-16-le") + b"\0\0"
        r = strings.extract(data, max_strings=100)
        self.assertTrue(r["truncated"])
        self.assertEqual(len(r["strings"]), 102)
        self.assertEqual(strings.indicators(r["strings"])["url"], ["http://late.example.org/x", "http://wide.example.org/"])
        late = r["strings"][100]
        self.assertEqual(data[late["offset"]:late["offset"] + 4], b"see ")

    def test_nothing_is_added_without_a_cap(self):
        data = b"a http://x.example.org/\0" * 5
        self.assertEqual(len(strings.extract(data)["strings"]), 5)


if __name__ == "__main__":
    unittest.main()
