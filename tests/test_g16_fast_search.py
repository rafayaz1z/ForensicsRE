"""G16 tests: the fast plain-text search must give exactly the same results as the regex search.

The rule engine searches plain-text patterns with bytes.find (fast) and keeps the regex engine for real
regular expressions and wildcard hex. Here every pattern is searched both ways and the results (offsets,
first matched bytes, the 1,000-offset cap) must be identical, on random, planted, truncated and empty data.
"""
import random
import re
import time
import unittest
from pathlib import Path

from forensicsre.engines.rules import compile_rules, load_rule_packs
from forensicsre.engines.rules.engine import MAX_OFFSETS, literal_forms

PROJECT = Path(__file__).resolve().parent.parent
RULES = load_rule_packs(PROJECT)
GENEROUS_LIMIT = 120.0      # seconds; the product default is 10 s (G16 timing is measured in the lab)


def _mixed_case(form: bytes, rnd: random.Random) -> bytes:
    return bytes(b ^ 0x20 if (65 <= b <= 90 or 97 <= b <= 122) and rnd.random() < 0.5 else b for b in form)


def _planted(rnd: random.Random, size: int = 1 << 20) -> bytes:
    """Random bytes with every literal form of every pack pattern planted, plus samples for the regexes."""
    data = bytearray(rnd.randbytes(size))
    pieces = [b"/bin/sh", b"/bin/bash", b"chmod +x /tmp/a", b"chmod 755 x", b"abcdefghijklmnop.onion",
              b"ABCDEFGHIJKLMNOP.ONION", b"MZ\x90\x00", b"This program cannot be run in DOS mode"]
    for key, forms in RULES.literals.items():
        for form in forms or []:
            for _ in range(3):
                pieces.append(_mixed_case(form, rnd) if key[1] & re.IGNORECASE else form)
            pieces.append(form + form)                       # adjacent copies
            if len(form) > 2:
                pieces.append(form + form[len(form) // 2:])  # overlapping tail
    for piece in pieces:
        at = rnd.randrange(0, len(data) - len(piece))
        data[at:at + len(piece)] = piece
    return bytes(data)


class FastSearchTests(unittest.TestCase):
    def assert_same(self, rs, view, label):
        lowered = view.lower()
        for key in rs.patterns:
            with self.subTest(data=label, pattern=key[0][:50]):
                self.assertEqual(rs.scan(key, view, lowered, fast=True), rs.scan(key, view, fast=False))

    def test_pack_patterns_are_classified(self):
        # Patterns with no fast path at all (plain find, whole-word find or window search; 6d-2 added the last
        # two): only these are searched by the regex engine over the whole file.
        regexes = sorted(k[0] for k, forms in RULES.literals.items()
                         if forms is None and k not in RULES.fullword and k not in RULES.windows)
        self.assertGreaterEqual(len(RULES.patterns), 80)
        self.assertEqual(len(regexes), 3, regexes)      # /bin/sh, chmod, a direct call into Windows' kernel (0.8.0)
        self.assertEqual(len(RULES.fullword), 8)        # xmrig, cryptonight (0.3.0, Q1); Userinit, Debugger, netsh (0.7.0); 3 more (0.8.0)
        self.assertEqual(len(RULES.windows), 1)         # the onion address, shared by two rules (0.3.0)
        self.assertEqual(set(RULES.literals), set(RULES.patterns))

    def test_literal_forms(self):
        self.assertEqual(literal_forms(rb"\x41\x62", 0), [b"Ab"])
        self.assertEqual(literal_forms(rb"(?:\x41|\x41\x00)", re.IGNORECASE), [b"a", b"a\x00"])
        self.assertIsNone(literal_forms(rb"\x41(?:\x42|\x43)", 0))       # group not around everything
        self.assertIsNone(literal_forms(rb"(?:\x41)|(?:\x42)", 0))
        self.assertIsNone(literal_forms(rb"\x41.\x42", 0))               # wildcard
        self.assertIsNone(literal_forms(rb"[a-z]+\.onion", 0))

    def test_identical_on_planted_random_data(self):
        for seed in (1, 2, 3):
            self.assert_same(RULES, _planted(random.Random(seed)), f"planted seed {seed}")

    def test_identical_on_truncated_and_tiny_data(self):
        data = _planted(random.Random(7), 1 << 16)
        rnd = random.Random(8)
        cuts = [0, 1, 2, 3, 7, 100] + [rnd.randrange(len(data)) for _ in range(6)]
        for cut in cuts:
            self.assert_same(RULES, data[:cut], f"first {cut} bytes")
        self.assert_same(RULES, b"", "empty")

    def test_identical_at_the_offset_cap(self):
        rs = compile_rules([{"id": "cap", "title": "t", "condition": "$a",
                             "strings": {"$a": {"text": "ab", "nocase": True, "wide": True}}}])
        view = (b"aB" + "Ab".encode("utf-16-le")) * (MAX_OFFSETS + 50)
        self.assert_same(rs, view, "cap")
        key = next(iter(rs.patterns))
        self.assertEqual(len(rs.scan(key, view)[0]), MAX_OFFSETS)

    def test_identical_on_tricky_patterns(self):
        cases = [
            ({"text": "aa", "nocase": True}, b"aAaAaxAA"),                      # self-overlap
            ({"text": "a", "wide": True}, b"a\x00a\x00aa\x00"),                 # forms share a start
            ({"text": "ab", "wide": True, "ascii": False}, b"a\x00b\x00ab"),
            ({"hex": "( 4D | 4D 5A )"}, b"MZMZM"),                              # first form is a prefix
            ({"hex": "( 4D 5A | 4D )"}, b"MZMZM"),
            ({"hex": "00 00"}, b"\x00\x00\x00\x00\x00"),
            ({"text": "été", "nocase": True}, "ÉTÉ été éTé".encode()),
            ({"text": "Zz", "nocase": True, "wide": True}, "zZ".encode("utf-16-le") + b"ZZzz"),
        ]
        for i, (spec, data) in enumerate(cases):
            rs = compile_rules([{"id": f"t{i}", "title": "t", "condition": "$a", "strings": {"$a": spec}}])
            self.assertIsNotNone(next(iter(rs.literals.values())), spec)
            self.assert_same(rs, data, f"case {i}: {spec}")

    def test_whole_match_results_identical(self):
        slow = load_rule_packs(PROJECT)
        slow.literals = dict.fromkeys(slow.literals)              # regex only: the old behaviour
        data = _planted(random.Random(11), 1 << 18)
        feats = {"import": ["CryptEncrypt", "FindFirstFileW", "FindNextFileW", "RegSetValueExW", "CreateProcessW",
                            "dup2", "connect", "execve"]}
        for scope in ("pe", "elf", "file"):
            with self.subTest(scope=scope):
                fast_r = RULES.match(data, features=feats, scope=scope)
                slow_r = slow.match(data, features=feats, scope=scope)
                self.assertEqual(fast_r["matches"], slow_r["matches"])
                self.assertFalse(fast_r["truncated"])

    def test_20_mib_file_is_not_cut_off(self):
        """Hang guard, not a speed claim: a generous limit, so a busy or low-power PC cannot fail it."""
        data = _planted(random.Random(5), 20 << 20)
        start = time.monotonic()
        result = RULES.match(data, features={}, scope="pe", time_limit=GENEROUS_LIMIT)
        took = time.monotonic() - start
        self.assertFalse(result["truncated"], f"took {took:.1f} s (limit {GENEROUS_LIMIT} s)")

    def test_fast_search_is_faster_on_the_same_machine(self):
        """Relative speed: old and new search take turns on the same data; best of 3 each.

        The lab measured about 4 times faster (docs/FALSE_ALARMS_windows-2026-12-10.md, P4). The test asks for
        only 1.5 times, and a busy PC slows both sides, so machine speed does not decide the result.
        """
        view = _planted(random.Random(9), 1 << 20)
        keys = sorted({k for r in RULES.rules if "any" in r.scope or "pe" in r.scope for k in r.strings.values()})
        old_t, new_t = [], []
        for _ in range(3):
            start = time.perf_counter()
            for key in keys:
                RULES.scan(key, view, fast=False)
            old_t.append(time.perf_counter() - start)
            start = time.perf_counter()
            lowered = view.lower()
            for key in keys:
                RULES.scan(key, view, lowered, fast=True)
            new_t.append(time.perf_counter() - start)
        old, new = min(old_t), min(new_t)
        self.assertLess(new * 1.5, old, f"old {old:.2f} s, new {new:.2f} s ({len(keys)} patterns, 1 MiB)")


if __name__ == "__main__":
    unittest.main()
