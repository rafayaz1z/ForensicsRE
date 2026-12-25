"""Our own reader and matcher for the patterns of rule packs (reva-final-09, gaps G11 and G22): the same matches as re, and it can be stopped."""
import random
import re
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from forensicsre.engines.rules import compile_rules, engine, regex  # noqa: E402


def rule(pattern, **more):
    return compile_rules([{"id": "t", "title": "t", "description": "d", "severity": "info", "confidence": "low", "strings": {"$a": {"regex": pattern, **more}}, "condition": "$a"}])


class ReaderTests(unittest.TestCase):
    def test_no_private_part_of_python(self):
        for path in (ROOT / "forensicsre").rglob("*.py"):
            self.assertNotRegex(path.read_text(encoding="utf-8"), r"(?m)^\s*(from re import|import sre|from sre|.*re\._parser\.|.*re\._constants\.)", path.name)

    def test_what_is_refused_says_why(self):
        for pattern, why in (("(a)\\1", "back references"), ("(?i)a", "are supported"), ("(?P<n>a)", "are supported"), ("a++", "possessive"), ("a{2}{3}", "two repeat signs"), ("*a", "nothing to repeat"),
                             ("(a", "without its )"), ("a)", "without its ("), ("[a", "without its ]"), ("[b-a]", "impossible range"), ("\\q", "not supported"), ("a\\", "ends with a backslash"), ("a*", "match nothing"),
                             ("(?:a?)*b", "can be empty"), ("(?<=a+)b", "fixed length"), ("^a+", "known small size"), ("a{9999}", "above"), ("\\x4", "two hexadecimal"), ("a{3,2}", "must rise"), ("(" * 60 + "a" + ")" * 60, "inside each other")):
            with self.subTest(pattern[:20]), self.assertRaises(regex.RegexRefused) as got:
                regex.Matcher(pattern.encode())
            self.assertIn(why, str(got.exception))

    def test_a_refused_pattern_is_a_rule_error(self):
        with self.assertRaises(engine.RuleError) as got:
            rule("(a)\\1")
        self.assertIn("string $a", str(got.exception))


class MatcherTests(unittest.TestCase):
    def same(self, pattern, data, flags=0):
        mine = regex.Matcher(pattern, flags)
        self.assertEqual(mine.scan(data, 1000), [m.span() for m in re.finditer(pattern, data, flags)], pattern)
        return mine

    def test_same_matches_as_re(self):                                     # many more, made by chance: lab/regex_fuzz.py
        data = b"aab abab  \n chmod  +x a.sh chmod 0755 b aaaa\xc3\xa9\xc3\xa9 [x] a{b} CHMOD\t777\n"
        own = 0
        for pattern in (b"a+", b"a+?b", b"(?:a|ab)(?:c|b)*", b"chmod\\s+(\\+x|[0-7]{3,4})", b"\\s+", b"[^a-z]+?a", b"a{2}", b"a{,2}b", b"a{b}", b"\\bchmod\\b", b"^a", b"b$", b"(?<!a)b", b"a(?=b)", b"a(?!b)", b".+", b"\\xc3\\xa9",
                        b"[]x]+", b"[\\w.]+", b"(a|aa)(a|aa)", b"(?:a|b){2,}?", b"\\n", b"[\\s\\d]{2,5}", b"\\Aaa", b"\\Ba"):
            for flags in (0, re.IGNORECASE, re.DOTALL, re.IGNORECASE | re.DOTALL):
                own += self.same(pattern, data, flags).own is not None
        self.assertGreater(own, 30)

    def test_pieces_do_not_lose_or_invent_matches(self):
        r = random.Random(4)
        for pattern in (b"ab(?=c)", b"a{1,3}\\b", b"(?<=b)a.{0,3}c", b"c$", b"(?:ab|b)c?"):
            data = bytes(r.choices(b"abc \n", k=400))
            mine = regex.Matcher(pattern)
            want = [m.span() for m in re.finditer(pattern, data)]
            for piece in (1, 2, 3, 7, 50):
                mine.piece = piece
                self.assertEqual(mine.scan(data, 1000), want, (pattern, piece))
            mine.piece = 5
            self.assertEqual(mine.scan(data, 1000, 100, 250), [x for x in mine.scan(data, 1000, 100) if x[0] < 250])

    def test_a_match_at_one_place(self):
        self.assertEqual(regex.Matcher(b"a+b").match(b"xaab", 1), (1, 4))
        self.assertIsNone(regex.Matcher(b"a+b").match(b"xaab", 0))
        self.assertIsNone(regex.Matcher(b"ab").match(b"xaab", 1))


class TimeTests(unittest.TestCase):
    def test_a_badly_written_pattern_stops_at_the_limit(self):             # with re these take years
        for pattern, data in (("(?:a|aa)+b", b"a" * 3_000_000), ("\\s+x", b" " * 3_000_000), ("(?:.{0,300}a){3}b", b"a" * 3_000_000), ("(?:.{0,90}a){2}b", b"a" * 9_000_000)):
            with self.subTest(pattern):
                begun = time.monotonic()
                got = rule(pattern).match(data, time_limit=0.5)
                self.assertLess(time.monotonic() - begun, 6)
                self.assertTrue(got["truncated"])
                self.assertIn("time limit reached", got["warnings"][0])
                self.assertEqual(got["matches"], [])

    def test_found_in_time_is_found(self):
        got = rule("(?:a|aa)+b").match(b"x" * 1000 + b"a" * 1000 + b"b")
        self.assertEqual(got["matches"][0]["matched_strings"][0]["offsets"], [1000])
        self.assertEqual(got["warnings"], [])

    def test_the_parser_keeps_its_limit(self):                             # G18: counting bytes is not part of the limit, reading is
        sys.path.insert(0, str(ROOT / "tests"))
        from builders import build_pe
        from forensicsre.engines.binary import entropy, pe
        plain = entropy.ByteCounts.counts
        spent = [0.0]

        def counted(self, a, b):
            begun = time.monotonic()
            try:
                return plain(self, a, b)
            finally:
                spent[0] += time.monotonic() - begun
        entropy.ByteCounts.counts = counted
        try:
            begun = time.monotonic()
            pe.parse(build_pe() + bytes(range(256)) * 80_000, 0.5)
            self.assertLess(time.monotonic() - begun - spent[0], 2.5)
        finally:
            entropy.ByteCounts.counts = plain


if __name__ == "__main__":
    unittest.main()
