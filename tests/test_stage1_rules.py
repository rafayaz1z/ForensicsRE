"""Stage 1d tests: our own rule engine."""
import json
import os
import random
import shutil
import tempfile
import unittest
from pathlib import Path

from forensicsre.engines.rules import RuleError, compile_rules, load_rule_pack, load_rule_packs
from forensicsre.engines.rules.engine import compile_hex, compile_string
import re


def rule(condition, strings=None, **extra):
    r = {"id": extra.pop("id", "r1"), "title": extra.pop("title", "Test rule"), "condition": condition}
    if strings is not None:
        r["strings"] = strings
    r.update(extra)
    return r


def fires(condition, data=b"", strings=None, features=None, **kw):
    rs = compile_rules([rule(condition, strings)])
    return bool(rs.match(data, features=features, **kw)["matches"])


class HexTests(unittest.TestCase):
    def find(self, hexstr, data):
        return re.search(compile_hex(hexstr), data, re.DOTALL) is not None

    def test_exact_and_wildcards(self):
        self.assertTrue(self.find("4D 5A", b"..MZ.."))
        self.assertTrue(self.find("4D ?? 00", b"MZ\x00"))
        self.assertTrue(self.find("4D5A", b"MZ"))
        self.assertFalse(self.find("4D 5A", b"MY"))

    def test_half_byte_wildcards(self):
        self.assertTrue(self.find("4?", b"\x41"))
        self.assertTrue(self.find("4?", b"\x4f"))
        self.assertFalse(self.find("4?", b"\x50"))
        self.assertTrue(self.find("?A", b"\x7a"))
        self.assertFalse(self.find("?A", b"\x7b"))

    def test_jumps_and_alternatives(self):
        self.assertTrue(self.find("AA [2-4] BB", b"\xaa\x00\x00\x00\xbb"))
        self.assertFalse(self.find("AA [2-4] BB", b"\xaa\x00\xbb"))
        self.assertTrue(self.find("AA [3] BB", b"\xaa123\xbb"))
        self.assertTrue(self.find("AA ( BB | CC DD ) EE", b"\xaa\xcc\xdd\xee"))
        self.assertFalse(self.find("AA ( BB | CC DD ) EE", b"\xaa\xcc\xee"))

    def test_special_bytes_are_literal(self):
        # Bytes that are special in regex syntax ( . * [ \ ) must match only themselves.
        self.assertTrue(self.find("2E 2A 5B 5C", b".*[\\"))
        self.assertFalse(self.find("2E 2A", b"xx"))

    def test_bad_hex_refused(self):
        for bad in ("4", "ZZ", "AA [5-2] BB", "AA [2000] BB", "?? ??", "(4D", "4D)", "4D|5A", "AA [x] BB"):
            with self.assertRaises(RuleError, msg=bad):
                compile_hex(bad)


class StringOptionTests(unittest.TestCase):
    def test_text_nocase_and_wide(self):
        s = {"$a": {"text": "Delete Shadows", "nocase": True, "wide": True}}
        self.assertTrue(fires("$a", b"vssadmin delete shadows", s))
        self.assertTrue(fires("$a", "DELETE SHADOWS".encode("utf-16-le"), s))
        self.assertFalse(fires("$a", b"delete shadow", s))
        self.assertFalse(fires("$a", b"delete shadows", {"$a": {"text": "Delete Shadows"}}))

    def test_wide_only(self):
        s = {"$a": {"text": "cmd", "ascii": False, "wide": True}}
        self.assertFalse(fires("$a", b"cmd", s))
        self.assertTrue(fires("$a", "cmd".encode("utf-16-le"), s))

    def test_regex(self):
        s = {"$r": {"regex": r"https?://[a-z0-9.-]+/", "nocase": True}}
        self.assertTrue(fires("$r", b"GET HTTP://EVIL.EXAMPLE/x", s))
        self.assertFalse(fires("$r", b"no links here", s))

    def test_bad_strings_refused(self):
        for spec in ({"regex": "(a+)+$"}, {"regex": "([a-z]*)*"}, {"regex": "["}, {"text": ""},
                     {"text": "a", "hex": "41"}, {}, {"text": "a", "bogus": 1}, {"hex": "41", "wide": True},
                     {"text": "a", "ascii": False}, "not an object"):
            with self.assertRaises(RuleError, msg=str(spec)):
                compile_string("$x", spec)


class ConditionTests(unittest.TestCase):
    S = {"$a": {"text": "alpha"}, "$b": {"text": "beta"}, "$c1": {"text": "gamma"}, "$c2": {"text": "delta"}}

    def test_boolean_logic_and_precedence(self):
        data = b"alpha ... gamma"
        self.assertTrue(fires("$a and $c1", data, self.S))
        self.assertFalse(fires("$a and $b", data, self.S))
        self.assertTrue(fires("$a or $b", data, self.S))
        self.assertTrue(fires("not $b", data, self.S))
        self.assertTrue(fires("not $b and $a", data, self.S))      # (not $b) and $a
        self.assertTrue(fires("$b and $a or $c1", data, self.S))   # ($b and $a) or $c1
        self.assertFalse(fires("$b and ($a or $c1)", data, self.S))
        self.assertTrue(fires("true", b""))
        self.assertFalse(fires("false", b""))

    def test_of(self):
        data = b"alpha gamma"
        self.assertTrue(fires("any of them", data, self.S))
        self.assertFalse(fires("all of them", data, self.S))
        self.assertTrue(fires("2 of them", data, self.S))
        self.assertFalse(fires("3 of them", data, self.S))
        self.assertTrue(fires("any of ($c*)", data, self.S))
        self.assertFalse(fires("all of ($c*)", data, self.S))
        self.assertTrue(fires("none of ($b, $c2)", data, self.S))
        self.assertTrue(fires("2 of ($a, $b, $c1)", data, self.S))

    def test_offsets_counts_and_size(self):
        s = {"$mz": {"hex": "4D 5A"}, "$x": {"text": "x"}}
        data = b"MZ" + b"x" * 5 + b"MZ"
        self.assertTrue(fires("$mz at 0", data, s))
        self.assertTrue(fires("$mz at 7", data, s))
        self.assertFalse(fires("$mz at 1", data, s))
        self.assertTrue(fires("$x in (2..3)", data, s))
        self.assertFalse(fires("$x in (8..100)", data, s))
        self.assertTrue(fires("#x == 5", data, s))
        self.assertTrue(fires("#mz >= 2 and #x < 6", data, s))
        self.assertTrue(fires("filesize == 9", data, s))
        self.assertTrue(fires("filesize < 1KB", data, s))
        self.assertTrue(fires("filesize < 0x10", data, s))
        self.assertFalse(fires("filesize > 1MB", data, s))

    def test_bad_conditions_refused(self):
        for cond in ("$zz", "$a and", "($a", "$a)", "any of ($q*)", "$c*", "5 of ($a, $b)", "$a @ 3",
                     "#a > ", "filesize ~ 3", "$a $b", "", "import(", "import(\"x\"", "2.5 of them"):
            with self.assertRaises(RuleError, msg=cond):
                compile_rules([rule(cond, self.S)])


class FeatureTests(unittest.TestCase):
    F = {"import": {"KERNEL32.VirtualAllocEx", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"},
         "library": ["ws2_32.dll"], "section_wx": 1, "entropy": 7.9, "packed": True}

    def test_exact_case_insensitive(self):
        self.assertTrue(fires('import("virtualallocex")', features=self.F))
        self.assertTrue(fires('import("VIRTUALALLOCEX")', features=self.F))
        self.assertFalse(fires('import("OpenProcess")', features=self.F))

    def test_wildcards(self):
        self.assertTrue(fires('import("*remote*")', features=self.F))
        self.assertFalse(fires('import("Reg*")', features=self.F))

    def test_numeric_and_bool(self):
        self.assertTrue(fires("section_wx > 0", features=self.F))
        self.assertTrue(fires("entropy >= 7.2", features=self.F))
        self.assertTrue(fires("packed == 1", features=self.F))
        self.assertTrue(fires("import >= 4", features=self.F))  # size of a list

    def test_mixed_set(self):
        s = {"$s": {"text": "inject"}}
        cond = '2 of (import("VirtualAllocEx"), import("OpenProcess"), $s)'
        self.assertTrue(fires(cond, b"inject", s, self.F))
        self.assertFalse(fires(cond, b"nothing", s, self.F))

    def test_missing_feature_is_false_and_reported(self):
        rs = compile_rules([rule('string("x") or not registry("run")')])
        res = rs.match(b"", features={})
        # "not registry(...)" is true here, so the rule fires; the gap is still reported.
        self.assertEqual(len(res["matches"]), 1)
        self.assertEqual(res["unavailable_features"], ["registry", "string"])

    def test_evidence(self):
        rs = compile_rules([rule('$a and import("Create*Thread")', {"$a": {"text": "evil", "wide": True}},
                                 severity="high", confidence="high", attack=["T1055"])])
        data = b"xx" + "evil".encode("utf-16-le") + b"evil"
        m = rs.match(data, features=self.F)["matches"][0]
        self.assertEqual(m["attack"], ["T1055"])
        self.assertEqual(m["severity"], "high")
        ev = m["matched_strings"][0]
        self.assertEqual((ev["id"], ev["count"], ev["offsets"]), ("$a", 2, [2, 10]))
        self.assertEqual(ev["preview"], "evil")
        self.assertEqual(m["matched_features"], ['import("create*thread") -> createremotethread'])


class RuleValidationTests(unittest.TestCase):
    def test_invalid_rules_refused(self):
        bad = [
            {"title": "no id", "condition": "true"},
            {"id": "x", "condition": "true"},
            {"id": "x", "title": "t"},
            {"id": "bad id!", "title": "t", "condition": "true"},
            {"id": "x", "title": "t", "condition": "true", "severity": "scary"},
            {"id": "x", "title": "t", "condition": "true", "confidence": "certain"},
            {"id": "x", "title": "t", "condition": "true", "attack": ["1055"]},
            {"id": "x", "title": "t", "condition": "true", "scope": ["windows"]},
            {"id": "x", "title": "t", "condition": "true", "typo_field": 1},
            {"id": "x", "title": "t", "condition": "true", "strings": {"a": {"text": "a"}}},
            {"id": "x", "title": "t", "condition": "true", "tags": "not-a-list"},
            "not an object",
        ]
        for raw in bad:
            with self.assertRaises(RuleError, msg=str(raw)):
                compile_rules([raw])

    def test_duplicate_ids_refused(self):
        with self.assertRaises(RuleError):
            compile_rules([rule("true"), rule("false")])

    def test_one_bad_rule_rejects_the_whole_file(self):
        rs = compile_rules([rule("true", id="good")])
        with self.assertRaises(RuleError):
            rs.add([rule("true", id="new_good"), rule("$nope", id="bad")])
        self.assertEqual([r.meta["id"] for r in rs.rules], ["good"])  # nothing half-added

    def test_patterns_shared(self):
        s = {"$a": {"text": "same"}}
        rs = compile_rules([rule("$a", s, id="one"), rule("$a", s, id="two")])
        self.assertEqual(len(rs.patterns), 1)
        self.assertEqual(len(rs.match(b"the same")["matches"]), 2)


class MatchGuardTests(unittest.TestCase):
    def test_scope(self):
        rs = compile_rules([rule("true", id="pe_only", scope=["pe"]), rule("true", id="all")])
        self.assertEqual({m["id"] for m in rs.match(b"", scope="pe")["matches"]}, {"pe_only", "all"})
        self.assertEqual({m["id"] for m in rs.match(b"", scope="elf")["matches"]}, {"all"})

    def test_scan_limit(self):
        rs = compile_rules([rule("$a", {"$a": {"text": "late"}})])
        res = rs.match(b"x" * 100 + b"late", max_scan=50)
        self.assertTrue(res["truncated"])
        self.assertEqual(res["matches"], [])
        self.assertEqual(res["scanned_bytes"], 50)

    def test_offset_cap(self):
        rs = compile_rules([rule("#a >= 1000", {"$a": {"text": "a"}})])
        m = rs.match(b"a" * 5000)["matches"][0]
        self.assertTrue(m["matched_strings"][0]["count_capped"])

    def test_time_limit(self):
        rs = compile_rules([rule("$a", {"$a": {"text": "a"}})])
        res = rs.match(b"a", time_limit=-1)
        self.assertTrue(res["truncated"])
        self.assertTrue(res["warnings"])

    def test_random_data_never_crashes(self):
        rs = compile_rules([
            rule('any of them and filesize < 1MB', {"$h": {"hex": "4D 5A [0-64] 50 45"}, "$t": {"text": "This program"},
                                                     "$r": {"regex": "[A-Za-z0-9+/]{40,}={0,2}"}}, id="a"),
            rule('#h > 2 or $h in (0..10) or import("*")', {"$h": {"hex": "?? 00 ?? 00"}}, id="b"),
        ])
        rng = random.Random(1)
        for _ in range(50):
            res = rs.match(os.urandom(rng.randint(0, 20000)), features={"import": []})
            self.assertEqual([w for w in res["warnings"] if "could not be evaluated" in w], [])


class PackLoadingTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)

    def make_pack(self, pid, rules, version="1.0.0", ptype="rule", fmt="forensicsre-rules/1"):
        folder = self.root / "packs" / "rule_packs" / pid
        (folder / "rules").mkdir(parents=True)
        (folder / "pack.json").write_text(json.dumps(
            {"id": pid, "type": ptype, "name": pid, "version": version, "description": "test"}), encoding="utf-8")
        (folder / "rules" / "main.json").write_text(json.dumps({"format": fmt, "rules": rules}), encoding="utf-8")
        return folder

    def test_load_pack_records_version(self):
        folder = self.make_pack("demo", [rule("$a", {"$a": {"text": "hello"}}, id="hello_rule")])
        rs = load_rule_pack(folder)
        self.assertEqual(rs.sources, [{"pack": "demo", "version": "1.0.0", "files": ["main.json"], "rules": 1}])
        m = rs.match(b"say hello")["matches"][0]
        self.assertEqual(m["origin"], "demo@1.0.0/main.json")

    def test_broken_pack_skipped_with_warning(self):
        self.make_pack("good", [rule("true", id="g")])
        self.make_pack("bad", [rule("$missing", id="b")])
        self.make_pack("wrongformat", [rule("true", id="w")], fmt="other/9")
        rs = load_rule_packs(self.root)
        self.assertEqual([r.meta["id"] for r in rs.rules], ["g"])
        self.assertEqual(len(rs.warnings), 2)
        res = rs.match(b"")
        self.assertEqual(len(res["warnings"]), 2)  # every result carries the warning

    def test_duplicate_across_packs(self):
        self.make_pack("a_first", [rule("true", id="same")])
        self.make_pack("b_second", [rule("true", id="same")])
        rs = load_rule_packs(self.root)
        self.assertEqual(len(rs.rules), 1)
        self.assertIn("duplicate", rs.warnings[0])


if __name__ == "__main__":
    unittest.main()
