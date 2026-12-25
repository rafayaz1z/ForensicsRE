"""Rule texts for an examiner (branch fix-wording, 2026-12-19): what was seen, no claimed intent (item b) and no
developer notes (item d, gap G64). Rule pack 0.6.1 changes texts only: every rule still works like the frozen 0.6.0."""
import json
import re
import unittest
from pathlib import Path

from forensicsre.engines.rules import engine, load_rule_packs

ROOT = Path(__file__).resolve().parent.parent
NEW, OLD, NOW = (ROOT / p / "capabilities-core" for p in ("lab/rule_packs_0.6.1", "lab/rule_packs_0.6.0", "packs/rule_packs"))
TEXTS = ("title", "description", "notes", "not_checked")
# version numbers of the pack, gap and checkpoint names, owner decisions, change history
DEVELOPER = re.compile(r"\b0\.\d\.\d\b|\bG\d+\b|\b6[de]-\d|\bowner\b|\([PQSLN]\d|\b(?:Added|Changed|Tightened|lowered) in\b|"
                       r"no longer|provisional|planned as|is now the", re.I)


def rules(folder):
    return {r["id"]: r for f in sorted((folder / "rules").glob("*.json"))
            for r in json.loads(f.read_text(encoding="utf-8"))["rules"]}


class SameRulesTests(unittest.TestCase):
    def test_only_texts_differ_from_0_6_0(self):
        new, old = rules(NEW), rules(OLD)
        self.assertEqual(list(new), list(old))
        for rid in new:
            with self.subTest(rule=rid):
                self.assertEqual(*({k: v for k, v in r[rid].items() if k not in TEXTS} for r in (new, old)))

    def test_version(self):
        self.assertEqual(json.loads((NEW / "pack.json").read_text(encoding="utf-8"))["version"], "0.6.1")


class DynamicApiTests(unittest.TestCase):
    def test_says_what_was_seen_and_claims_no_intent(self):
        r = rules(NEW)["win.evasion.dynamic_api"]
        text = r["title"] + " " + r["description"]
        for word in ("hide", "hides", "real import list", "evade", "most Windows functions"):
            self.assertNotIn(word, text)
        for must in ("GetProcAddress", "LoadLibrary", "fewer than 15", "does not show why"):
            self.assertIn(must, text)


class DeveloperNotesTests(unittest.TestCase):
    def test_shown_texts_hold_no_developer_notes(self):
        for rid, r in rules(NOW).items():
            for text in (r["title"], r.get("description", ""), *r.get("not_checked", [])):
                with self.subTest(rule=rid, text=text[:40]):
                    self.assertIsNone(DEVELOPER.search(text))

    def test_nothing_was_lost(self):
        """Every version number, gap and checkpoint name of the old texts is still in the field notes."""
        new = rules(NEW)
        for rid, r in rules(OLD).items():
            old = " ".join([r.get("description", ""), *r.get("not_checked", [])])
            for mark in set(re.findall(r"\b0\.\d\.\d\b|\bG\d+\b|\b6[de]-\d", old)):
                with self.subTest(rule=rid, mark=mark):
                    self.assertIn(mark, new[rid].get("notes", ""))

    def test_engine_accepts_notes_and_never_returns_them(self):
        raw = {"id": "t.x", "title": "T", "condition": "true", "notes": "SECRET-NOTE"}
        hits = engine.compile_rules([raw]).match(b"abc")["matches"]
        self.assertEqual([h["id"] for h in hits], ["t.x"])
        self.assertNotIn("SECRET-NOTE", json.dumps(hits))

    def test_notes_must_be_text(self):
        with self.assertRaises(engine.RuleError):
            engine.compile_rules([{"id": "t.x", "title": "T", "condition": "true", "notes": 3}])

    def test_installed_pack_loads_every_rule(self):
        self.assertEqual(len(load_rule_packs(ROOT)), 109)       # 57 before 0.7.0, 74 before 0.8.0


if __name__ == "__main__":
    unittest.main()
