"""Rule pack capabilities-core 0.7.0 (re-11, gap G10): 17 new rules; every rule of 0.6.1 stands unchanged but one."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from forensicsre.engines.rules import load_rule_packs  # noqa: E402

RULES = load_rule_packs(ROOT, only=["capabilities-core"])


def rules(folder):
    return {r["id"]: r for f in sorted((ROOT / folder / "capabilities-core" / "rules").glob("*.json"))
            for r in json.loads(f.read_text(encoding="utf-8"))["rules"]}


NEW, OLD = rules("lab/rule_packs_0.7.0"), rules("lab/rule_packs_0.6.1")
ADDED = set(NEW) - set(OLD)


def fired(scope, data=b"", size=None, **features):
    return {m["id"] for m in RULES.match(data, features=features, scope=scope, filesize=size)["matches"]}


class PackTests(unittest.TestCase):
    def test_old_rules_are_unchanged(self):
        self.assertEqual(set(OLD) - set(NEW), set())
        self.assertEqual({i for i in OLD if OLD[i] != NEW[i]}, {"any.impact.ransom_note"})
        self.assertEqual([i for i in NEW if i in OLD], list(OLD))
        self.assertEqual({k for k in NEW["any.impact.ransom_note"] if NEW["any.impact.ransom_note"][k] != OLD["any.impact.ransom_note"].get(k)}, {"condition"})

    def test_new_rules(self):
        self.assertEqual((len(ADDED), len(NEW)), (17, 74))
        for i in ADDED:
            self.assertIn(NEW[i]["severity"], ("low", "medium"), i)
            self.assertNotIn("alone_is_enough", NEW[i])
            self.assertTrue(NEW[i]["description"], i)                  # says who else does this


class MustNotFireTests(unittest.TestCase):
    """One clue alone is not enough."""

    def test_windows(self):
        for data, features in ((b"__EventFilter", {}), (b"Windows NT\\CurrentVersion\\Winlogon Userinit ", {}), (b"AppInit_DLLs", {}),
                               (b"Login Data User Data", {}), (b"logins.json", {}), (b"AmsiScanBuffer", {"import": ["AmsiScanBuffer", "VirtualProtect"], "export": []}),
                               (b"netsh interface show", {}), (b"", {"import": ["OpenProcess", "OpenProcessToken", "DuplicateTokenEx"]}),
                               (b"\\\\.\\PhysicalDrive0", {"import": ["ReadFile", "CreateFileW"]}), (b"https://discord.com/channels/1", {})):
            with self.subTest(data=data):
                self.assertEqual(fired("pe", data, **features) & ADDED, set())

    def test_linux(self):
        self.assertEqual(fired("elf", b"iptables -L; insmod; setenforce 1", **{"import": ["memfd_create"]}) & ADDED, set())

    def test_loose_ransom_words_in_a_huge_file(self):
        words = b"bitcoin decrypt ransom private key"
        self.assertIn("any.impact.ransom_note", fired("pe", words))
        self.assertNotIn("any.impact.ransom_note", fired("pe", words, size=70 << 20))
        self.assertIn("any.impact.ransom_note", fired("pe", b"Your files have been encrypted", size=70 << 20))


if __name__ == "__main__":
    unittest.main()
