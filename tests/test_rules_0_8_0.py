"""Rule pack capabilities-core 0.8.0 (reva-final-10, gap G10): 35 new rules; every rule of 0.7.0 stands unchanged."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from rule_examples_0_8_0 import EXAMPLES, NOT_ENOUGH  # noqa: E402

from forensicsre.engines.rules import load_rule_packs  # noqa: E402

RULES = load_rule_packs(ROOT, only=["capabilities-core"])


def rules(folder):
    return {r["id"]: r for f in sorted((ROOT / folder / "capabilities-core" / "rules").glob("*.json")) for r in json.loads(f.read_text(encoding="utf-8"))["rules"]}


NEW, OLD = rules("packs/rule_packs"), rules("lab/rule_packs_0.7.0")
ADDED = set(NEW) - set(OLD)


def fired(scope, data, features):
    return {m["id"] for m in RULES.match(data, features=features, scope=scope)["matches"]}


class PackTests(unittest.TestCase):
    def test_old_rules_are_unchanged(self):
        self.assertEqual({i: r for i, r in NEW.items() if i in OLD}, OLD)

    def test_new_rules(self):
        self.assertEqual(ADDED, set(EXAMPLES))
        for i in ADDED:
            self.assertIn(NEW[i]["severity"], ("low", "medium"), i)
            self.assertNotIn("alone_is_enough", NEW[i])
            self.assertTrue(NEW[i]["description"], i)

    def test_every_new_rule_fires_on_its_example(self):
        for i, (scope, data, features) in EXAMPLES.items():
            with self.subTest(rule=i):
                self.assertIn(i, fired(scope, data, features))

    def test_one_clue_alone_is_not_enough(self):
        for scope, data, features in NOT_ENOUGH:
            with self.subTest(data=data[:40]):
                self.assertEqual(fired(scope, data, features) & ADDED, set())

    def test_windows_letters_count_too(self):
        self.assertIn("win.persist.logon_script", fired("pe", "UserInitMprLogonScript".encode("utf-16-le"), {}))
        self.assertIn("any.net.own_address", fired("file", "https://API.ipify.org".encode("utf-16-le"), {}))


if __name__ == "__main__":
    unittest.main()
