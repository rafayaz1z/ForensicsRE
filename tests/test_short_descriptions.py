"""Chat suggestions show one short sentence about an add-on (item e, gap G34 point 10): the optional field "short" of
addon.json when there is one, else the description. The Coverage Board and the manifest keep the full description."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from forensicsre.helper import rules
from forensicsre.report.honesty import verdict_words

ROOT = Path(__file__).resolve().parent.parent
MAX = 140


class ShortDescriptionTests(unittest.TestCase):
    def test_every_suggestion_text_is_short(self):
        for aid, a in rules.load_addons(ROOT).items():
            with self.subTest(addon=aid):
                self.assertTrue(a["description"].strip())
                self.assertLessEqual(len(a["description"]), MAX)
                self.assertFalse(a["withheld"])

    def test_the_manifest_keeps_the_full_text(self):
        data = json.loads((ROOT / "addons" / "disk" / "addon.json").read_text(encoding="utf-8"))
        self.assertGreater(len(data["description"]), 600)
        self.assertEqual(rules.load_addons(ROOT)["disk"]["description"], data["short"])

    def _with(self, **fields):
        base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        (base / "addons" / "x").mkdir(parents=True)
        (base / "addons" / "x" / "addon.json").write_text(json.dumps(
            {"id": "x", "name": "X", "description": "Full text", "level": 1, "status": "planned", **fields}), encoding="utf-8")
        return rules.load_addons(base)["x"]

    def test_fallback_and_word_check(self):
        self.assertEqual(self._with()["description"], "Full text")
        for bad in ("", "  ", 5, None):
            self.assertEqual(self._with(short=bad)["description"], "Full text")
        self.assertTrue(verdict_words("This proves it"))
        self.assertTrue(self._with(short="This proves it")["withheld"])


if __name__ == "__main__":
    unittest.main()
