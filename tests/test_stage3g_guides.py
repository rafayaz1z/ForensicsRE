"""Stage 3 checkpoint 3g: guide pack starter-guides 0.2.0 and the guide loader (forensicsre/helper/guides.py).

  * the pack has the seven guides and is version 0.2.0 (eight guides, 0.3.0, since Stage 2b), recorded by the pack manager (custody "packs");
  * every guide has a known trigger example that matches its own trigger; a guide without one is refused;
  * a broken or unknown-field guide file is refused with a clear reason, never guessed or repaired (bad JSON, not
    UTF-8, wrong types, huge text, control characters, duplicate ids, duplicate keys, unknown field, missing example,
    example that does not match, verdict words, unknown add-on, file too large);
  * guide text passes forensicsre/report/honesty.verdict_words.
"""
import copy
import importlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PACK = ROOT / "packs" / "guide_packs" / "starter-guides"
EXPECTED = {"malware-triage", "pe-analysis", "elf-analysis", "ransomware", "anti-forensics", "log-tampering",
            "image-tampering", "picture-hidden-data"}  # picture-hidden-data since 0.3.0 (Stage 2b)


def guides():
    return importlib.import_module("forensicsre.helper.guides")


def good_data():
    return json.loads((PACK / "guides.json").read_text(encoding="utf-8"))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, data=None, raw=None):
        p = self.tmp / "guides.json"
        p.write_bytes(raw if raw is not None else json.dumps(data, ensure_ascii=False).encode("utf-8"))
        return p

    def refused(self, data=None, raw=None, needle=""):
        g = guides()
        with self.assertRaises(g.GuideError) as ctx:
            g.load_guide_file(self.write(data, raw), g.known_addon_ids(ROOT))
        text = str(ctx.exception) + " | " + " | ".join(ctx.exception.problems)
        self.assertIn(needle, text)
        return text


class PackTests(Base):
    def test_pack_loads_with_the_seven_guides(self):
        pack = guides().load_pack(ROOT)
        self.assertEqual(pack["version"], "0.3.1")
        self.assertEqual({g["id"] for g in pack["guides"]}, EXPECTED)

    def test_pack_version_is_recorded_by_the_pack_manager(self):
        from forensicsre.core import packs
        self.assertEqual(packs.snapshot(ROOT)["starter-guides"], "0.3.1")
        case = cases.new_case(self.tmp, "G3G")
        self.assertEqual(case.custody.entries()[0]["packs"]["starter-guides"], "0.3.1")

    def test_every_guide_has_a_matching_trigger_example(self):
        g = guides()
        for guide in g.load_pack(ROOT)["guides"]:
            with self.subTest(guide=guide["id"]):
                ex = guide["example"]
                if "finding" in ex:
                    self.assertTrue(g.finding_matches(guide["trigger"], ex["finding"]))
                else:
                    self.assertTrue(g.evidence_matches(guide["trigger"], ex["evidence_type"]))

    def test_trigger_examples_match_real_hand_built_findings(self):
        # The ELF reverse-shell sample case: its real summary finding triggers elf-analysis and malware-triage.
        g = guides()
        case = cases.analyzed_case(self.tmp)
        found, _ = case.findings.read()
        hit = {guide["id"] for guide in g.load_pack(ROOT)["guides"] for f in found
               if g.finding_matches(guide["trigger"], {"tags": f.tags, "title": f.title})}
        self.assertTrue({"elf-analysis", "malware-triage"} <= hit, hit)

    def test_guide_text_passes_the_verdict_word_check(self):
        from forensicsre.report.honesty import verdict_words
        for guide in guides().load_pack(ROOT)["guides"]:
            texts = [guide["title"], guide["meaning"], *guide["next_steps"], *guide["limits"]] + \
                [t[k] for t in guide["teaching"] for k in ("term", "meaning")]
            for t in texts:
                self.assertEqual(verdict_words(t), [], (guide["id"], t))

    def test_suggested_addons_exist(self):
        known = guides().known_addon_ids(ROOT)
        for guide in guides().load_pack(ROOT)["guides"]:
            for s in guide["suggests"]:
                self.assertIn(s, known)

    def test_loader_writes_nothing(self):
        before = {p: p.read_bytes() for p in PACK.iterdir()}
        guides().load_pack(ROOT)
        self.assertEqual({p: p.read_bytes() for p in PACK.iterdir()}, before)


class HostileGuideFileTests(Base):
    def test_good_file_is_accepted(self):
        g = guides()
        self.assertEqual(len(g.load_guide_file(self.write(good_data()), g.known_addon_ids(ROOT))), 8)

    def test_bad_json(self):
        self.refused(raw=b'{"format": "forensicsre-guides/1", "guides": [', needle="not valid JSON")

    def test_not_utf8(self):
        self.refused(raw=b'{"format": "forensicsre-guides/1\xff"}', needle="not UTF-8")

    def test_wrong_top_level(self):
        self.refused(data=[1, 2], needle="exactly the keys")
        self.refused(data={"format": "forensicsre-guides/1", "guides": [], "extra": 1}, needle="exactly the keys")
        self.refused(data={"format": "other/9", "guides": good_data()["guides"]}, needle="format must be")

    def test_wrong_types(self):
        for field, value in (("title", 5), ("next_steps", "do this"), ("suggests", "programs_malware"),
                             ("teaching", {"term": "x"}), ("limits", []), ("trigger", ["elf"])):
            with self.subTest(field=field):
                d = good_data()
                d["guides"][0][field] = value
                self.refused(data=d, needle=field)

    def test_huge_text(self):
        d = good_data()
        d["guides"][0]["meaning"] = "word " * 50_000
        self.refused(data=d, needle="longer than")

    def test_file_too_large(self):
        g = guides()
        self.refused(raw=b" " * (g.MAX_FILE + 1), needle="larger than")

    def test_control_characters(self):
        for bad in ("\x1b[2Jtext", "a\x00b", "right‮left", "line\nbreak"):
            with self.subTest(text=repr(bad)):
                d = good_data()
                d["guides"][1]["title"] = bad
                self.refused(data=d, needle="control or hidden")

    def test_duplicate_ids(self):
        d = good_data()
        d["guides"].append(copy.deepcopy(d["guides"][0]))
        self.refused(data=d, needle="duplicate id")

    def test_duplicate_keys(self):
        raw = json.dumps(good_data()).replace('"id": "malware-triage"', '"id": "malware-triage", "id": "x-y"', 1)
        self.refused(raw=raw.encode("utf-8"), needle="duplicate keys")

    def test_unknown_field(self):
        d = good_data()
        d["guides"][2]["verdict"] = "bad"
        self.refused(data=d, needle="unknown fields")
        d = good_data()
        d["guides"][2]["trigger"]["file_names"] = ["x.exe"]
        self.refused(data=d, needle="unknown conditions")

    def test_missing_trigger_example(self):
        d = good_data()
        del d["guides"][3]["example"]
        self.refused(data=d, needle="missing fields ['example']")

    def test_example_that_does_not_match(self):
        d = good_data()
        d["guides"][3]["example"] = {"finding": {"tags": ["nothing"], "title": "unrelated", "severity": "low"}}
        self.refused(data=d, needle="does not match")
        d["guides"][3]["example"] = {"evidence_type": "phone_backup"}
        self.refused(data=d, needle="does not match")

    def test_verdict_words(self):
        for field, text in (("meaning", "This file is malicious."), ("title", "Clean program"),
                            ("limits", ["This proves the attack."])):
            with self.subTest(field=field):
                d = good_data()
                d["guides"][0][field] = text
                self.refused(data=d, needle="verdict words")

    def test_unknown_addon(self):
        d = good_data()
        d["guides"][0]["suggests"] = ["not_an_addon"]
        self.refused(data=d, needle="unknown add-on")

    def test_refusal_is_whole_file_and_nothing_is_repaired(self):
        d = good_data()
        d["guides"][6]["meaning"] = "certainly fake"
        p = self.write(d)
        before = p.read_bytes()
        g = guides()
        with self.assertRaises(g.GuideError):
            g.load_guide_file(p, g.known_addon_ids(ROOT))
        self.assertEqual(p.read_bytes(), before)

    def test_broken_pack_manifest(self):
        root = self.tmp / "proj"
        shutil.copytree(ROOT / "packs", root / "packs")
        shutil.copytree(ROOT / "addons", root / "addons")
        (root / "packs" / "guide_packs" / "starter-guides" / "pack.json").write_text("{", encoding="utf-8")
        g = guides()
        with self.assertRaises(g.GuideError):
            g.load_pack(root)


if __name__ == "__main__":
    unittest.main()
