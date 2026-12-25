"""Session 2026-12-13b task 1a (G39 point 10): the rule table turns an attention tag (attention:high / medium) into
"suspicious_finding", which suggests the Safe Run Box, ONLY for a finding of a program type (tags pe, elf and
similar). A disk image or a picture with the same attention level never suggests running anything.
"""
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
from forensicsre.helper import rules  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def finding(fid, tags, source):
    return SimpleNamespace(id=fid, tags=tags, title="Summary", source=source, evidence_id="E001")


def suggestion(findings):
    addons = rules.load_addons(ROOT)
    return next(s for s in rules.match_case(findings, [], [], addons)["suggestions"] if s["addon"] == "safe_run_box")


def suggested(findings):
    addons = rules.load_addons(ROOT)
    return {s["addon"] for s in rules.match_case(findings, [], [], addons)["suggestions"]}


class SafeRunBoxMappingTests(unittest.TestCase):
    def test_program_with_attention_suggests_safe_run_box(self):
        for kind in ("pe", "elf"):
            for level in ("high", "medium"):
                with self.subTest(kind=kind, level=level):
                    got = suggested([finding("F0001", ["summary", kind, f"attention:{level}"], "programs_malware")])
                    self.assertIn("safe_run_box", got)

    def test_disk_image_with_attention_does_not(self):
        for level in ("high", "medium"):
            with self.subTest(level=level):
                got = suggested([finding("F0001", ["summary", "disk_image", "disk", f"attention:{level}"], "disk")])
                self.assertNotIn("safe_run_box", got)

    def test_picture_with_attention_does_not(self):
        for level in ("high", "medium"):
            with self.subTest(level=level):
                got = suggested([finding("F0001", ["summary", "picture", "jpeg", f"attention:{level}"], "pictures")])
                self.assertNotIn("safe_run_box", got)

    def test_attention_alone_does_not(self):
        got = suggested([finding("F0001", ["attention:high"], "manual")])
        self.assertNotIn("safe_run_box", got)

    def test_program_tag_on_another_finding_is_not_enough(self):
        # F0002 (a program) suggests the Safe Run Box through its own type (manifest: pe_program); the picture's
        # attention tag on F0001 must not be the trigger.
        s = suggestion([finding("F0001", ["summary", "picture", "attention:high"], "pictures"),
                        finding("F0002", ["pe"], "manual")])
        self.assertEqual((s["finding_id"], s["condition"]), ("F0002", ("finding tag", "pe")))

    def test_attention_on_a_program_is_a_valid_trigger(self):
        s = suggestion([finding("F0001", ["attention:high", "summary", "pe"], "programs_malware")])
        self.assertEqual(s["finding_id"], "F0001")


if __name__ == "__main__":
    unittest.main()
