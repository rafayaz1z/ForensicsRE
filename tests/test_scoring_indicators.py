"""Accuracy Scoring 0.2.0 (owner request 2026-12-14, demo scenarios 1 and 2): planted actions scored as found /
missed / wrong, not only files.

New ground-truth kind "indicator" (docs/GROUND_TRUTH_FORMAT.md): {"id", "kind": "indicator", "tag", "mentions":
[text, ...], "label"}. It is found when a finding of the case carries the tag and its title or detail names every
text in "mentions"; wrong when findings with the tag exist but none names them all; missed when no finding has the
tag. Other tools' found lists have no findings, so their indicator column says "not compared".
For files, "wrong" means found at the planted path with a different SHA-256 (content_differs).
"""
import contextlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import test_accuracy_scoring as A  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.core import addons  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
acc, _ = addons.load_entry(ROOT, "accuracy_scoring")


class Finding:
    def __init__(self, tags, title="", detail=""):
        self.tags, self.title, self.detail = tags, title, detail


def truth(img, extra):
    t = A.truth_for(img)
    t["items"] += extra
    return t


IND = [{"id": "I1", "kind": "indicator", "tag": "fat_deleted", "mentions": ["gone plan.txt"],
        "label": "the deleted plan is reported"},
       {"id": "I2", "kind": "indicator", "tag": "fat_deleted", "mentions": ["never deleted.txt"],
        "label": "a file that was never deleted"},
       {"id": "I3", "kind": "indicator", "tag": "encrypted_files", "label": "encryption pattern"}]


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.img = A.fat_image()

    def test_format_accepts_and_checks_indicators(self):
        t = acc.check_truth(truth(self.img, IND))
        self.assertEqual(len(t["items"]), 8)
        for bad in ({"id": "X", "kind": "indicator"},                                  # no tag
                    {"id": "X", "kind": "indicator", "tag": "t", "mentions": "a"},      # not a list
                    {"id": "X", "kind": "indicator", "tag": "t", "path": "/a"}):        # unknown field
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                acc.check_truth(truth(self.img, [bad]))

    def test_found_missed_wrong(self):
        findings = [Finding(["disk", "fat_deleted"], "Deleted entries", "  /DOCS/?one plan.txt ... gone plan.txt")]
        s = acc.score(truth(self.img, IND), {"format": acc.FOUND_FORMAT, "tool": {"name": "x", "version": "1"},
                                             "image_sha256": "0" * 64, "items": []}, findings=findings)["indicator"]
        self.assertEqual((s["planted"], s["found"]), (3, 1))
        self.assertEqual(s["wrong"], ["I2"])
        self.assertEqual(s["missed"], ["I3"])
        self.assertTrue(s["attempted"])

    def test_other_tools_not_compared(self):
        s = acc.score(truth(self.img, IND), A.other_tool(self.img))["indicator"]
        self.assertFalse(s["attempted"])
        self.assertEqual(s["found"], 0)

    def test_files_wrong_is_content_differs(self):
        s = acc.score(truth(self.img, []), A.other_tool(self.img))["file"]
        self.assertEqual(s["wrong"], ["T2"])


class CaseTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        shutil.copytree(ROOT / "addons", self.base / "addons")
        self.case = cases.new_case(self.base)
        self.img = A.fat_image()
        cases.add_evidence(self.case, "f.img", self.img)
        (self.base / "gt.json").write_text(json.dumps(truth(self.img, IND)), encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(["--root", str(self.base), *argv])
        return code, out.getvalue()

    def test_score_case_uses_case_findings_and_sheet_says_so(self):
        self.assertEqual(self.cli("analyze", "--case", "T3B", "--evidence", "E001", "--addon", "disk")[0], 0)
        code, out = self.cli("score", "--case", "T3B", "--evidence", "E001", "--truth", str(self.base / "gt.json"))
        self.assertEqual(code, 0, out)
        res = json.loads((self.case.dir / "work" / "E001-accuracy-001.json").read_text(encoding="utf-8"))
        s = res["scores"]["ForensicsRE"]["indicator"]
        self.assertEqual((s["planted"], s["found"], s["missed"]), (3, 1, ["I3"]))
        self.assertEqual(s["wrong"], ["I2"])
        sheet = (self.case.dir / "work" / "E001-accuracy-001.md").read_text(encoding="utf-8")
        self.assertIn("planted actions", sheet)
        self.assertIn("I2 (a file that was never deleted)", sheet)
        self.assertIn("found / missed / wrong", sheet)
        self.assertIn("1 found, 1 missed, 1 wrong", out)

    def test_manifest(self):
        m = json.loads((ROOT / "addons" / "accuracy_scoring" / "addon.json").read_text(encoding="utf-8"))
        self.assertEqual(m["version"], "0.2.1")
        self.assertIn("indicator", m["note"])


if __name__ == "__main__":
    unittest.main()
