"""analyze chooses the add-on by content, not by name (owner request 2026-12-14, gap G54 point 3).

Without --addon, `run.py analyze` reads the first bytes of the evidence (read only, the same check the chat helper
uses: forensicsre/helper/rules.py content_type): a picture goes to the Pictures add-on, a disk or volume image to the
Disk add-on, anything else to Programs and Malware (the old default). The file name is never used. An explicit
--addon always wins. The choice and its reason are printed and recorded in the custody log (analysis_started).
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
import image_builders as I  # noqa: E402
import test_accuracy_scoring as A  # noqa: E402
from forensicsre import cli  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


class ContentChoiceTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        shutil.copytree(ROOT / "addons", self.base / "addons")
        shutil.copytree(ROOT / "packs", self.base / "packs")
        self.case = cases.new_case(self.base)

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(["--root", str(self.base), *argv])
        return code, out.getvalue()

    def analyze(self, eid, *extra):
        return self.cli("analyze", "--case", "T3B", "--evidence", eid, *extra)

    def custody_addons(self):
        rows = [json.loads(l) for l in (self.case.dir / "custody.jsonl").read_text(encoding="utf-8").splitlines()]
        return [r["detail"] for r in rows if r["action"] == "analysis_started"]

    def test_jpeg_named_bin_goes_to_pictures(self):
        cases.add_evidence(self.case, "V1-0048.bin", I.jpeg(width=40, height=30))
        code, out = self.analyze("E001")
        self.assertEqual(code, 0, out)
        self.assertIn("Analyzing E001 with Pictures", out)
        self.assertIn("chosen by content", out)
        self.assertIn("jpeg", out)
        self.assertTrue((self.case.dir / "work" / "E001-pictures-001.json").exists())
        d = self.custody_addons()[-1]
        self.assertEqual(d["addon"]["id"], "pictures")
        self.assertEqual(d["addon_chosen_by"], "content")

    def test_disk_image_named_txt_goes_to_disk(self):
        cases.add_evidence(self.case, "notes.txt", A.fat_image())
        code, out = self.analyze("E001")
        self.assertEqual(code, 0, out)
        self.assertIn("with Disk images", out)
        self.assertTrue((self.case.dir / "work" / "E001-disk-001.json").exists())

    def test_program_and_unknown_go_to_programs(self):
        cases.add_evidence(self.case, "photo.jpg", b"MZ" + b"\x00" * 200)
        cases.add_evidence(self.case, "data.bin", b"plain words " * 50)
        for eid in ("E001", "E002"):
            code, out = self.analyze(eid)
            self.assertEqual(code, 0, out)
            self.assertIn("with Programs and Malware", out)
        self.assertEqual(self.custody_addons()[-1]["addon_chosen_by"], "content")

    def test_explicit_addon_wins(self):
        cases.add_evidence(self.case, "pic.bin", I.jpeg(width=40, height=30))
        code, out = self.analyze("E001", "--addon", "programs_malware")
        self.assertEqual(code, 0, out)
        self.assertIn("with Programs and Malware", out)
        self.assertNotIn("chosen by content", out)
        self.assertEqual(self.custody_addons()[-1]["addon_chosen_by"], "examiner")

    def test_disk_options_follow_the_content_choice(self):
        cases.add_evidence(self.case, "img.bin", A.fat_image())
        code, out = self.analyze("E001", "--carve", "--max-read-mib", "64")
        self.assertEqual(code, 0, out)
        self.assertIn("with Disk images", out)
        cases.add_evidence(self.case, "pic2.bin", I.jpeg(width=40, height=30))
        code, out = self.analyze("E002", "--carve")
        self.assertEqual(code, 2)
        self.assertIn("--carve works only with --addon disk", out)


if __name__ == "__main__":
    unittest.main()
