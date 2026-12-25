"""Demo build item 5 (docs/DEMO_PLAN.md): the "encrypted files" check of the disk add-on.

Three signs, each counted from the files the disk analysis extracted (never guessed for others):
  A. many files (at least 5) whose first 64 KiB have high entropy (7.2 bits per byte or more) and no known file header
     (ZIP, JPEG, PNG, PDF, gzip, 7z, ... have high entropy by design and are left out);
  B. at least half of those share one final extension (an "appended" extension when the name before it still has an
     extension, such as report.pdf.locked);
  C. a possible ransom note: a text-like file whose name matches note names and whose text has at least two note words,
     or any text file with at least three.
A finding only when A and (B or C): severity medium and confidence medium with all three, otherwise low. It is an
indicator, never proof: user-made encrypted containers or backups look the same. Small files (under 512 bytes) are
not judged. A summary line always gives the counts.
"""
import json
import random
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import fat_builders as F  # noqa: E402
import image_builders as I  # noqa: E402
from forensicsre.core import addons  # noqa: E402
from forensicsre.engines.disk import checks, encrypted  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
NOTE = b"Your files are encrypted. To decrypt them send 0.1 bitcoin to the address below. Use Tor Browser.\r\n" * 6


def rnd(n, seed):
    return random.Random(seed).randbytes(n)


def f(path, data, volume="V1"):
    return {"path": path, "size": len(data), "head": data[:encrypted.HEAD], "volume": volume}


def locked_set(n=8, ext=".locked"):
    return [f(f"/Docs/file{i}.pdf{ext}", rnd(3000, i)) for i in range(n)]


class EngineTests(unittest.TestCase):
    def test_all_three_signs(self):
        r = encrypted.assess(locked_set() + [f("/Docs/HOW_TO_DECRYPT.txt", NOTE), f("/Docs/plain.txt", b"hello " * 300)])
        self.assertEqual(len(r["high_no_header"]), 8)
        self.assertEqual(r["top_extension"], (".locked", 8))
        self.assertEqual(r["appended"], 8)
        self.assertEqual([n["path"] for n in r["notes"]], ["/Docs/HOW_TO_DECRYPT.txt"])
        ind = r["indicator"]
        self.assertEqual((ind["severity"], ind["confidence"]), ("medium", "medium"))
        self.assertIn("encrypted_files", ind["tags"])
        self.assertIn("not proof", ind["detail"])
        self.assertIn(".locked", ind["title"])
        self.assertTrue(ind["title"].endswith("a possible ransom note"))
        two = encrypted.assess(locked_set() + [f("/a/HOW_TO_DECRYPT.txt", NOTE), f("/b/HOW_TO_DECRYPT.txt", NOTE)])
        self.assertTrue(two["indicator"]["title"].endswith("2 possible ransom notes"))      # count, not "a"

    def test_known_formats_left_out(self):
        files = [f(f"/p/{i}.zip", b"PK\x03\x04" + rnd(3000, i)) for i in range(6)]
        files += [f(f"/p/{i}.jpg", b"\xff\xd8\xff\xe0" + rnd(3000, 50 + i)) for i in range(6)]
        files += [f(f"/p/{i}.png", b"\x89PNG\r\n\x1a\n" + rnd(3000, 90 + i)) for i in range(6)]
        r = encrypted.assess(files + [f("/p/HOW_TO_DECRYPT.txt", NOTE)])
        self.assertEqual(r["high_no_header"], [])
        self.assertEqual(r["known_format_high"], 18)
        self.assertIsNone(r["indicator"])

    def test_two_signs_low(self):
        r = encrypted.assess(locked_set())                                 # A and B, no note
        self.assertEqual((r["indicator"]["severity"], r["indicator"]["confidence"]), ("low", "low"))
        mixed = [f(f"/x/f{i}.{['a', 'b', 'c', 'd', 'e', 'g'][i]}", rnd(2000, i)) for i in range(6)]
        r = encrypted.assess(mixed + [f("/x/README.txt", NOTE)])           # A and C, no shared extension
        self.assertEqual(r["indicator"]["severity"], "low")

    def test_one_sign_no_finding(self):
        r = encrypted.assess([f(f"/x/f{i}.{i}", rnd(2000, i)) for i in range(6)])
        self.assertIsNone(r["indicator"])
        self.assertEqual(len(r["high_no_header"]), 6)
        self.assertIsNone(encrypted.assess(locked_set(4) + [f("/a/DECRYPT.txt", NOTE)])["indicator"])   # only 4

    def test_small_text_and_unread_files(self):
        r = encrypted.assess([f(f"/s/{i}.locked", rnd(300, i)) for i in range(9)]
                             + [f("/t/a.txt", b"the quick brown fox " * 400),
                                {"path": "/n/big.bin", "size": 10 ** 9, "head": None, "volume": "V1"}])
        self.assertEqual((r["small"], r["not_checked"], r["checked"]), (9, 1, 1))
        self.assertIsNone(r["indicator"])

    def test_readme_name_alone_is_not_a_note(self):
        r = encrypted.assess([f("/README.txt", b"Install with make install. " * 30),
                              f("/notes.txt", b"encrypted decrypt bitcoin ransom " * 5)])
        self.assertEqual([n["path"] for n in r["notes"]], ["/notes.txt"])     # three words, any name

    def test_summary_line(self):
        r = encrypted.assess(locked_set() + [f("/Docs/HOW_TO_DECRYPT.txt", NOTE)])
        line = encrypted.summary_line(r)
        for part in ("Encrypted-file check", "9 checked", "high entropy without a known file header 8", ".locked",
                     "possible ransom notes 1"):
            self.assertIn(part, line)


class AddonTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        shutil.copytree(ROOT / "addons", self.base / "addons")
        self.case = cases.new_case(self.base)

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def run_disk(self, img):
        cases.add_evidence(self.case, "d.img", img)
        module, manifest = addons.load_entry(ROOT, "disk")
        with cases.frozen_time():
            return module.run(self.case, "E001", root=self.base, manifest=manifest)

    def test_ransom_pattern_on_fat(self):
        b = F.FatImage("16")
        b.add_dir("/DOCS")
        for i in range(7):
            b.add_file(f"/DOCS/report{i}.docx.locked", rnd(2500, i))
        b.add_file("/DOCS/HOW_TO_DECRYPT.txt", NOTE)
        b.add_file("/DOCS/photo.jpg", I.jpeg())
        r = self.run_disk(b.build())
        self.assertIn("Encrypted-file check", r["summary_text"])
        fs = [x for x in self.case.findings.read()[0] if "encrypted_files" in x.tags]
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].severity, "medium")
        self.assertIn("/DOCS/report0.docx.locked", fs[0].detail)
        self.assertIn("/DOCS/HOW_TO_DECRYPT.txt", fs[0].detail)
        self.assertTrue(any("not extracted" in n for n in fs[0].not_checked))
        work = json.loads((self.case.dir / "work" / "E001-disk-001.json").read_text(encoding="utf-8"))
        self.assertEqual(len(work["encrypted_files"]["high_no_header"]), 7)
        self.assertNotIn('"head":', json.dumps(work["encrypted_files"]))      # no file bytes in the work file

    def test_ordinary_sample_no_finding(self):
        r = self.run_disk(F.sample().build())
        self.assertIn("Encrypted-file check", r["summary_text"])
        self.assertFalse([x for x in self.case.findings.read()[0] if "encrypted_files" in x.tags])

    def test_manifest_and_not_checked(self):
        m = json.loads((ROOT / "addons" / "disk" / "addon.json").read_text(encoding="utf-8"))
        self.assertEqual(m["version"], "0.9.0")
        self.assertIn("encrypted", m["note"])
        self.assertTrue(any("encrypted" in n for n in checks.ENCRYPTED_NOT_CHECKED))


if __name__ == "__main__":
    unittest.main()
