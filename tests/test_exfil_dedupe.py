"""Possible exfiltration traces: one archive found twice is listed once (owner request 2026-12-14, branch exfil-dedupe).

A deleted archive and a carved archive are the same file when
  * both have a SHA-256 and the hashes are equal (NTFS deleted records are hashed), or
  * the carved file starts at the byte where the deleted entry's data starts (FAT: its first cluster) and has the
    deleted entry's size.
Such a pair becomes one row "deleted, by name; also carved at byte N (...)" with both sources; the carved copy is
not listed again. Counts in the title and in the work file count it once.
"""
import io
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import fat_builders as F  # noqa: E402
from forensicsre.core import addons  # noqa: E402
from forensicsre.engines.disk import exfil  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def zipb(name="a.txt"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(name, "data " * 400)
    return buf.getvalue()


class EngineTests(unittest.TestCase):
    def test_same_start_and_size(self):
        r = exfil.assess([], deleted=[{"path": "/x.zip", "volume": "V2", "size": 2000, "start": 4096}],
                         carved=[{"offset": 4096, "type": "zip", "length": 2000, "sha256": "ab" * 32}])
        self.assertEqual(len(r["archives"]), 1)
        a = r["archives"][0]
        self.assertEqual(a["sources"], ["deleted entry", "carving"])
        self.assertIn("also carved at byte 4,096", a["how"])
        self.assertIn("same start and size", a["how"])
        self.assertTrue(r["indicator"]["title"].startswith("Possible exfiltration traces: 1 archive "))

    def test_same_hash(self):
        r = exfil.assess([], deleted=[{"path": "/a/b.zip", "volume": "V1", "size": 10, "sha256": "cd" * 32}],
                         carved=[{"offset": 999, "type": "zip", "length": 10, "sha256": "cd" * 32}])
        self.assertEqual(len(r["archives"]), 1)
        self.assertIn("same SHA-256", r["archives"][0]["how"])

    def test_no_merge_when_different(self):
        r = exfil.assess([], deleted=[{"path": "/x.zip", "volume": "V2", "size": 2000, "start": 4096},
                                      {"path": "/y.zip", "volume": "V2", "size": 10, "sha256": "11" * 32}],
                         carved=[{"offset": 4096, "type": "zip", "length": 1999, "sha256": "ab" * 32},
                                 {"offset": 8192, "type": "zip", "length": 10, "sha256": "22" * 32}])
        self.assertEqual(len(r["archives"]), 4)
        self.assertFalse(any(a.get("sources") == ["deleted entry", "carving"] for a in r["archives"]))

    def test_one_carved_file_merges_once(self):
        r = exfil.assess([], deleted=[{"path": "/x.zip", "volume": "V2", "size": 50, "start": 0},
                                      {"path": "/x copy.zip", "volume": "V2", "size": 50, "start": 0}],
                         carved=[{"offset": 0, "type": "zip", "length": 50, "sha256": "ab" * 32}])
        self.assertEqual(len(r["archives"]), 2)
        self.assertEqual(sum(1 for a in r["archives"] if "also carved" in a["how"]), 1)


class DiskAddonTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        shutil.copytree(ROOT / "addons", self.base / "addons")
        self.case = cases.new_case(self.base)

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def test_deleted_and_carved_fat_archive_listed_once(self):
        b = F.FatImage("16")
        b.add_dir("/DOCS")
        b.add_file("/DOCS/keep.txt", b"keep " * 100)
        b.add_file("/staged archive.zip", zipb())
        b.delete("/staged archive.zip")
        cases.add_evidence(self.case, "d.img", b.build())
        mod, man = addons.load_entry(ROOT, "disk")
        with cases.frozen_time():
            res = mod.run(self.case, "E001", root=ROOT, manifest=man, carve=True)
        fs = [f for f in self.case.findings.read()[0] if "exfiltration" in (f.tags or [])]
        self.assertEqual(len(fs), 1, res["summary_text"])
        d = fs[0].detail
        self.assertIn("staged archive.zip", d)
        self.assertIn("also carved at byte", d)
        self.assertNotIn("\n  carved at byte", d)
        self.assertIn(": 1 archive ", fs[0].title)


if __name__ == "__main__":
    unittest.main()
