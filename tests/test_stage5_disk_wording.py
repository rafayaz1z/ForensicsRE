"""Session 2026-12-13c, task 1: wording of the disk add-on's FAT and NTFS findings.

* a count of one takes the singular noun ("1 entry", "1 byte", "1 sector per cluster", "1 record");
* the cross-link finding states what the structure shows, not that a file's content "is wrong";
* "an NTFS boot sector" (not "a NTFS").
"""
import re
import sys
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fat_builders as F  # noqa: E402
import ntfs_builders as N  # noqa: E402

NOW = datetime(2026, 12, 13, 12, 0, 0)
# "1" as a whole number followed by a plural noun: always a grammar slip in the module's own wording.
ONE_PLURAL = re.compile(r"(?<![\w.,])1 (entries|bytes|sectors|records|clusters|files|folders|chains|names|times)\b")


def fat_text(img):
    from forensicsre.engines.disk import ImageReader, checks, fat
    with ImageReader(data=img, read_budget=1 << 30) as r:
        res = fat.read_volume(r, now=NOW)
    out = checks.fat_checks(res, "the whole image")
    return out, "\n".join([*out["summary_lines"], *(i["title"] + "\n" + i["detail"] for i in out["indicators"])])


def ntfs_text(img):
    from forensicsre.engines.disk import ImageReader, checks, ntfs
    with ImageReader(data=img, read_budget=1 << 30) as r:
        res = ntfs.read_volume(r)
    out = checks.ntfs_checks(res, "the whole image")
    return out, "\n".join([*out["summary_lines"], *(i["title"] + "\n" + i["detail"] for i in out["indicators"])])


class PluralTests(unittest.TestCase):
    def test_fat_counts_of_one(self):
        b = F.FatImage("16", spc=1)
        b.add_file("/ONE.TXT", b"x", times={"created": (2022, 1, 2, 0, 0, 0), "modified": (2021, 1, 1, 0, 0, 0)})
        b.add_file("/GONE.TXT", b"y")
        b.delete("/GONE.TXT")
        b.fat2_differs(cluster=300)
        _, text = fat_text(b.build())
        self.assertEqual(ONE_PLURAL.findall(text), [], text)
        self.assertIn("FAT1 and FAT2 differ in 1 entry", text)
        self.assertIn("Unusual time stamps: 1 entry", text)
        self.assertIn("1 sector per cluster", text)
        self.assertIn("1 byte,", text)                     # deleted entry row: "1 byte, first cluster ..."

    def test_fat_extracted_one_byte(self):
        from forensicsre.engines.disk import ImageReader, checks, fat
        b = F.FatImage("12")
        b.add_file("/ONE.TXT", b"x")
        with ImageReader(data=b.build(), read_budget=1 << 30) as r:
            res = fat.read_volume(r, extract_to=lambda data, n: f"V1-{n:04d}.bin", now=NOW)
        out = checks.fat_checks(res, "the whole image")
        text = "\n".join(i["detail"] for i in out["indicators"])
        self.assertIn("(1 byte, SHA-256", text)
        self.assertEqual(ONE_PLURAL.findall(text), [], text)

    def test_fat_counts_above_one_stay_plural(self):
        b = F.FatImage("16", spc=2)
        b.add_file("/A.TXT", b"ab", times={"created": (2022, 1, 2, 0, 0, 0), "modified": (2021, 1, 1, 0, 0, 0)})
        b.add_file("/B.TXT", b"cd", times={"created": (2022, 1, 2, 0, 0, 0), "modified": (2021, 1, 1, 0, 0, 0)})
        _, text = fat_text(b.build())
        self.assertIn("Unusual time stamps: 2 entries", text)
        self.assertIn("2 sectors per cluster", text)

    def test_ntfs_counts_of_one(self):
        b = N.NtfsImage()
        b.add("stomped.exe", data=b"M", si=(N.T(2015, 1, 1, frac=0),) * 4, fn=N.T(2024, 6, 1, 12, 0, 0))
        b.add("gone.txt", data=b"G", in_use=False)
        out, text = ntfs_text(b.build())
        self.assertIn("times disagree: 1 record", text)
        self.assertIn("size 1 byte", text)
        self.assertEqual(ONE_PLURAL.findall(text), [], text)


class CrossLinkWordingTests(unittest.TestCase):
    def test_states_what_the_structure_shows(self):
        b = F.FatImage("16")
        b.add_file("/A.BIN", b"A" * 700)
        b.add_file("/B.BIN", b"B" * 700)
        b.crosslink("/A.BIN", "/B.BIN")
        out, text = fat_text(b.build())
        detail = next(i["detail"] for i in out["indicators"] if i["id"] == "fat_cross_link")
        self.assertIn("Two chains use the same cluster, so the content read for at least one of these files may not "
                      "be that file's own data", detail)
        self.assertNotIn("is wrong", text)


class ArticleTests(unittest.TestCase):
    def test_an_ntfs_boot_sector(self):
        from forensicsre.engines.disk import checks
        self.assertEqual(checks.article("NTFS"), "an")
        self.assertEqual(checks.article("FAT16"), "a")
        self.assertEqual(checks.article("exFAT"), "an")


if __name__ == "__main__":
    unittest.main()
