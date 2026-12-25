"""The "Not checked" lists say what is true for the run they belong to (owner report 2026-12-17, case DEMO-P1).

The lists were fixed texts: with --carve the summary still said "gaps and unpartitioned space were not searched
(carving comes later)", and findings of an image whose FAT and NTFS volumes were read said "the filesystems inside the
partitions were not read". Two kinds of mistake are tested: saying less than was done (the contradiction) and saying
more than was done (a limit reached, a volume skipped, a file system carving does not cover).
"""
import json
import re
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import disk_builders as D  # noqa: E402
import ext4_builders as X  # noqa: E402
import fat_builders as F  # noqa: E402
import image_builders as I  # noqa: E402
import ntfs_builders as N  # noqa: E402
from forensicsre.core import addons, timeline  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402
from test_carve import a_zip  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
EXTRA_WORDS = ("recovered", "recover", "restored", "fake", "real", "safe", "clean", "malicious", "proof", "genuine")
OLD = ("comes later", "unless the examiner changed it", "the filesystems inside the partitions were not read",
       "It was not searched.", "filesystems not read")


def fat_volume(delete=True):
    b = F.FatImage("16")
    b.add_file("/KEEP.TXT", b"keep this text\n" * 60)
    b.add_file("/OUT.ZIP", a_zip())
    b.add_file("/PIC.PNG", I.png(width=20, height=20))
    if delete:
        b.delete("/PIC.PNG")
    return b.build()


def disk_image(*vols, gap=4096, last=None):
    """An MBR disk: each (type, bytes) is one partition, then `gap` sectors of unpartitioned space with a PNG in it."""
    parts, body, at = [], [], 2048
    for ptype, data in vols:
        n = -(-len(data) // 512)
        parts.append((ptype, at, n))
        body.append((at, data))
        at += n
    img = bytearray(D.mbr_image(parts, size_sectors=at + gap))
    for start, data in body:
        img[start * 512:start * 512 + len(data)] = data
    if gap:
        png = I.png()
        img[(at + 8) * 512:(at + 8) * 512 + len(png)] = png
    return bytes(img)


class NotCheckedCase(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        shutil.copytree(ROOT / "addons", self.base / "addons")
        self.case = cases.new_case(self.base)
        self.n = 0

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def run_disk(self, data, **kw):
        self.n += 1
        eid = f"E{self.n:03d}"
        cases.add_evidence(self.case, f"d{self.n}.img", data)
        module, manifest = addons.load_entry(ROOT, "disk")
        with cases.frozen_time():
            module.run(self.case, eid, root=self.base, manifest=manifest, **kw)
        fs = [f for f in self.case.findings.read()[0] if f.evidence_id == eid]
        for f in fs:
            text = f.title + "\n" + f.detail + "\n" + "\n".join(f.not_checked)
            self.assertTrue(f.not_checked, f.title)
            for old in OLD:
                self.assertNotIn(old, text, f.title)
            cleaned = re.sub(r"not proof", " ", text, flags=re.I)
            bad = set(verdict_words(cleaned)) | {w for w in EXTRA_WORDS if re.search(rf"\b{w}\b", cleaned, re.I)}
            self.assertEqual(sorted(bad), [], f.title)
        return fs

    @staticmethod
    def tagged(fs, tag):
        return next(f for f in fs if tag in f.tags)

    def lines(self, fs, tag="summary"):
        return self.tagged(fs, tag).not_checked

    def line(self, fs, start, tag="summary"):
        hits = [n for n in self.lines(fs, tag) if n.startswith(start)]
        self.assertEqual(len(hits), 1, self.lines(fs, tag))
        return hits[0]


class CarveOnAndOffTests(NotCheckedCase):
    def image(self):
        return disk_image((0x06, fat_volume()), (0x07, N.sample().build()), (0x83, X.sample().build()))

    def test_with_carve_the_summary_says_what_carving_searched(self):
        fs = self.run_disk(self.image(), carve=True)
        gap = self.line(fs, "unpartitioned space:")
        self.assertIn("carving searched", gap)
        self.assertIn("JPEG, PNG, GIF, PDF and ZIP", gap)
        self.assertIn("deleted partitions", gap)
        self.assertIn("under 1 MiB", gap)
        free = self.line(fs, "FAT free clusters")
        self.assertIn("carving searched", free)
        self.assertFalse([n for n in self.lines(fs) if "carving was not run" in n or n.startswith("carving not run")])

    def test_without_carve_the_summary_says_not_searched(self):
        fs = self.run_disk(self.image())
        self.assertIn("not searched", self.line(fs, "unpartitioned space:"))
        self.assertIn("carving was not run", self.line(fs, "unpartitioned space:"))
        self.assertIn("not searched", self.line(fs, "FAT free clusters"))
        self.assertTrue([n for n in self.lines(fs) if n.startswith("carving not run")])
        self.assertFalse([n for n in self.lines(fs) if "carving searched" in n])

    def test_ntfs_and_ext_free_space_is_never_called_searched(self):
        for carve in (True, False):
            with self.subTest(carve=carve):
                fs = self.run_disk(self.image(), carve=carve)
                for start in ("NTFS free space", "ext free space"):
                    self.assertIn("not searched", self.line(fs, start))

    def test_gap_finding(self):
        on = self.tagged(self.run_disk(self.image(), carve=True), "unallocated_gap")
        self.assertIn("Carving searched it", on.detail)
        self.assertIn("1 possible file", on.detail)
        self.assertFalse([n for n in on.not_checked if n == "the contents of this space"])
        self.assertTrue([n for n in on.not_checked if "other than possible JPEG, PNG, GIF, PDF and ZIP" in n])
        off = self.tagged(self.run_disk(self.image()), "unallocated_gap")
        self.assertIn("was not searched in this run", off.detail)
        self.assertIn("the contents of this space", off.not_checked)

    def test_every_finding_agrees_that_volumes_were_read(self):
        for carve in (True, False):
            fs = self.run_disk(self.image(), carve=carve)
            for tag in ("summary", "unallocated_gap", "exfiltration"):
                with self.subTest(tag=tag, carve=carve):
                    text = self.line(fs, "filesystems:", tag)
                    for part in ("FAT16 in partition MBR 1", "NTFS in partition MBR 2", "in partition MBR 3"):
                        self.assertIn(part, text)
                    self.assertNotIn("not read: partition", text)

    def test_exfil_finding_names_what_carving_could_add(self):
        on = self.tagged(self.run_disk(self.image(), carve=True), "exfiltration").not_checked
        self.assertTrue([n for n in on if "only ZIP archives" in n], on)
        off = self.tagged(self.run_disk(self.image()), "exfiltration").not_checked
        self.assertTrue([n for n in off if "unused space was not searched for archives" in n], off)

    def test_deleted_fat_entries(self):
        on = "\n".join(self.tagged(self.run_disk(self.image(), carve=True), "fat_deleted").not_checked)
        self.assertIn("carving searched", on)
        off = "\n".join(self.tagged(self.run_disk(self.image()), "fat_deleted").not_checked)
        self.assertNotIn("carving searched", off)

    def test_carving_finding_names_ntfs_and_ext_only_when_present(self):
        with_both = "\n".join(self.lines(self.run_disk(self.image(), carve=True), "carving"))
        self.assertIn("NTFS and ext", with_both)
        fat_only = "\n".join(self.lines(self.run_disk(disk_image((0x06, fat_volume())), carve=True), "carving"))
        self.assertNotIn("NTFS", fat_only)
        self.assertIn("slack space", fat_only)


class NeverMoreThanWasDoneTests(NotCheckedCase):
    def test_carving_stopped_by_the_read_limit(self):
        fs = self.run_disk(disk_image((0x83, b"\0" * 512 * 2048), gap=8192), carve=True, max_read_mib=1)
        gap = self.line(fs, "unpartitioned space:")
        self.assertIn("only in part or not at all", gap)
        self.assertNotIn("searched all", gap)
        g = self.tagged(fs, "unallocated_gap")
        self.assertIn("stopped", g.detail)
        self.assertNotIn("Carving searched it", g.detail)

    def test_region_records_say_if_they_were_searched_to_the_end(self):
        self.run_disk(disk_image((0x83, b"\0" * 512 * 2048), gap=8192), carve=True, max_read_mib=1)
        self.run_disk(disk_image((0x06, fat_volume())), carve=True)
        work = self.case.dir / "work"
        for name, want in (("E001-disk-001.json", False), ("E002-disk-001.json", True)):
            regions = json.loads((work / name).read_text(encoding="utf-8"))["carving"]["regions"]
            self.assertIs(all(r["complete"] for r in regions), want)

    def test_unread_partition_is_named(self):
        img = disk_image((0x06, fat_volume()), (0x07, b"\0" * 512 * 64), (0x82, b"\0" * 512 * 64))
        for carve in (True, False):
            text = self.line(self.run_disk(img, carve=carve), "filesystems:")
            self.assertIn("FAT16 in partition MBR 1", text)
            self.assertRegex(text, r"not read: .*partition MBR 2.*partition MBR 3")

    def test_no_filesystem_read(self):
        fs = self.run_disk(disk_image((0x82, b"\0" * 512 * 64)), carve=True)
        self.assertIn("none was read", self.line(fs, "filesystems:"))
        self.assertFalse([n for n in self.lines(fs) if n.startswith(("FAT", "NTFS", "ext"))])

    def test_fat_type_without_a_fat_volume_gives_no_fat_lines(self):
        fs = self.run_disk(disk_image((0x06, b"\0" * 512 * 64)))
        self.assertFalse([n for n in self.lines(fs) if n.startswith("FAT")])

    def test_no_gap_listed(self):
        fs = self.run_disk(disk_image((0x06, fat_volume()), gap=0), carve=True)
        gaps = [f for f in fs if "unallocated_gap" in f.tags]
        text = self.line(fs, "unpartitioned space:")
        if not gaps:
            self.assertNotIn("carving searched", text)
        self.assertIn("under 1 MiB", text)

    def test_volume_image_has_no_gap_line(self):
        fs = self.run_disk(fat_volume(), carve=True)
        self.assertFalse([n for n in self.lines(fs) if n.startswith("unpartitioned space:")])
        self.assertIn("FAT16 in the whole image", self.line(fs, "filesystems:"))

    def test_raw_image(self):
        raw = b"\x00\x11" * 65536
        on = self.lines(self.run_disk(raw, carve=True))
        self.assertTrue([n for n in on if n.startswith("the whole image:") and "carving searched" in n], on)
        off = self.lines(self.run_disk(raw))
        self.assertTrue([n for n in off if n.startswith("the whole image:") and "not searched" in n], off)

    def test_nothing_to_carve_is_not_called_searched(self):
        img = bytearray(1024 * 1024)
        img[:512] = D.fat_boot_sector()
        img[0:11] = b"\xeb\x76\x90EXFAT   "
        struct.pack_into("<H", img, 510, 0xAA55)
        fs = self.run_disk(bytes(img), carve=True)
        self.assertFalse([n for n in self.lines(fs) if "carving searched" in n], self.lines(fs))

    def test_file_contents_line_counts_extracted_files(self):
        fs = self.run_disk(disk_image((0x06, fat_volume())))
        text = self.line(fs, "file contents:")
        self.assertIn("first 64 KiB", text)
        self.assertIn("2 of 2", text)


class RecordLimitTests(NotCheckedCase):
    def image(self):
        return disk_image((0x07, N.sample().build()))

    def test_limit_reached(self):
        fs = self.run_disk(self.image(), ntfs_records=30)
        text = self.line(fs, "NTFS records:")
        self.assertIn("only the first 30 of 64", text)
        self.assertIn("limit 30", text)
        self.assertIn("first 30 of 64 MFT records", self.line(fs, "filesystems:", "unallocated_gap"))

    def test_limit_not_reached(self):
        fs = self.run_disk(self.image(), ntfs_records=5000)
        text = self.line(fs, "NTFS records:")
        self.assertIn("all 64", text)
        self.assertNotIn("only the first", text)
        self.assertIn("$LogFile", text)

    def test_default_limit(self):
        self.assertIn("all 64", self.line(self.run_disk(self.image()), "NTFS records:"))

    def test_volume_findings_use_their_own_volume(self):
        fs = self.run_disk(self.image(), ntfs_records=30)
        for f in fs:
            if "ntfs" in f.tags:
                self.assertTrue([n for n in f.not_checked if "only the first 30 of 64" in n], f.title)


class OtherListsTests(NotCheckedCase):
    def timeline(self, offset=None):
        with cases.frozen_time():
            timeline.build(self.case, offset)
        return [f for f in self.case.findings.read()[0] if f.source == "timeline"][-1].not_checked

    def test_timeline_without_ntfs_or_local_times(self):
        self.run_disk(X.sample().build())
        lines = "\n".join(self.timeline())
        self.assertNotIn("NTFS", lines)
        self.assertNotIn("local times without a zone", lines)

    def test_timeline_with_ntfs_gives_the_numbers(self):
        self.run_disk(disk_image((0x07, N.sample().build())), ntfs_records=30)
        lines = "\n".join(self.timeline())
        self.assertIn("30 of 64", lines)
        self.assertNotIn("unless the examiner changed", lines)

    def test_timeline_local_offset(self):
        self.run_disk(fat_volume())
        self.assertIn("were not converted", "\n".join(self.timeline()))
        self.assertIn("+05:00", "\n".join(self.timeline("+05:00")))

    def test_custody_mode_does_not_say_filesystems_not_read(self):
        self.run_disk(fat_volume())
        e = next(x for x in self.case.custody.entries() if x["action"] == "analysis_started")
        self.assertNotIn("not read", e["detail"]["mode"])
        self.assertIn("read-only", e["detail"]["mode"])

    def test_accuracy_list_follows_the_run(self):
        module, _ = addons.load_entry(ROOT, "accuracy_scoring")
        fat = module.not_checked({"volumes": {"fat": 1, "ntfs": 0, "ext": 0}, "carving": "not run"}, 0, 2)
        self.assertFalse([n for n in fat if "NTFS" in n or "read from files made outside" in n], fat)
        self.assertTrue([n for n in fat if "2 planted carved files" in n and "carving was not run" in n], fat)
        both = module.not_checked({"volumes": {"fat": 0, "ntfs": 1, "ext": 0}, "carving": "run"}, 1, 2)
        self.assertTrue([n for n in both if "made outside ForensicsRE" in n])
        self.assertTrue([n for n in both if "NTFS" in n])
        self.assertFalse([n for n in both if "FAT" in n or "carving was not run" in n], both)


if __name__ == "__main__":
    unittest.main()
