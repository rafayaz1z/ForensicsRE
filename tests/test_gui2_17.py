"""GUI v2 round 3, item 3a (branch gui2-17): deleted file recovery, engine and run.py recover.

Rules tested: a deleted file is copied only when the space it last used is free now (FAT: every cluster of the
contiguous run is 0 in the FAT; NTFS: resident content in a record not reused, or every cluster free in $Bitmap; ext:
an inode marked deleted that still holds size and block map, every block free in the block bitmap); otherwise a
reason is given and nothing is written. Recovered copies go only into the case work folder, with SHA-256, a finding
and a files_recovered custody entry; the evidence is never written to; a changed listing or evidence refuses."""
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ext4_builders as X  # noqa: E402
import fat_builders as F  # noqa: E402
import ntfs_builders as N  # noqa: E402
from gui2test import GONE, PNG, V2Case, custody_actions, demo_image, findings, run_cli  # noqa: E402

from forensicsre.engines.disk import ext4, fat, ntfs  # noqa: E402
from forensicsre.engines.disk import recover as R  # noqa: E402
from forensicsre.engines.disk.reader import ImageReader  # noqa: E402

SECRET = b"S" * 1500


def fat_listing(img):
    with ImageReader(data=img) as r:
        return fat.read_volume(r, base=0)["listing"]


def fat_entry_bytes(img, first, value, fat16=True):
    """A copy of a FAT16 image with FAT entry `first` set to value in every FAT copy (another file took it)."""
    b = bytearray(img)
    bps, res, nfats, fsz = struct.unpack_from("<H", b, 11)[0], struct.unpack_from("<H", b, 14)[0], b[16], \
        struct.unpack_from("<H", b, 22)[0]
    for i in range(nfats):
        struct.pack_into("<H", b, (res + i * fsz) * bps + first * 2, value)
    return bytes(b)


class FatEngine(unittest.TestCase):
    def test_free_clusters_recovered_with_low_confidence(self):
        img = F.sample().build()
        e = next(x for x in fat_listing(img) if x.get("deleted") and x["path"].endswith("ecret plan.txt"))
        with ImageReader(data=img) as r:
            res = R.FatVolume(r, 0).recover(e)
        self.assertEqual(res["state"], R.RECOVERED)
        self.assertEqual(res["confidence"], "low")
        self.assertEqual(res["_data"], SECRET)
        self.assertEqual(res["sha256"], hashlib.sha256(SECRET).hexdigest())
        self.assertIn("possibly overwritten", R.RECOVERED)
        self.assertIn("not proof", res["honesty"])

    def test_cluster_in_use_refused(self):
        img = F.sample().build()
        e = next(x for x in fat_listing(img) if x.get("deleted") and x["path"].endswith("ecret plan.txt"))
        img2 = fat_entry_bytes(img, e["first_cluster"] + 1, 0xFFFF)
        with ImageReader(data=img2) as r:
            res = R.FatVolume(r, 0).recover(e)
        self.assertEqual(res["state"], R.NOT_RECOVERED)
        self.assertIn("in use", res["why"])
        self.assertNotIn("_data", res)
        self.assertNotIn("sha256", res)

    def test_live_dir_and_empty_entries_refused(self):
        img = F.sample().build()
        live = next(x for x in fat_listing(img) if x["path"] == "/README.TXT")
        with ImageReader(data=img) as r:
            v = R.FatVolume(r, 0)
            self.assertEqual(v.recover(live)["state"], R.NOT_HERE)
            self.assertIn("size 0", v.recover({"deleted": True, "size": 0, "first_cluster": 5})["why"])
            self.assertIn("outside", v.recover({"deleted": True, "size": 10, "first_cluster": 10 ** 7})["why"])
            self.assertEqual(v.recover({"deleted": True, "is_dir": True})["state"], R.NOT_HERE)


class NtfsEngine(unittest.TestCase):
    def read(self, img):
        with ImageReader(data=img) as r:
            res = ntfs.read_volume(r, base=0)
        return {next(iter(x.get("names") or [None])): x for x in ntfs.listing(res)}

    def test_resident_deleted_recovered_medium(self):
        img = N.sample().build()
        rec = self.read(img)["gone.txt"]
        with ImageReader(data=img) as r:
            res = R.NtfsVolume(r, 0, rec["number"]).recover(rec["number"])
        self.assertEqual(res["state"], R.RECOVERED)
        self.assertEqual(res["confidence"], "medium")
        self.assertEqual(res["_data"], b"G" * 50)

    def test_live_record_refused(self):
        img = N.sample().build()
        rec = self.read(img)["report.docx"]
        with ImageReader(data=img) as r:
            res = R.NtfsVolume(r, 0, rec["number"]).recover(rec["number"])
        self.assertEqual(res["state"], R.NOT_HERE)
        self.assertIn("in use", res["why"])

    def test_nonresident_needs_bitmap_free(self):
        b = N.sample()
        b.add("big gone.bin", data=bytes(range(256)) * 20, nonresident_data=True, in_use=False)
        img = b.build()
        rec = self.read(img)["big gone.bin"]
        with ImageReader(data=img) as r:
            res = R.NtfsVolume(r, 0, rec["number"]).recover(rec["number"])
        self.assertEqual(res["state"], R.NOT_HERE)            # no $Bitmap in this image: cannot be checked
        self.assertIn("$Bitmap", res["why"])

    def test_nonresident_free_recovered_and_used_refused(self):
        data = bytes(range(256)) * 20
        for byte, want in ((0x00, R.RECOVERED), (0xFF, R.NOT_RECOVERED)):
            b = N.sample()
            b.add("big gone.bin", data=data, nonresident_data=True, in_use=False)
            b.add("$Bitmap", data=bytes([byte]) * (b.total // N.SPC // 8), number=6)
            img = b.build()
            rec = self.read(img)["big gone.bin"]
            with ImageReader(data=img) as r:
                res = R.NtfsVolume(r, 0, rec["number"]).recover(rec["number"])
            self.assertEqual(res["state"], want, res)
            if want == R.RECOVERED:
                self.assertEqual(res["_data"], data)
                self.assertEqual(res["confidence"], "low")
            else:
                self.assertIn("in use", res["why"])


class ExtEngine(unittest.TestCase):
    def leftover(self, img, name):
        with ImageReader(data=img) as r:
            res = ext4.read_volume(r, base=0)
        return next(d for d in res["deleted"] if d.get("name") == name)

    def test_ext4_cleared_inode_not_recoverable_here(self):
        b = X.sample()
        b.file("/docs/gone.txt", b"gone gone\n" * 50)
        b.delete("/docs/gone.txt")
        img = b.build()
        lo = self.leftover(img, "gone.txt")
        with ImageReader(data=img) as r:
            res = R.ExtVolume(r, 0).recover(lo)
        self.assertEqual(res["state"], R.NOT_HERE)
        self.assertIn("size 0", res["why"])
        self.assertIn("ext4", res["why"])

    def keep_map(self):
        """An ext2-style deletion: links 0 and a deletion time, but size and block map kept."""
        b = X.sample(extents=False)
        data = b"kept kept\n" * 300
        b.file("/docs/kept.txt", data)
        ino = b.paths["/docs/kept.txt"]
        parent, nm = b._parent("/docs/kept.txt")
        b.paths.pop("/docs/kept.txt")
        next(e for e in b.dirs[parent] if e[1] == ino and e[0] == nm)[3] = True
        b.inodes[ino]["links"] = 0
        b.inodes[ino]["dtime"] = b.t + 50
        return b, ino, data

    def test_kept_block_map_and_free_blocks_recovered(self):
        b, ino, data = self.keep_map()
        img = b.build()
        lo = self.leftover(img, "kept.txt")
        with ImageReader(data=img) as r:
            res = R.ExtVolume(r, 0).recover(lo)
        self.assertEqual(res["state"], R.RECOVERED, res)
        self.assertEqual(res["_data"], data)
        self.assertEqual(res["confidence"], "low")

    def test_kept_block_map_but_blocks_in_use_refused(self):
        b, ino, data = self.keep_map()
        img = bytearray(b.build())
        bb = b.bitmaps[0][0]
        img[bb * b.bs:(bb + 1) * b.bs] = b"\xff" * b.bs      # every block marked in use
        lo = self.leftover(bytes(img), "kept.txt")
        with ImageReader(data=bytes(img)) as r:
            res = R.ExtVolume(r, 0).recover(lo)
        self.assertEqual(res["state"], R.NOT_RECOVERED, res)
        self.assertIn("in use", res["why"])

    def test_inode_in_use_refused(self):
        b = X.sample()
        b.file("/docs/a.txt", b"a" * 100)
        b.hardlink("/docs/b.txt", "/docs/a.txt")
        b.delete("/docs/a.txt")                               # the builder clears the inode; put it back as in use
        ino = b.inodes[next(i for p, i in b.paths.items() if p == "/docs/b.txt")]
        ino.update(links=1, dtime=0, data=b"a" * 100, size=100)
        img = b.build()
        lo = self.leftover(img, "a.txt")
        with ImageReader(data=img) as r:
            res = R.ExtVolume(r, 0).recover(lo)
        self.assertEqual(res["state"], R.NOT_HERE)
        self.assertIn("in use", res["why"])


class Cli(V2Case):
    """run.py recover on our own FAT16 image (demo_image: two deleted files, both recoverable)."""

    def setUp(self):
        super().setUp()
        self.img = self.tmp / "demo.img"
        self.img.write_bytes(demo_image())
        self.img_sha = hashlib.sha256(self.img.read_bytes()).hexdigest()
        run_cli(self.root, "init", "--case-id", "RC-1", "--examiner", "T", "--title", "Recover", "--authorized")
        run_cli(self.root, "evidence", "add", str(self.img), "--case", "RC-1")
        self.case = self.root / "cases" / "RC-1"

    def analyse(self):
        self.assertEqual(run_cli(self.root, "analyze", "--case", "RC-1", "--evidence", "E001")[0], 0)

    def test_refused_before_analysis(self):
        code, out = run_cli(self.root, "recover", "--case", "RC-1", "--evidence", "E001", "--all")
        self.assertEqual(code, 2)
        self.assertIn("no disk analysis yet", out)
        self.assertNotIn("files_recovered", custody_actions(self.root, "RC-1"))

    def test_recover_all_into_work_folder(self):
        self.analyse()
        before = set(p.relative_to(self.root) for p in self.root.rglob("*") if p.is_file())
        code, out = run_cli(self.root, "recover", "--case", "RC-1", "--evidence", "E001", "--all")
        self.assertEqual(code, 0, out)
        self.assertIn("2 of 2 recovered", out)
        self.assertIn("possibly overwritten", out)
        new = sorted(p.relative_to(self.root) for p in self.root.rglob("*") if p.is_file()
                     and p.relative_to(self.root) not in before)
        for p in new:                                          # only inside the case folder
            self.assertEqual(p.parts[:2], ("cases", "RC-1"), p)
        work = json.loads((self.case / "work" / "E001-recover-001.json").read_text(encoding="utf-8"))
        got = {r["path"]: r for r in work["results"]}
        gone = next(r for p, r in got.items() if p.endswith("one plan.txt"))
        self.assertEqual((self.case / "work" / gone["stored_as"]).read_bytes(), GONE)
        self.assertEqual(gone["sha256"], hashlib.sha256(GONE).hexdigest())
        pic = next(r for p, r in got.items() if p.endswith("IC.PNG"))
        self.assertEqual((self.case / "work" / pic["stored_as"]).read_bytes(), PNG)
        self.assertEqual(hashlib.sha256(self.img.read_bytes()).hexdigest(), self.img_sha)   # evidence unchanged
        entry = [json.loads(x) for x in (self.case / "custody.jsonl").read_text(encoding="utf-8").splitlines()][-1]
        self.assertEqual(entry["action"], "files_recovered")
        self.assertEqual(entry["detail"]["outputs"][gone["stored_as"]]["sha256"], gone["sha256"])
        f = next(x for x in findings(self.root, "RC-1") if x["source"] == "recovery")
        self.assertIn("possibly overwritten", f["title"])
        self.assertIn(gone["sha256"], f["detail"])
        self.assertEqual(run_cli(self.root, "custody", "verify", "--case", "RC-1")[0], 0)

    def test_by_path_and_unknown_path(self):
        self.analyse()
        lst = json.loads((self.case / "work" / "E001-disk-001-fat-V1.json").read_text(encoding="utf-8"))
        gone = next(e["path"] for e in lst["entries"] if e.get("deleted") and e["path"].endswith("one plan.txt"))
        code, out = run_cli(self.root, "recover", "--case", "RC-1", "--evidence", "E001", "--path", gone)
        self.assertEqual(code, 0, out)
        self.assertIn("1 of 1 recovered", out)
        code, out = run_cli(self.root, "recover", "--case", "RC-1", "--evidence", "E001", "--path", "/DOCS/alpha report.txt")
        self.assertEqual(code, 2)
        self.assertIn("no deleted file entry", out)
        code, out = run_cli(self.root, "recover", "--case", "RC-1", "--evidence", "E001")
        self.assertEqual(code, 2)

    def test_clusters_in_use_not_claimed(self):
        self.analyse()
        lst = json.loads((self.case / "work" / "E001-disk-001-fat-V1.json").read_text(encoding="utf-8"))
        gone = next(e for e in lst["entries"] if e.get("deleted") and e["path"].endswith("one plan.txt"))
        # the same image with that file's first cluster taken by another file, registered as a new case
        img2 = self.tmp / "reused.img"
        img2.write_bytes(fat_entry_bytes(self.img.read_bytes(), gone["first_cluster"], 0xFFFF))
        run_cli(self.root, "init", "--case-id", "RC-2", "--examiner", "T", "--title", "Reused", "--authorized")
        run_cli(self.root, "evidence", "add", str(img2), "--case", "RC-2")
        self.assertEqual(run_cli(self.root, "analyze", "--case", "RC-2", "--evidence", "E001")[0], 0)
        code, out = run_cli(self.root, "recover", "--case", "RC-2", "--evidence", "E001", "--path", gone["path"])
        self.assertEqual(code, 0, out)
        self.assertIn("0 of 1 recovered", out)
        self.assertIn("in use", out)
        self.assertFalse((self.root / "cases" / "RC-2" / "work" / "E001-recover-001").exists())

    def test_changed_listing_refused(self):
        self.analyse()
        p = self.case / "work" / "E001-disk-001-fat-V1.json"
        p.write_text(p.read_text(encoding="utf-8").replace("gone", "Gone"), encoding="utf-8", newline="\n")
        code, out = run_cli(self.root, "recover", "--case", "RC-1", "--evidence", "E001", "--all")
        self.assertEqual(code, 2)
        self.assertIn("has changed since the analysis wrote it", out)
        self.assertFalse((self.case / "work" / "E001-recover-001.json").exists())

    def test_changed_evidence_refused(self):
        self.analyse()
        self.img.chmod(0o644)
        data = bytearray(self.img.read_bytes())
        data[-1] ^= 1
        self.img.write_bytes(bytes(data))
        code, out = run_cli(self.root, "recover", "--case", "RC-1", "--evidence", "E001", "--all")
        self.assertEqual(code, 2)
        self.assertIn("changed since it was registered", out)
        self.assertIn("recovery_refused", custody_actions(self.root, "RC-1"))

    def test_bad_case_id_and_listing_name(self):
        self.analyse()
        code, out = run_cli(self.root, "recover", "--case", "RC-1", "--evidence", "E001", "--all",
                            "--listing", "..\\..\\x.json")
        self.assertEqual(code, 2)
        self.assertIn("is not a volume listing", out)


if __name__ == "__main__":
    unittest.main()
