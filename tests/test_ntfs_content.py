"""NTFS file content (owner request 2026-12-14, demo build item 7): the unnamed $DATA stream of every file record read,
resident or non-resident (data runs, fragments, sparse runs, initialized size), hashed with SHA-256.

Rules (never a guess):
  * resident data: the bytes in the record;
  * non-resident: the runs in VCN order, sparse runs and bytes past the initialized size read as zeros (noted);
    runs that do not cover the file, or that point past the end of the volume, give "not read" with the reason;
  * compressed or encrypted $DATA: "not read" (noted, no hash);
  * $DATA continued in extension records ($ATTRIBUTE_LIST): read when those records were read, else "not read";
  * deleted (not in use) records: hashed too, with a note that the clusters may have been reused; never extracted;
  * named streams (alternate data streams) are counted, not read;
  * a read or time limit stops the content step: the rest is "not read" and the step is listed as not finished.
In-use files are extracted under the same caps as ext4 (500 files, 64 MiB, 32 MiB per file).
"""
import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import ntfs_builders as N  # noqa: E402
from forensicsre.core import addons  # noqa: E402
from forensicsre.engines.disk import ImageReader, checks, notchecked, ntfs  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CS = N.CS


def sha(b):
    return hashlib.sha256(b).hexdigest()


def pattern(n, seed=1):
    return bytes((i * 7 + seed) % 251 for i in range(n))


FRAG = pattern(5 * CS - 100, 2)
SPARSE = pattern(CS, 3) + bytes(2 * CS) + pattern(CS - 10, 4)
INIT = pattern(2 * CS, 5)
SPLIT = pattern(3 * CS + 17, 6)
DEL = pattern(CS + 5, 7)


def image():
    b = N.NtfsImage()
    b.add(".", is_dir=True, number=5, parent=5)
    b.add("report.docx", data=b"R" * 300, number=6)
    b.add("big.bin", data=bytes(range(256)) * 40, nonresident_data=True, number=7)
    b.add("Documents", is_dir=True, number=8)
    b.add("notes.txt", data=b"n", ads=("Zone.Identifier", b"[ZoneTransfer]\r\nZoneId=3\r\n"), number=9)
    b.add("frag.bin", data=FRAG, layout=[("data", 2), ("data", 3)], gap=3, number=10)
    b.add("sparse.bin", data=SPARSE, layout=[("data", 1), ("sparse", 2), ("data", 1)], number=11)
    b.add("init.bin", data=INIT, layout=[("data", 2)], init_size=CS + 100, number=12)
    b.add("packed.bin", data=pattern(CS), layout=[("data", 1)], data_flags=0x0001, number=13)
    b.add("secret.bin", data=pattern(CS), layout=[("data", 1)], data_flags=0x4000, number=14)
    b.add("split.bin", data=SPLIT, layout=[("data", 2), ("data", 2)], gap=1, split_to=40, number=15)
    b.add("deleted.bin", data=DEL, layout=[("data", 2)], in_use=False, number=16)
    b.add("empty.txt", data=b"", number=17)
    return b


def read(img, **kw):
    with ImageReader(data=img, **{k: kw.pop(k) for k in ("read_budget", "seconds") if k in kw}) as r:
        return ntfs.read_volume(r, **kw)


def rec(res, name):
    return next(r for r in res["records"] if r.get("names") and r["names"][0] == name)


class ContentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.img = image().build()
        cls.res = read(cls.img, max_records=64)

    def test_resident_and_single_run(self):
        self.assertEqual(rec(self.res, "report.docx")["sha256"], sha(b"R" * 300))
        self.assertEqual(rec(self.res, "report.docx")["content"], "read")
        self.assertEqual(rec(self.res, "big.bin")["sha256"], sha(bytes(range(256)) * 40))
        self.assertEqual(rec(self.res, "empty.txt")["sha256"], sha(b""))

    def test_fragments_in_order_without_slack(self):
        r = rec(self.res, "frag.bin")
        self.assertEqual(r["sha256"], sha(FRAG))
        self.assertEqual(r["content_size"], len(FRAG))

    def test_sparse_runs_read_as_zeros_with_note(self):
        r = rec(self.res, "sparse.bin")
        self.assertEqual(r["sha256"], sha(SPARSE))
        self.assertIn("sparse", r["content_note"])

    def test_bytes_past_initialized_size_are_zeros(self):
        r = rec(self.res, "init.bin")
        self.assertEqual(r["sha256"], sha(INIT[:CS + 100] + bytes(CS - 100)))
        self.assertIn("initialized", r["content_note"])

    def test_compressed_and_encrypted_not_read(self):
        for name, word in (("packed.bin", "compressed"), ("secret.bin", "encrypted")):
            with self.subTest(name=name):
                r = rec(self.res, name)
                self.assertNotIn("sha256", r)
                self.assertTrue(r["content"].startswith("not read"), r["content"])
                self.assertIn(word, r["content"])
        c = self.res["content"]
        self.assertEqual((c["compressed"], c["encrypted"]), (1, 1))

    def test_extension_record_followed_or_reported(self):
        self.assertEqual(rec(self.res, "split.bin")["sha256"], sha(SPLIT))
        short = read(self.img, max_records=20)                    # record 40 not read
        r = rec(short, "split.bin")
        self.assertNotIn("sha256", r)
        self.assertIn("extension", r["content"])

    def test_deleted_file_hashed_with_note_never_extracted(self):
        r = rec(self.res, "deleted.bin")
        self.assertEqual(r["sha256"], sha(DEL))
        self.assertIn("reused", r["content_note"])
        stored = []
        with ImageReader(data=self.img) as rd:
            res = ntfs.read_volume(rd, max_records=64, extract_to=lambda d, n: stored.append(d) or f"x/{n}")
        self.assertNotIn("extracted", rec(res, "deleted.bin"))
        self.assertNotIn(DEL, stored)
        self.assertIn(FRAG, stored)
        self.assertEqual({e["sha256"] for e in res["extracted"]}, {sha(d) for d in stored})

    def test_named_stream_counted_not_mixed_in(self):
        self.assertEqual(rec(self.res, "notes.txt")["sha256"], sha(b"n"))
        self.assertEqual(self.res["content"]["named_streams"], 1)

    def test_folders_have_no_hash(self):
        self.assertNotIn("sha256", rec(self.res, "Documents"))

    def test_run_past_volume_end_not_read(self):
        b2 = N.NtfsImage(total_sectors=1000)
        b2.data_area = 5000                                       # cluster far past the 1000-sector volume
        b2.add("far.bin", data=pattern(CS), layout=[("data", 1)], number=8)
        res = read(b2.build(), max_records=16)
        r = rec(res, "far.bin")
        self.assertNotIn("sha256", r)
        self.assertIn("past the end", r["content"])

    def test_read_limit_stops_content_step(self):
        res = read(self.img, max_records=64, read_budget=75_000)
        steps = [s["step"] for s in res["incomplete_steps"]]
        self.assertTrue(any("content" in s for s in steps), steps)
        self.assertTrue(any(r.get("content", "").startswith("not read (read") for r in res["records"]))

    def test_extraction_caps(self):
        with mock.patch.object(ntfs, "MAX_EXTRACT_FILES", 2):
            with ImageReader(data=self.img) as rd:
                res = ntfs.read_volume(rd, max_records=64, extract_to=lambda d, n: f"x/{n}")
        self.assertEqual(len(res["extracted"]), 2)
        self.assertTrue(any(r.get("extracted") == "not extracted (extraction limit reached)" for r in res["records"]))

    def test_listing_is_json_with_hashes(self):
        rows = ntfs.listing(self.res)
        text = json.dumps(rows)
        self.assertNotIn("_data", text)
        row = next(r for r in rows if r.get("names") == ["frag.bin"])
        self.assertEqual(row["sha256"], sha(FRAG))

    def test_not_checked_and_summary(self):
        lines = " ".join(notchecked.ntfs_lines([dict(self.res, where="the image")]))      # from the run since 0.8.2
        self.assertNotIn("no file contents", lines)
        self.assertIn("compressed (1) and encrypted (1)", lines)
        out = checks.ntfs_checks(self.res, "the image")
        line = next(s for s in out["summary_lines"] if "File contents" in s)
        self.assertIn("compressed 1", line)
        self.assertIn("encrypted 1", line)


class AddonTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        shutil.copytree(ROOT / "addons", self.base / "addons")
        self.case = cases.new_case(self.base)
        cases.add_evidence(self.case, "n.img", image().build())

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def test_disk_addon_hashes_extracts_and_scores(self):
        module, manifest = addons.load_entry(ROOT, "disk")
        with cases.frozen_time():
            r = module.run(self.case, "E001", root=self.base, manifest=manifest, ntfs_records=64)
        self.assertIn("File contents", r["summary_text"])
        work = self.case.dir / "work"
        rows = json.loads((work / "E001-disk-001-ntfs-V1.json").read_text(encoding="utf-8"))["records"]
        self.assertEqual(next(x for x in rows if x.get("path") == "/frag.bin")["sha256"], sha(FRAG))
        stored = next(x for x in rows if x.get("path") == "/frag.bin")["extracted"]
        self.assertEqual(sha((work / stored).read_bytes()), sha(FRAG))
        fin = next(e for e in self.case.custody.entries() if e["action"] == "analysis_finished")["detail"]
        self.assertGreaterEqual(fin["extracted_files"], 8)
        acc, _ = addons.load_entry(ROOT, "accuracy_scoring")
        found, _ = acc.found_from_case(self.case, "E001")
        by = {i["path"]: i for i in found["items"] if i["path"]}
        self.assertEqual(by["/frag.bin"]["sha256"], sha(FRAG))
        self.assertEqual(by["/deleted.bin"]["sha256"], sha(DEL))
        self.assertIsNone(by["/packed.bin"]["sha256"])

    def test_manifest(self):
        m = json.loads((ROOT / "addons" / "disk" / "addon.json").read_text(encoding="utf-8"))
        self.assertEqual(m["version"], "0.9.0")
        self.assertIn("content", m["note"])


if __name__ == "__main__":
    unittest.main()
