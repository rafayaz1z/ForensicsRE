"""Demo build item 2 (docs/DEMO_PLAN.md): full NTFS folder paths from parent record numbers; record limit as an option.

Each $FILE_NAME holds the record number and sequence number of its parent folder. The reader walks these references
up to the root folder (record 5) and builds "/folder/sub/name". It never guesses:
  * a parent that was not read (record limit, read stop) gives no path, only the part that is known and the reason;
  * a parent whose sequence number differs from the reference (the record was reused) gives no path;
  * a parent that is not a folder, a loop, a name with "/" or an empty name, or a path deeper than the limit
    gives no path;
  * a deleted (not in use) parent folder whose sequence still matches is used, and the path says so in a note.
The long (Win32 or POSIX) name is used, never the DOS 8.3 name when another exists.
`run.py analyze --addon disk --ntfs-records N` reads N records instead of 200 (default unchanged); the value is in
custody and a change is stated in the summary finding.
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
import ntfs_builders as N  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.core import addons  # noqa: E402
from forensicsre.engines.disk import ImageReader, ntfs  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def tree():
    """$MFT 0, root 5, /Docs (20), /Docs/2024 (21), /Docs/2024/a.txt (22), deleted /Docs/gone.txt (23),
    reused-parent file (24), deleted folder /Old (25) with a file inside (26), a loop (30, 31), a file whose parent is
    a file (32), a long name with a DOS name (33), a name with a slash (34), a file under folder 60 (35), folder 60."""
    b = N.NtfsImage(mft_records=64)
    b.add(".", is_dir=True, number=5, parent=5)
    b.add("Docs", is_dir=True, number=20)
    b.add("2024", is_dir=True, number=21, parent=20)
    b.add("a.txt", data=b"a", number=22, parent=21)
    b.add("gone.txt", data=b"g", number=23, parent=20, in_use=False, seq=2)
    b.add("orphan.txt", data=b"o", number=24, parent=20, parent_seq=7)
    b.add("Old", is_dir=True, number=25, in_use=False)
    b.add("left.txt", data=b"l", number=26, parent=25, in_use=False)
    b.add("loopA", is_dir=True, number=30, parent=31)
    b.add("loopB", is_dir=True, number=31, parent=30)
    b.add("under-file.txt", data=b"u", number=32, parent=22)
    b.add("Long Report Name.docx", data=b"r", number=33, parent=20, extra_fn="LONGRE~1.DOC")
    b.add("bad/name.txt", data=b"b", number=34, parent=20)
    b.add("deep.txt", data=b"d", number=35, parent=60)
    b.add("Far", is_dir=True, number=60)
    return b.build()


def read(img, **kw):
    with ImageReader(data=img) as r:
        return ntfs.read_volume(r, **kw)


def rec(res, number):
    return next(r for r in res["records"] if r["number"] == number)


class PathTests(unittest.TestCase):
    def setUp(self):
        self.res = read(tree())

    def test_defaults_unchanged(self):
        self.assertEqual(ntfs.MAX_RECORDS, 200)

    def test_root_and_nested_paths(self):
        self.assertEqual(rec(self.res, 5)["path"], "/")
        self.assertEqual(rec(self.res, 0)["path"], "/$MFT")
        self.assertEqual(rec(self.res, 20)["path"], "/Docs")
        self.assertEqual(rec(self.res, 21)["path"], "/Docs/2024")
        self.assertEqual(rec(self.res, 22)["path"], "/Docs/2024/a.txt")
        self.assertIsNone(rec(self.res, 22)["path_problem"])
        self.assertEqual(rec(self.res, 60)["path"], "/Far")
        self.assertEqual(rec(self.res, 35)["path"], "/Far/deep.txt")

    def test_long_name_not_dos_name(self):
        self.assertEqual(rec(self.res, 33)["path"], "/Docs/Long Report Name.docx")

    def test_deleted_file_in_existing_folder(self):
        r = rec(self.res, 23)
        self.assertEqual(r["path"], "/Docs/gone.txt")
        d = next(d for d in self.res["deleted"] if d["number"] == 23)
        self.assertEqual(d["path"], "/Docs/gone.txt")

    def test_reused_parent_gives_no_path(self):
        r = rec(self.res, 24)
        self.assertIsNone(r["path"])
        self.assertIn("sequence", r["path_problem"])
        self.assertEqual(r["path_partial"], "<record 20, sequence 7>/orphan.txt")

    def test_deleted_parent_folder_used_with_note(self):
        r = rec(self.res, 26)
        self.assertEqual(r["path"], "/Old/left.txt")
        self.assertIn("record 25", r["path_note"])
        self.assertIn("not in use", r["path_note"])

    def test_loop_parent_not_folder_and_slash_name(self):
        for n, word in ((30, "loop"), (31, "loop"), (32, "not a folder"), (34, "/")):
            with self.subTest(record=n):
                r = rec(self.res, n)
                self.assertIsNone(r["path"])
                self.assertIn(word, r["path_problem"])

    def test_parent_beyond_records_read(self):
        res = read(tree(), max_records=40)
        r = rec(res, 35)
        self.assertIsNone(r["path"])
        self.assertIn("record 60", r["path_problem"])
        self.assertIn("not read", r["path_problem"])
        self.assertEqual(r["path_partial"], "<record 60>/deep.txt")
        self.assertEqual(rec(read(tree(), max_records=64), 35)["path"], "/Far/deep.txt")

    def test_summary_counts_and_listing(self):
        p = self.res["paths"]
        named = [r for r in self.res["records"] if r.get("names")]
        self.assertEqual(p["named_records"], len(named))
        self.assertEqual(p["complete"] + p["without_path"], p["named_records"])
        self.assertEqual(p["without_path"], 5)            # 24, 30, 31, 32, 34
        rows = {r["number"]: r for r in ntfs.listing(self.res)}
        self.assertEqual(rows[22]["path"], "/Docs/2024/a.txt")
        self.assertIn("path_problem", rows[24])

    def test_no_root_record(self):
        b = N.NtfsImage(mft_records=64)
        b.add("x.txt", data=b"x", number=20)              # parent 5 does not exist (empty record)
        r = rec(read(b.build()), 20)
        self.assertIsNone(r["path"])
        self.assertIn("record 5", r["path_problem"])

    def test_old_samples_still_read(self):
        res = read(N.sample().build())
        self.assertTrue(res["ok"], res["error"])
        for r in res["records"]:
            if r.get("names"):
                self.assertIn("path", r)


class OracleFindingTests(unittest.TestCase):
    """Found by lab/ntfs_paths_oracle.py against ntfsls on Ubuntu (2026-12-14)."""

    def test_fixup_stride_is_512_bytes_whatever_the_sector_size(self):
        # NTFS puts the update sequence number at the end of every 512-byte block of a record, also on volumes with
        # 4,096-byte sectors (mkntfs -s 4096). The old reader used the sector size and read no record there.
        b = N.NtfsImage(mft_records=64)
        n = b.add("a.txt", data=b"a")
        img = b.build()
        off = b.record_offset(n)
        r = ntfs.parse_record(img[off:off + N.RS], n, 4096)
        self.assertEqual(r["state"], "in use", r["problems"])
        self.assertEqual(r["names"], ["a.txt"])

    def test_deleted_folder_sequence_one_higher_is_the_deletion(self):
        # Freeing a record adds 1 to its sequence number. A folder that is not in use with exactly reference + 1
        # was deleted, not reused: the path is given with a note.
        b = N.NtfsImage(mft_records=64)
        b.add(".", is_dir=True, number=5, parent=5)
        b.add("Old", is_dir=True, number=20, in_use=False, seq=2)
        b.add("deep.txt", data=b"d", number=21, parent=20, parent_seq=1, in_use=False)
        b.add("Gone", is_dir=True, number=22, in_use=False, seq=3)
        b.add("x.txt", data=b"x", number=23, parent=22, parent_seq=1, in_use=False)
        b.add("Live", is_dir=True, number=24, seq=2)
        b.add("y.txt", data=b"y", number=25, parent=24, parent_seq=1)
        res = read(b.build())
        r = rec(res, 21)
        self.assertEqual(r["path"], "/Old/deep.txt")
        self.assertIn("deleted", r["path_note"])
        for n in (23, 25):                                   # +2 when not in use, +1 when in use: reused
            with self.subTest(record=n):
                self.assertIsNone(rec(res, n)["path"])
                self.assertIn("reused", rec(res, n)["path_problem"])


class OptionTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        shutil.copytree(ROOT / "addons", self.base / "addons")
        self.case = cases.new_case(self.base)
        cases.add_evidence(self.case, "n.img", tree())

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def run_disk(self, **kw):
        module, manifest = addons.load_entry(ROOT, "disk")
        with cases.frozen_time():
            return module.run(self.case, "E001", root=self.base, manifest=manifest, **kw)

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(["--root", str(self.base), *argv])
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue() + err.getvalue()

    def started(self):
        return next(e for e in self.case.custody.entries() if e["action"] == "analysis_started")["detail"]

    def test_default_record_limit_recorded(self):
        r = self.run_disk()
        self.assertEqual(self.started()["ntfs_records"], {"value": 200, "default": 200, "changed": False})
        self.assertNotIn("NTFS record limit changed", r["summary_text"])
        listing = json.loads((self.case.dir / "work" / "E001-disk-001-ntfs-V1.json").read_text(encoding="utf-8"))
        paths = {row["number"]: row.get("path") for row in listing["records"]}
        self.assertEqual(paths[22], "/Docs/2024/a.txt")

    def test_option_changes_limit_and_is_stated(self):
        r = self.run_disk(ntfs_records=40)
        self.assertEqual(self.started()["ntfs_records"], {"value": 40, "default": 200, "changed": True})
        self.assertIn("NTFS record limit changed by the examiner: 40 records (default 200)", r["summary_text"])
        s = next(f for f in self.case.findings.read()[0] if "summary" in f.tags)
        self.assertIn("limits-changed", s.tags)
        self.assertIn("paths", r["summary_text"])

    def test_deleted_finding_shows_paths(self):
        self.run_disk()
        f = next(f for f in self.case.findings.read()[0] if "ntfs_deleted" in f.tags)
        self.assertIn("/Docs/gone.txt", f.detail)

    def test_bad_values_refused(self):
        module, manifest = addons.load_entry(ROOT, "disk")
        before = len(self.case.custody.entries())
        for v in (0, -1, 10 ** 9, True, 2.5):
            with self.subTest(v=v), self.assertRaises(ValueError):
                module.run(self.case, "E001", root=self.base, manifest=manifest, ntfs_records=v)
        self.assertEqual(len(self.case.custody.entries()), before)

    def test_cli(self):
        code, out = self.cli("analyze", "--case", "T3B", "--evidence", "E001", "--addon", "disk",
                             "--ntfs-records", "64")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.started()["ntfs_records"]["value"], 64)
        code, out = self.cli("analyze", "--case", "T3B", "--evidence", "E001", "--addon", "disk",
                             "--ntfs-records", "0")
        self.assertEqual(code, 2, out)
        code, out = self.cli("analyze", "--case", "T3B", "--evidence", "E001", "--addon", "pictures",
                             "--ntfs-records", "64")
        self.assertEqual(code, 2, out)
        self.assertIn("only with --addon disk", out)

    def test_manifest(self):
        m = json.loads((ROOT / "addons" / "disk" / "addon.json").read_text(encoding="utf-8"))
        self.assertEqual(m["version"], "0.9.0")
        self.assertIn("--ntfs-records", m["note"])


if __name__ == "__main__":
    unittest.main()
