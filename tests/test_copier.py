"""Evidence copier, branch copy-01: raw image with MD5 and SHA-256, second read, unreadable sectors as zeros and listed,
refusals, custody. Only our own small files are copied here; no real disk is opened."""
import contextlib
import errno
import hashlib
import io
import json
import os
import random
import sys
import tempfile
import unittest
from collections import namedtuple
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.core import copier  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


class Flaky(copier.Source):
    """A source whose listed sectors cannot be read."""
    bad = ()
    later = None                     # bytes given by the second read

    def read_at(self, offset, length):
        for s in self.bad:
            if offset < (s + 1) * 512 and s * 512 < offset + length:
                raise OSError(errno.EIO, "Input/output error")
        data = super().read_at(offset, length)
        if self.later is not None and self.passes > 1:
            return self.later[offset:offset + length]
        return data


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name)
        self.src, self.dst = self.dir / "source.img", self.dir / "copy.dd"
        self.data = random.Random(5).randbytes(3 * 1024 * 1024 + 700)
        self.src.write_bytes(self.data)
        self.case = cases.new_case(self.dir / "base")

    def copy(self, **kw):
        return copier.copy(self.case, self.src, self.dst, **kw)

    def flaky(self, bad=(), later=None):
        cls = type("F", (Flaky,), {"bad": tuple(bad), "later": later})
        return mock.patch.object(copier, "Source", cls)

    def last(self):
        return self.case.custody.entries()[-1]


class CopyTests(Base):
    def test_every_size(self):
        for n, size in enumerate((0, 1, 511, 512, 513, copier.BLOCK - 1, copier.BLOCK, copier.BLOCK + 1, len(self.data))):
            with self.subTest(size=size):
                self.src.write_bytes(self.data[:size])
                self.dst = self.dir / f"c{n}.dd"
                r = self.copy()
                self.assertEqual(self.dst.read_bytes(), self.data[:size])
                self.assertEqual((r["md5"], r["sha256"]), (hashlib.md5(self.data[:size]).hexdigest(),
                                                           hashlib.sha256(self.data[:size]).hexdigest()))
                self.assertTrue(r["verified"])
                self.assertEqual(r["unreadable"], [])

    def test_source_is_only_read(self):
        before = (self.src.read_bytes(), self.src.stat().st_mtime_ns)
        flags = []
        real = os.open
        with mock.patch.object(copier.os, "open", lambda p, f, *a: flags.append((str(p), f)) or real(p, f, *a)):
            self.copy()
        mine = [f for p, f in flags if p == str(self.src.resolve())]
        self.assertTrue(mine)
        self.assertTrue(all(f & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC) == 0 for f in mine))
        self.assertEqual(before, (self.src.read_bytes(), self.src.stat().st_mtime_ns))

    def test_unreadable_sectors_are_zeros_and_listed(self):
        bad = [0, 7, 8, 9, 2047, 2048, 6144, 6145]
        want = bytearray(self.data)
        for s in bad:
            want[s * 512:(s + 1) * 512] = bytes(len(want[s * 512:(s + 1) * 512]))
        with self.flaky(bad):
            r = self.copy()
        self.assertEqual(self.dst.read_bytes(), bytes(want))
        self.assertEqual([(u["first"], u["last"]) for u in r["unreadable"]], [(0, 0), (7, 9), (2047, 2048), (6144, 6145)])
        self.assertEqual((r["unreadable_sectors"], r["unreadable_bytes"]), (8, 7 * 512 + 188))
        self.assertEqual(r["sha256"], hashlib.sha256(want).hexdigest())
        self.assertTrue(r["verified"])
        self.assertIn("Input/output error", r["unreadable"][0]["reason"])
        f = self.case.findings.all()[-1]
        self.assertIn("7 to 9", f.detail)
        self.assertEqual(f.severity, "medium")

    def test_second_read_differs(self):
        other = bytearray(self.data)
        other[1500000] ^= 1
        with self.flaky(later=bytes(other)):
            r = self.copy()
        self.assertFalse(r["verified"])
        self.assertEqual(r["differs_at"], 1500000)
        self.assertTrue(Path(str(self.dst) + ".unverified").exists())
        self.assertFalse(self.dst.exists())
        self.assertEqual(self.last()["action"], "copy_not_verified")

    def test_damaged_copy_is_noticed(self):
        real = copier._second_read

        def spoil(source, partial, *a):
            b = bytearray(partial.read_bytes())
            b[99] ^= 1
            partial.write_bytes(b)
            return real(source, partial, *a)
        with mock.patch.object(copier, "_second_read", spoil):
            r = self.copy()
        self.assertEqual((r["verified"], r["differs_at"]), (False, 99))

    def test_record(self):
        self.copy()
        started, done = self.case.custody.entries()[-2:]
        self.assertEqual((started["action"], done["action"]), ("copy_started", "copy_finished"))
        self.assertEqual(done["detail"]["sha256"], hashlib.sha256(self.data).hexdigest())
        self.assertEqual(done["detail"]["unreadable_sectors"], 0)
        self.assertTrue(self.case.custody.verify()[0])
        f = self.case.findings.all()[-1]
        self.assertTrue(f.not_checked)
        self.assertEqual(verdict_words(f.title + f.detail + " ".join(f.not_checked)), [])
        self.assertIn("real disk", " ".join(f.not_checked))


class RefuseTests(Base):
    def refuse(self, text, **kw):
        with self.assertRaises(ValueError) as cm:
            self.copy(**kw)
        self.assertIn(text, str(cm.exception))
        self.assertEqual(self.last()["action"], "copy_refused")
        self.assertFalse(Path(str(self.dst) + ".partial").exists())

    def test_destination_exists(self):
        self.dst.write_bytes(b"keep")
        self.refuse("exists")
        self.assertEqual(self.dst.read_bytes(), b"keep")
        self.dst = self.dir / "b.dd"
        (self.dir / "b.dd.partial").write_bytes(b"old")
        with self.assertRaises(ValueError):
            self.copy()
        self.assertEqual((self.dir / "b.dd.partial").read_bytes(), b"old")

    def test_source_as_destination(self):
        self.dst = self.src
        self.refuse("source")
        self.dst = self.dir / "sub" / ".." / "source.img"
        (self.dir / "sub").mkdir()
        self.refuse("source")
        self.dst = self.dir / "hard.img"
        os.link(self.src, self.dst)
        self.refuse("source")

    def test_too_little_space(self):
        with mock.patch.object(copier.shutil, "disk_usage", return_value=namedtuple("U", "total used free")(10, 0, 9)):
            self.refuse("space")

    def test_missing_folder_or_source_or_directory(self):
        self.dst = self.dir / "none" / "x.dd"
        self.refuse("folder")
        self.dst, self.src = self.dir / "y.dd", self.dir
        self.refuse("regular file")
        self.src = self.dir / "nothere"
        self.refuse("not found")

    def test_device_paths(self):
        self.src = "\\\\.\\PhysicalDrive0"
        self.refuse("device")
        self.src = "/dev/sda"
        self.refuse("device")
        self.src, self.dst = self.dir / "source.img", "\\\\.\\PhysicalDrive9"
        with self.assertRaises(ValueError):
            self.copy()

    def test_write_error_leaves_partial_and_says_so(self):
        real = os.write
        with mock.patch.object(copier.os, "write", side_effect=OSError(errno.ENOSPC, "No space left on device")):
            with self.assertRaises(OSError):
                self.copy()
        self.assertIs(os.write, real)
        self.assertEqual(self.last()["action"], "copy_failed")
        self.assertFalse(self.dst.exists())
        self.assertTrue(Path(str(self.dst) + ".partial").exists())

    def test_source_that_changes_size(self):
        class Shrinks(copier.Source):
            def read_at(self, offset, length):
                return super().read_at(offset, length)[:100]
        with mock.patch.object(copier, "Source", Shrinks), self.assertRaises(ValueError) as cm:
            self.copy()
        self.assertIn("shorter", str(cm.exception))
        self.assertEqual(self.last()["action"], "copy_failed")


class DeviceRuleTests(unittest.TestCase):
    """The rules for a Linux disk, with made-up facts: nothing in /dev is opened."""
    OK = {"read_only": True, "size": 1024, "mounted": [], "holders": [], "family": {"8:0", "8:1"}, "sector": 512}

    def problem(self, dest="9:9", **kw):
        return copier.device_rules(dict(self.OK, **kw), dest)

    def test_rules(self):
        self.assertIsNone(self.problem())
        self.assertIn("read-only", self.problem(read_only=False))
        self.assertIn("mounted", self.problem(mounted=["/dev/sda1 on /home"]))
        self.assertIn("in use", self.problem(holders=["dm-0"]))
        self.assertIn("on the source", self.problem(dest="8:1"))
        self.assertIn("size", self.problem(size=0))


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux: /sys layout with symbolic links")
class LinuxFactsTests(unittest.TestCase):
    def test_facts_from_a_made_up_sys_folder(self):
        from forensicsre.platform import linux
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            disk = t / "sys/devices/x/block/zz9"
            for folder, number, size in ((disk, "250:0", 100), (disk / "zz9p1", "250:1", 40), (disk / "zz9p2", "250:2", 50)):
                (folder / "holders").mkdir(parents=True)
                (folder / "ro").write_text("1\n")
                (folder / "size").write_text(f"{size}\n")
                (folder / "dev").write_text(number + "\n")
                if folder != disk:
                    (folder / "partition").write_text("1\n")
            (disk / "zz9p2/holders/dm-7").mkdir()
            (t / "sys/dev/block").mkdir(parents=True)
            for number, target in (("250:0", disk), ("250:1", disk / "zz9p1")):
                (t / "sys/dev/block" / number).symlink_to(target)
            (t / "mounts").write_text("proc /proc proc rw 0 0\n/dev/zz9p1 /mnt ext4 ro 0 0\n/dev/zz8 /o ext4 rw 0 0\n")
            for number, size in (("250:0", 51200), ("250:1", 20480)):
                f = linux.disk_facts_of(number, f"{t}/sys", f"{t}/mounts")
                self.assertEqual(f, {"read_only": True, "size": size, "mounted": ["/dev/zz9p1 on /mnt"], "holders": ["dm-7"],
                                     "family": {"250:0", "250:1", "250:2"}})


class CommandTests(Base):
    def test_cli(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(["--root", str(self.case.root), "copy", "--case", self.case.case_id, "--source", str(self.src),
                             "--dest", str(self.dst)])
            again = cli.main(["--root", str(self.case.root), "copy", "--case", self.case.case_id, "--source",
                              str(self.src), "--dest", str(self.dst)])
        text = out.getvalue()
        self.assertEqual((code, again), (0, 2), text)
        for must in (hashlib.sha256(self.data).hexdigest(), hashlib.md5(self.data).hexdigest(), "evidence add", "exists"):
            self.assertIn(must, text)
        work = json.loads(next((self.case.dir / "work").glob("copy-*.json")).read_text(encoding="utf-8"))
        self.assertTrue(work["result"]["verified"])


if __name__ == "__main__":
    unittest.main()
