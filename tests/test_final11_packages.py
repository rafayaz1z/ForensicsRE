"""The journal of an RPM database in the SQLite form, and packages inside snaps (reva-final-11, gap G58). SQLite itself makes the files here and is the judge."""
import hashlib
import shutil
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from forensicsre.engines.scan import morepackages  # noqa: E402


def rows(raw):
    with closing(sqlite3.connect(":memory:")) as db:
        db.deserialize(raw)
        return db.execute("select id, blob from Packages order by id").fetchall()


class WalTests(unittest.TestCase):
    def setUp(self):
        box = tempfile.TemporaryDirectory()
        self.addCleanup(box.cleanup)
        self.box = Path(box.name)
        live, folder = self.box / "live.db", self.box / "sys/usr/lib/sysimage/rpm"
        folder.mkdir(parents=True)
        self.main, self.wal = folder / "rpmdb.sqlite", folder / "rpmdb.sqlite-wal"
        with closing(sqlite3.connect(live)) as db:
            db.execute("pragma page_size=4096")
            db.execute("pragma journal_mode=wal")
            db.execute("create table Packages(id integer primary key, blob blob)")
            db.executemany("insert into Packages values(?,?)", [(i, bytes([i]) * 3000) for i in range(1, 40)])
            db.commit()
            db.execute("pragma wal_checkpoint(truncate)")
            for i in range(40, 60):                                    # these stay in the journal
                db.execute("insert into Packages values(?,?)", (i, bytes([i]) * 2000))
                db.execute("delete from Packages where id=?", (i - 39,))
                db.commit()
            shutil.copyfile(live, self.main)
            shutil.copyfile(f"{live}-wal", self.wal)
            self.want = db.execute("select id, blob from Packages order by id").fetchall()

    def test_the_same_as_sqlite(self):
        before = [hashlib.sha256(p.read_bytes()).digest() for p in (self.main, self.wal)]
        joined, changes = morepackages.wal_joined(self.main, self.wal)
        self.assertEqual(changes, 20)
        self.assertEqual(rows(joined), self.want)
        self.assertEqual([hashlib.sha256(p.read_bytes()).digest() for p in (self.main, self.wal)], before)
        self.assertEqual(sorted(p.name for p in self.main.parent.iterdir()), ["rpmdb.sqlite", "rpmdb.sqlite-wal"])

    def test_only_finished_changes_count(self):
        whole = self.wal.read_bytes()
        self.wal.write_bytes(whole[:-100])                               # the last change was not written to its end
        joined, changes = morepackages.wal_joined(self.main, self.wal)
        self.assertEqual(changes, 19)
        self.assertEqual(rows(joined)[-1][0], 58)
        bad = bytearray(whole)
        bad[32 + 24 + 100] ^= 1                                          # the first page does not fit its sum
        self.wal.write_bytes(bytes(bad))
        self.assertEqual(morepackages.wal_joined(self.main, self.wal), (None, 0))

    def test_through_the_door(self):
        found, notes = morepackages.rpm(self.box / "sys")
        self.assertTrue(any("20 finished changes" in n for n in notes), notes)
        self.wal.write_bytes(b"something else" * 10)
        self.assertTrue(any("were not read: it has another form" in n for n in morepackages.rpm(self.box / "sys")[1]))


class InsideSnaps(unittest.TestCase):
    def test_python_and_npm_in_a_mounted_snap(self):
        with tempfile.TemporaryDirectory() as box:
            top = Path(box) / "snap/tool"
            for at, name, text in (("current/lib/python3.12/site-packages/old-3.dist-info", "METADATA", "Name: old\nVersion: 3\n"), ("current/usr/lib/node_modules/left/node_modules/@a/right", "package.json", '{"name": "@a/right", "version": "1.2"}'),
                                   ("current/usr/lib/node_modules/left", "package.json", '{"name": "left", "version": "2.0"}'), ("6/usr/lib/node_modules/former", "package.json", '{"name": "former", "version": "1"}')):
                (top / at).mkdir(parents=True, exist_ok=True)
                (top / at / name).write_text(text, encoding="utf-8")
            python, npm = morepackages.python(box)[0], morepackages.npm(box)[0]
        self.assertEqual([(p["name"], p["version"], p["where"]) for p in python], [("old", "3", "/snap/tool/current/lib/python3.12/site-packages")])
        self.assertEqual(sorted((p["name"], p["version"]) for p in npm), [("@a/right", "1.2"), ("left", "2.0")])      # the revision that is not in use is not counted


if __name__ == "__main__":
    unittest.main()
