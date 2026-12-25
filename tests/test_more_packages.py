"""va-11 (gap G58): snaps, Python packages, Debian packages, RPM database. Made-up systems in a temporary folder; real ones: docs/oracle/more-packages-2026-12-19.txt."""
import os
import sqlite3
import struct
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import test_second_lists as lists  # noqa: E402

from forensicsre import vulncheck  # noqa: E402
from forensicsre.engines.scan import cvedata, morepackages, snapparts  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
STATUS = """Package: libtoold1
Status: install ok installed
Source: toold (1:2.0-1)
Version: 1:2.0-1+b2

Package: gone
Status: deinstall ok config-files
Source: toold
Version: 0.1-1
"""


def head(**fields):
    tags = {"name": (1000, 6), "version": (1001, 6), "release": (1002, 6), "epoch": (1003, 4), "arch": (1022, 6)}
    index, store = b"", b""
    for key, value in fields.items():
        tag, kind = tags[key]
        if kind == 4:
            store += bytes(-len(store) % 4)
        index += struct.pack(">IIiI", tag, kind, len(store), 1)
        store += struct.pack(">I", value) if kind == 4 else value.encode() + b"\0"
    return struct.pack(">II", len(fields), len(store)) + index + store


def system(box):
    base = Path(box) / "system"
    for name, text in (("etc/os-release", 'ID=debian\nPRETTY_NAME="Debian test"\nVERSION_CODENAME=sid\n'), ("var/lib/dpkg/status", STATUS),
                       ("usr/lib/python3/dist-packages/some_pack-1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: Some_Pack\nVersion: 1.0\n\nVersion: 9 in the text\n"),
                       ("usr/lib/python3/dist-packages/old-3.egg-info", "Name: old\nVersion: 3\n"), ("usr/lib/python3/dist-packages/bad-1.dist-info/METADATA", "nothing"),
                       ("home/a/.local/lib/python3.14/site-packages/x-2.dist-info/METADATA", "Name: x\nVersion: 2\n")):
        (base / name).parent.mkdir(parents=True, exist_ok=True)
        (base / name).write_text(text, encoding="utf-8")
    folder = base / "usr/lib/sysimage/rpm"
    folder.mkdir(parents=True)
    with closing(sqlite3.connect(folder / "rpmdb.sqlite")) as db, db:
        db.execute("create table Packages(hnum integer primary key, blob blob)")
        db.executemany("insert into Packages(blob) values(?)", [(head(name="bash", version="5.2", release="1.el9", epoch=2, arch="x86_64"),), (head(name="gpg-pubkey", version="1"),), (b"\0\0\0\5",)])
    return base


class MorePackagesTests(unittest.TestCase):
    def setUp(self):
        box = tempfile.TemporaryDirectory()
        self.addCleanup(box.cleanup)
        self.box, self.base = Path(box.name), system(box.name)

    def test_python(self):
        rows, notes = morepackages.python(self.base)
        self.assertEqual([(r["name"], r["version"]) for r in rows], [("old", "3"), ("Some_Pack", "1.0"), ("x", "2")])
        self.assertIn("bad-1.dist-info", notes[0])

    def test_rpm(self):
        before = sorted(os.listdir(self.base / "usr/lib/sysimage/rpm"))
        rows, notes = morepackages.rpm(self.base)
        self.assertEqual(rows, [{"name": "bash", "version": "5.2", "release": "1.el9", "epoch": "2", "arch": "x86_64"}])
        self.assertEqual(notes, ["one package head could not be read"])
        self.assertEqual(sorted(os.listdir(self.base / "usr/lib/sysimage/rpm")), before)
        other = self.box / "old/var/lib/rpm"
        other.mkdir(parents=True)
        (other / "Packages").write_bytes(b"x")
        self.assertIn("Berkeley DB form", morepackages.rpm(self.box / "old")[1][0])  # vx-10: read now; this file is no database

    @unittest.skipIf(os.name == "nt", "needs symbolic links")
    def test_snaps(self):
        (self.base / "snap/tool/7/meta").mkdir(parents=True)
        (self.base / "snap/tool/7/meta/snap.yaml").write_text("name: tool\nversion: '1.5'\n", encoding="utf-8")
        os.symlink("7", self.base / "snap/tool/current")
        (self.base / "snap/packed").mkdir()
        os.symlink("3", self.base / "snap/packed/current")
        rows, notes = snapparts.read(self.base)
        self.assertEqual([(s["name"], s["version"], s["revision"]) for s in rows], [("packed", "", "3"), ("tool", "1.5", "7")])
        self.assertIn("neither mounted", notes[0])

    def test_debian_uses_the_version_of_the_source(self):
        self.assertEqual(morepackages.sources(STATUS), {("toold", "1:2.0-1"): ["libtoold1"]})
        path, _ = lists.build(self.box)
        with closing(cvedata.Index(path)) as x:
            got = morepackages.debian(x.db, STATUS, "sid")
            self.assertEqual(([r[2] for r in got["repaired"]], [r[2] for r in got["open"]]), (["CVE-2026-9001"], ["CVE-2026-9003", "TEMP-1"]))
            with self.assertRaisesRegex(ValueError, "nothing was compared"):
                morepackages.debian(x.db, STATUS, "resolute")

    def test_findings(self):
        path, _ = lists.build(self.box)
        case = cases.new_case(self.box / "c", "MORE")
        result = vulncheck.packages(case, ROOT, str(self.base), None, str(path))
        titles = [f.title for f in case.findings.all()]
        self.assertEqual(titles, ["Debian packages: 1 entries in 1 source packages are repaired in a newer package than the installed one",
                                  "Python packages: 1 of 3 are named in OSV's list (possible, based on the version)", "RPM packages: 1 installed, not compared"])
        self.assertIn("repaired in 1.2", case.findings.all()[1].detail)
        self.assertTrue(Path(result["report_path"]).is_file())
        with self.assertRaisesRegex(ValueError, "say what to compare with"):
            vulncheck.packages(case, ROOT, str(self.base), None, None)
        (self.base / "etc/os-release").write_text("ID=ubuntu\n", encoding="utf-8")
        self.assertIn("with --list only", "\n".join(vulncheck.packages(case, ROOT, str(self.base), None, str(path))["lines"]))


if __name__ == "__main__":
    unittest.main()
