"""vx-10 (gap G58): the older forms of the RPM database (Berkeley DB, ndb) and dnf module streams.

The files in tests/data/rpmdb were made in the Ubuntu VM by lab/vx10_make_rpmdbs.sh from 12 packages we built ourselves; rpm 6.0.1 reads
the same 12 packages from each (expected.txt is its own list).
"""
import random
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import cases  # noqa: E402
import test_second_lists as lists  # noqa: E402

from forensicsre import vulncheck  # noqa: E402
from forensicsre.engines.scan import morepackages  # noqa: E402

DATA = ROOT / "tests" / "data" / "rpmdb"
FILES = {"ndb": "Packages.db", "bdb": "Packages", "bdb16k": "Packages"}
MODULE = "[nodejs]\nname=nodejs\nstream=18\nprofiles=common\nstate=enabled\n\n[perl]\nname = perl\nstream = 5.32\nstate = disabled\n"


def rows(packages):
    return sorted(f"{p['name']} {p.get('epoch', '0')}:{p['version']}-{p['release']} {p['arch']}" for p in packages)


class Older(unittest.TestCase):
    def setUp(self):
        self.box = Path(tempfile.mkdtemp())
        self.expected = sorted(l for l in (DATA / "expected.txt").read_text(encoding="utf-8").splitlines() if l)

    def tearDown(self):
        shutil.rmtree(self.box, ignore_errors=True)

    def system(self, form, folder="var/lib/rpm", data=None):
        base = self.box / form
        (base / folder).mkdir(parents=True, exist_ok=True)
        (base / folder / FILES[form]).write_bytes(data if data is not None else (DATA / form / FILES[form]).read_bytes())
        return base

    def test_every_form_as_rpm_reads_it(self):
        self.assertEqual(len(self.expected), 12)
        for form in FILES:
            packages, notes = morepackages.rpm(self.system(form))
            self.assertEqual(rows(packages), self.expected, form)
            self.assertEqual(len(notes), 1, (form, notes))
            self.assertIn("with our own reader", notes[0])

    def test_files_are_not_changed(self):
        for form in FILES:
            base = self.system(form)
            before = (base / "var/lib/rpm" / FILES[form]).read_bytes()
            morepackages.rpm(base)
            self.assertEqual((base / "var/lib/rpm" / FILES[form]).read_bytes(), before)
            self.assertEqual(sorted(p.name for p in (base / "var/lib/rpm").iterdir()), [FILES[form]])

    def test_damage_is_named_never_a_crash(self):
        rng = random.Random(10)
        for form in FILES:
            good = (DATA / form / FILES[form]).read_bytes()
            for _ in range(150):
                bad = bytearray(good)
                for _ in range(rng.randint(1, 40)):
                    bad[rng.randrange(len(bad))] = rng.randrange(256)
                bad = bytes(bad[:rng.randint(0, len(bad))]) if rng.random() < 0.3 else bytes(bad)
                packages, notes = morepackages.rpm(self.system(form, data=bad))
                self.assertTrue(packages is None and notes or isinstance(packages, list), (form, notes))

    def test_broken_chain_and_wrong_check_value(self):
        data = bytearray((DATA / "ndb" / "Packages.db").read_bytes())
        slot = struct.unpack_from("<4sIII", data, 32)
        data[slot[2] * 16 + 20] ^= 0xFF                                # one byte inside the first package head
        _packages, notes = morepackages.rpm(self.system("ndb", data=bytes(data)))
        self.assertTrue(any("check value does not fit" in n for n in notes))
        data = bytearray((DATA / "bdb" / "Packages").read_bytes())
        size = struct.unpack_from("<I", data, 20)[0]
        for number in range(1, len(data) // size):                    # cut the first chain of overflow pages
            if data[number * size + 25] == 7:
                data[number * size + 16:number * size + 20] = struct.pack("<I", 0)
                data[number * size + 22:number * size + 24] = struct.pack("<H", 1)
                break
        packages, notes = morepackages.rpm(self.system("bdb", data=bytes(data)))
        self.assertTrue(any("chain of overflow pages is broken" in n for n in notes), notes)
        self.assertLess(len(packages), 12)

    def test_not_a_database(self):
        for form in FILES:
            packages, notes = morepackages.rpm(self.system(form, data=b"not a database at all, only text" * 10))
            self.assertIsNone(packages)
            self.assertIn("could not be read", notes[0])

    def test_modules(self):
        base = self.system("bdb")
        (base / "etc/dnf/modules.d").mkdir(parents=True)
        (base / "etc/dnf/modules.d/nodejs.module").write_text(MODULE, encoding="utf-8")
        self.assertEqual(morepackages.modules(base), [("nodejs", "18", "enabled", "common"), ("perl", "5.32", "disabled", "")])
        self.assertEqual(morepackages.modules(self.box), [])

    def test_finding(self):
        base = self.system("bdb", "usr/lib/sysimage/rpm") if "usr/lib/sysimage/rpm" in morepackages.RPM else self.system("bdb")
        (base / "etc/dnf/modules.d").mkdir(parents=True)
        (base / "etc/dnf/modules.d/nodejs.module").write_text(MODULE, encoding="utf-8")
        (base / "etc/os-release").write_text('ID="centos"\nVERSION_ID="7"\nPRETTY_NAME="CentOS Linux 7"\n', encoding="utf-8")
        path, _ = lists.build(self.box)
        case = cases.new_case(self.box / "c", "RPMOLD")
        vulncheck.check_more_packages(case, ROOT, str(base), str(path))
        found = next(f for f in case.findings.all() if f.title.startswith("RPM packages"))
        self.assertIn("12 installed", found.title)
        self.assertIn("read in the Berkeley DB form", found.detail)
        self.assertIn("nodejs:18 (enabled); perl:5.32 (disabled)", found.detail)
        self.assertNotIn("read in the", " ".join(found.not_checked))


if __name__ == "__main__":
    unittest.main()
