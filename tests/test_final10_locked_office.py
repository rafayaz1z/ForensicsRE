"""Office files locked with a password (reva-final-10, gap G71). The files are our own (lab/locked_office_samples.py); msoffcrypto-tool read all 14 as we do."""
import random
import struct
import sys
import tarfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from forensicsre.engines.binary import nested  # noqa: E402
from forensicsre.engines.binary.locked import Secrets  # noqa: E402
from forensicsre.engines.document import examine, locked_office, ole  # noqa: E402

with tarfile.open(ROOT / "tests" / "data" / "final10" / "locked_office.tar.xz") as tar:
    FILES = {m.name: tar.extractfile(m).read() for m in tar.getmembers() if m.isfile()}


def look(name, *passwords):
    secrets = Secrets(passwords)
    return examine.examine(FILES[name], "ole", name, secrets), secrets


def ids(res):
    return {s["id"]: s for s in res["signs"]}


class OldBookTests(unittest.TestCase):
    def test_built_in_password_needs_nobody(self):
        for kind in ("xor", "rc4", "api40", "api128"):
            with self.subTest(kind):
                res, secrets = look(f"{kind}-0.xls")
                signs = ids(res)
                self.assertIn("built_in_password", signs)
                self.assertEqual(signs["built_in_password"]["severity"], "medium")
                self.assertTrue(any(k.startswith("xlm_") or k == "excel4" for k in signs), signs.keys())
                self.assertTrue(res["code"])
                self.assertEqual(secrets.opened, 0)

    def test_given_password(self):
        want = look("xor-0.xls")[0]["code"]
        for kind in ("xor", "rc4", "api40", "api128"):
            with self.subTest(kind):
                res, secrets = look(f"{kind}-1.xls", "wrong", "Lab-Pass 1")
                self.assertEqual(res["code"], want)
                self.assertEqual(ids(res)["encrypted"]["severity"], "info")
                self.assertEqual(secrets.opened, 1)
                self.assertNotIn("Lab-Pass", repr(res))

    def test_wrong_password_is_said(self):
        for passwords in ((), ("wrong",)):
            res, _ = look("rc4-1.xls", *passwords)
            self.assertEqual(res["code"], [])
            self.assertIn("was not read", ids(res)["encrypted"]["title"])
            self.assertIn("no password", ids(res)["encrypted"]["where"][0])


class NewFileTests(unittest.TestCase):
    def test_the_file_inside_is_looked_into(self):
        for name, passwords in (("agile-0.xlsm", ()), ("standard128-0.xlsm", ()), ("standard256-1.xlsm", ("Lab-Pass 1",)), ("agile-1.xlsm", ("Lab-Pass 1",))):
            with self.subTest(name):
                res, secrets = look(name, *passwords)
                (_title, inner), = res["members"]
                self.assertEqual(inner[:4], b"PK\3\4")
                nodes = nested.examine_members(FILES[name], res["members"], [], secrets)["nodes"]
                self.assertIn("Excel", " ".join(n["headline"] or "" for _d, n in nested.walk(nodes)))

    def test_not_opened(self):
        res, _ = look("agile-1.xlsm", "nope")
        self.assertEqual(res["members"], [])
        self.assertIn("was not read", ids(res)["encrypted"]["title"])


class DamageTests(unittest.TestCase):
    def test_damaged_files_never_stop_the_tool(self):
        r = random.Random(71)
        for name in ("xor-0.xls", "rc4-0.xls", "api128-0.xls", "standard128-0.xlsm"):
            for _ in range(6):
                bad = bytearray(FILES[name])
                for _ in range(20):
                    bad[r.randrange(512, len(bad))] = r.randrange(256)
                examine.examine(bytes(bad), "ole", name)

    def test_too_many_turns_are_refused(self):
        doc = ole.Ole(FILES["agile-0.xlsm"])
        info, raw = (doc.stream(next(e for e in doc.entries if e["path"].lower() == n)) for n in ("encryptioninfo", "encryptedpackage"))
        with self.assertRaisesRegex(locked_office.NotOpened, "over the limit"):
            locked_office.package(info.replace(b'spinCount="100000"', b'spinCount="99999999"'), raw)
        with self.assertRaisesRegex(locked_office.NotOpened, "not all of it"):
            locked_office.package(info, struct.pack("<Q", len(raw) + 1) + raw[8:])


if __name__ == "__main__":
    unittest.main()
