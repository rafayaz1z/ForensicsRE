"""rx-20 (G63): PPMd variant I inside ZIP (method 98); Inno Setup 5 installers with their own password. Checked against 7-Zip 26.00 in lab/oracle_more_archives.py (docs/oracle/
archives-rx20-2026-12-22.txt); here: 7-Zip's own small files of our own text, one of them so large for its memory that the writer starts
its model again, one in the cut-off way (rebuilt since rx-27), and damaged data."""
import hashlib
import unittest
from pathlib import Path

import zlib

from forensicsre.engines.binary import archives, installers, locked, ppmd_i
from forensicsre.engines.binary.ppmd import NotRead

DATA = Path(__file__).resolve().parent / "data" / "rx20"
HISTORY = "6c68d19b4b0ed3f8740bd0e7cf639fc17891bcb13ec09e347f3d0a3a8a3666f6"      # the first 120,000 bytes of docs/HISTORY.md then
SMALL = "f782194783ffd56002d94d049055aaa22193cb651e9d424162608d98ce4d4447"


def rows(name):
    data = (DATA / name).read_bytes()
    return [(e, b, w) for e, b, w in archives.members(data, archives.read(data, "zip"), 1 << 24)]


class PpmdZipTests(unittest.TestCase):
    def test_settings(self):
        self.assertEqual(ppmd_i.settings(bytes([0x05 | 0x70, 0x00])), (6, 8 << 20, 0))
        self.assertEqual(ppmd_i.settings(bytes([0x0B, 0x10])), (12, 1 << 20, 1))

    def test_small_file(self):
        (entry, body, why), = rows("ppmd-small.zip")
        self.assertEqual(entry["method"], "ppmd")
        self.assertIsNone(why)
        self.assertEqual(hashlib.sha256(body).hexdigest(), SMALL)

    def test_the_writer_starts_again_when_its_memory_is_full(self):
        starts, old = [], ppmd_i.Model.restart

        def count(model):
            starts.append(1)
            old(model)
        ppmd_i.Model.restart = count
        try:
            (_entry, body, why), = rows("ppmd-restart.zip")
        finally:
            ppmd_i.Model.restart = old
        self.assertIsNone(why)
        self.assertEqual(hashlib.sha256(body).hexdigest(), HISTORY)
        self.assertGreater(len(starts), 1)                                  # order 16 in 1 MiB: started again at least once

    def test_the_cut_off_way_is_rebuilt(self):                             # rx-27: was refused with a reason before
        cuts, old = [], ppmd_i.Model._cut

        def count(model, ctx, order):
            cuts.append(order)
            return old(model, ctx, order)
        ppmd_i.Model._cut = count
        try:
            (_entry, body, why), = rows("ppmd-cutoff.zip")
        finally:
            ppmd_i.Model._cut = old
        self.assertIsNone(why)
        self.assertEqual(hashlib.sha256(body).hexdigest(), HISTORY)        # what 7-Zip 26.00 takes out
        self.assertIn(0, cuts)                                              # the model was cut down at least once

    def test_damaged_data_never_give_wrong_bytes(self):
        data = bytearray((DATA / "ppmd-restart.zip").read_bytes())
        for at in (900, 5000, 20000):
            data[at] ^= 0x5A
        (_entry, body, why), = [(e, b, w) for e, b, w in archives.members(bytes(data), archives.read(bytes(data), "zip"), 1 << 24)]
        self.assertIsNone(body)
        self.assertTrue(why)

    def test_damaged_and_impossible_settings_are_refused(self):
        with self.assertRaises(NotRead):
            ppmd_i.unpack_zip(bytes([0x05, 0x30]) + bytes(20), 10)             # a way 3 does not exist ("freeze", way 2, is read since reva-final-03)
        with self.assertRaises(NotRead):
            ppmd_i.unpack_zip(bytes([0x00, 0x00]) + bytes(20), 10)             # order 1


INNO = {"app/history.txt": "9609f52c67d6a8526ca9cb97fb8a86eeb7af9407a80090d19412a558727c9c05",       # what innoextract 1.9 wrote
        "app/numbers.txt": "f6351f5ead9a700e34275480b3856ea738122a7c57bdeb744a631251c069587a",
        "app/one.txt": "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881",
        "app/random.bin": "0c3250653a6332c9b3023b816087fea2b06cafd01ccc9ada024f0a5fd10d19fb",
        "app/sub/tail.txt": "739b2211051b0a44053f35b601ffd398e0845cc52d138b2f5709b446421a1cc2"}


class InnoPasswordTests(unittest.TestCase):
    """Built in the lab with the official Inno Setup 5.3.3 compiler and ISCrypt.dll (lab/inno_password_samples.sh): LZMA, not solid."""

    def setUp(self):
        self.data = (DATA / "inno-password.exe").read_bytes()

    def test_arc4_after_1000_bytes(self):
        self.assertEqual(installers._arc4(b"Key", b"Plaintext", 0).hex(), "bbf316e8d940af0ad3")      # the well-known first test vector
        plain = zlib.compress(b"rx-20 " * 400)
        self.assertEqual(installers._arc4(b"k", installers._arc4(b"k", plain)), plain)

    def test_opened_with_the_right_password(self):
        secrets = locked.Secrets(["rx20-lab-password"])
        res = installers.inno(self.data, secrets=secrets)
        got = {name.replace("{app}", "app"): hashlib.sha256(body).hexdigest() for name, body in res["members"]}
        self.assertEqual({k.lower(): v for k, v in got.items()}, INNO)
        self.assertEqual(secrets.opened, 1)
        self.assertIn("own password", res["about"])
        self.assertNotIn("rx20-lab-password", repr(res))                   # a password is never written down

    def test_a_wrong_password_and_none_open_nothing(self):
        for secrets in (locked.Secrets(["not-it"]), None):
            res = installers.inno(self.data, secrets=secrets)
            self.assertEqual(res["members"], [])
            self.assertIn("not opened", res["notes"][-1])
        self.assertIn("no password that was given opens them", installers.inno(self.data, secrets=locked.Secrets(["not-it"]))["notes"][-1])


if __name__ == "__main__":
    unittest.main()
