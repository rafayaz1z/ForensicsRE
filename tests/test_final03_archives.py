"""reva-final-03 (gaps G8, G63): PKWARE's strong encryption with DES, 3DES, RC2 and RC4; PPMd that freezes its model; PKWARE's DCL implode (ZIP method 10). Harmless own content.
freeze.ppmd is made by lab/ppmd_freeze_maker.c (7-Zip's public-domain PPMd files)."""
import hashlib
import random
import sys
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dcl_maker  # noqa: E402
import ses_zip  # noqa: E402
from forensicsre.engines import ciphers  # noqa: E402
from forensicsre.engines.binary import archives, locked, oldzip, ppmd_i  # noqa: E402
from test_locked import opened  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "final03"
TEXT = b"Meet at the old mill at nine. " * 40


def own(name, key, iv, data):
    if name.startswith("RC4"):
        return locked._Stream(key).decrypt(data)
    make = {"RC2-40": lambda k: ciphers.RC2(k, 40), "RC2-64": lambda k: ciphers.RC2(k, 64), "RC2-128": lambda k: ciphers.RC2(k, 128)}.get(name, ciphers.DES if "DES" in name else ciphers.AES)
    return ciphers.cbc_encrypt(make(key), iv, data)


class StrongEncryptionTest(unittest.TestCase):
    FILES = [("note.txt", TEXT, True), ("raw.bin", bytes(range(200)), False), ("empty.txt", b"", False)]

    def zip(self, name, triple=False):
        return ses_zip.archive(self.FILES, name, b"mill-9", own, random.Random(4).randbytes(64), triple)

    def test_every_cipher_with_the_right_password(self):
        for name in ses_zip.ALGORITHMS:
            for triple in (False, True):
                with self.subTest(name, triple=triple):
                    _res, got = opened(self.zip(name, triple), "wrong", "mill-9")
                    self.assertEqual({k: v[0] for k, v in got.items()}, {n: d for n, d, _p in self.FILES})

    def test_a_wrong_password_gives_no_bytes(self):
        for name in ses_zip.ALGORITHMS:
            with self.subTest(name):
                _res, got = opened(self.zip(name), "wrong", "also wrong")
                self.assertEqual([v[0] for v in got.values()], [None] * 3)
                self.assertIn(locked.WRONG, got["note.txt"][1])

    def test_a_cipher_that_is_not_known_or_damage_is_named(self):
        data = self.zip("DES")
        at = data.index(b"\x03\0\x01\x66\x38\0")
        for change in (b"\x03\0\x21\x67\x38\0", b"\x03\0\x01\x66\xff\0", b"\x03\0\x01\x66\x38\0\x02\0"):          # Blowfish; an odd key length; a certificate
            _res, got = opened(data[:at] + change + data[at + len(change):], "mill-9")
            self.assertIsNone(got["note.txt"][0])
            self.assertIn("not read", got["note.txt"][1])
        for cut in range(0, 90, 7):
            with self.assertRaises(ValueError):
                next(locked.strong_zip(data[38:38 + cut], 0, 0, 5, locked.Secrets(["mill-9"])))

    def test_rc4_known_values(self):
        self.assertEqual(locked._Stream(b"Key").decrypt(b"Plaintext").hex(), "bbf316e8d940af0ad3")
        one = locked._Stream(b"Wiki")
        self.assertEqual((one.decrypt(b"pe") + one.decrypt(b"dia")).hex(), "1021bf0420")


class FreezeTest(unittest.TestCase):
    def test_a_frozen_model_goes_on_counting(self):
        out = ppmd_i.unpack_zip((DATA / "freeze.ppmd").read_bytes(), 78000)
        self.assertEqual(hashlib.sha256(out).hexdigest(), "2ad7ac9f7d1726e55876b034dbf9c09179da6287ec206b90eca18491db21644f")

    def test_damage_gives_a_reason_and_never_another_error(self):
        data = (DATA / "freeze.ppmd").read_bytes()
        for at in (3, 900, 5000, 9000, 12000):
            try:
                out = ppmd_i.unpack_zip(data[:at] + b"\x55" + data[at + 1:], 78000)
                self.assertNotEqual(hashlib.sha256(out).hexdigest()[:8], "2ad7ac9f")
            except ppmd_i.NotRead:
                pass


class DclTest(unittest.TestCase):
    def test_the_example_of_the_description(self):
        self.assertEqual(oldzip.dcl(bytes.fromhex("00048224258f807f"), 100), b"AIAIAIAIAIAIA")

    def test_own_files(self):
        r = random.Random(2)
        for n in range(24):
            data = b"".join(r.choice((TEXT[:r.randrange(400)], r.randbytes(r.randrange(90)), b"z" * r.randrange(1500))) for _ in range(n % 7))
            self.assertEqual(oldzip.dcl(dcl_maker.pack(data, n % 2, 4 + n % 3), 1 << 20), data)

    def test_the_limit_and_damage(self):
        packed = dcl_maker.pack(bytes(100_000))
        self.assertEqual(len(oldzip.dcl(packed, 5000)), 5001)
        for bad in (b"", b"\x02\x05\0\0", b"\0\x07\0\0", packed[:4], b"\0\x04\x01\0\0\0\0\0"):
            with self.assertRaises(ValueError):
                oldzip.dcl(bad, 1000)

    def test_inside_a_zip(self):
        packed = dcl_maker.pack(TEXT, True)
        n = b"note.txt"
        import struct
        head = struct.pack("<HHHHHIIIHH", 20, 0, 10, 0x6000, 0x5A21, zlib.crc32(TEXT), len(packed), len(TEXT), len(n), 0)
        body = b"PK\3\4" + head + n + packed
        table = b"PK\1\2" + struct.pack("<H", 20) + head + struct.pack("<HHHII", 0, 0, 0, 0, 0) + n
        res, got = opened(body + table + b"PK\5\6" + struct.pack("<HHHHIIH", 0, 0, 1, 1, len(table), len(body), 0))
        self.assertEqual(got["note.txt"][0], TEXT)
        self.assertEqual(archives.public(res)["entries"][0]["method"] if "entries" in archives.public(res) else res["entries"][0]["method"], "dcl implode")


if __name__ == "__main__":
    unittest.main()
