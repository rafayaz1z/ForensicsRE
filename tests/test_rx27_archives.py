"""rx-27 (G63): Inno Setup 6.4 rows of the file table (SHA-256 check values with a 32-bit start field: 85 bytes) and PPMd var.I in the
cut-off way. Checked against innoextract 1.9 (Inno 6.0 and 6.1 data), the SHA-256 check values inside the official installers 6.3.3,
6.4.3 and 6.7.4 (innoextract 1.9 does not read 6.3 or later), and 7-Zip 26.00 (docs/oracle/archives-rx27-2026-12-22.txt)."""
import hashlib
import struct
import unittest

from forensicsre.engines.binary import installers


def row(first, last, start, inner, size, packed, check, tail):
    return struct.pack("<iiIqqq", first, last, start, inner, size, packed) + check + tail


class InnoRowTests(unittest.TestCase):
    def test_rows_of_85_bytes(self):
        check = hashlib.sha256(b"one").digest()
        table = b"".join(row(0, 0, 0, at, 3062, 4454002, check, bytes(16) + b"\x12") for at in (0, 3062, 6124))
        self.assertEqual(len(table), 3 * 85)
        rows = installers._inno_places(table)
        self.assertEqual([r["at"] for r in rows], [0, 3062, 6124])
        self.assertEqual(rows[0]["check"], check)
        self.assertEqual(rows[0]["size"], 3062)

    def test_rows_of_84_bytes(self):
        check = hashlib.sha256(b"two").digest()
        table = b"".join(row(0, 0, 0, at, 10, 100, check, bytes(16)) for at in (0, 10))
        rows = installers._inno_places(table)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]["check"], check)

    def test_a_row_that_does_not_fit_gives_nothing(self):
        self.assertEqual(installers._inno_places(bytes(97)), [])                # 97: no row length divides it


class LockedChunkTests(unittest.TestCase):
    def test_limit_for_encrypted_chunks_is_the_general_limit(self):
        self.assertEqual(installers.MAX_LOCKED, installers.MAX_OUT)          # was 64 MiB before rx-27

    def test_arc4_in_slices_gives_the_same_bytes(self):
        data = bytes(range(256)) * 9000                                    # 2.3 MB: more than two slices of 1 MiB
        key = hashlib.sha1(b"salt" + b"password").digest()
        once = installers._arc4(key, data)
        self.assertEqual(installers._arc4(key, once), data)
        self.assertEqual(once[:1 << 20], installers._arc4(key, data[:1 << 20]))
        self.assertEqual(installers._arc4(key, b""), b"")


if __name__ == "__main__":
    unittest.main()
