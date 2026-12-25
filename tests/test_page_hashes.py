"""re-32 (gap G3): page hashes in an Authenticode signature. Samples signed by osslsigncode -ph (lab/page_hash_samples.sh), never run."""
import hashlib
import struct
import unittest
from pathlib import Path

from forensicsre.engines.binary import authenticode, pe

DATA = Path(__file__).resolve().parent / "data" / "signed"
SIGNED = {"SHA-256": (DATA / "signed-pages.exe").read_bytes(), "SHA-1": (DATA / "signed-pages-sha1.exe").read_bytes()}


def check(data):
    return authenticode.check(bytes(data), pe.parse(bytes(data)))


def holes(data):
    at = struct.unpack_from("<I", data, 60)[0] + 24
    entry = at + (112 if data[at:at + 2] == b"\x0b\x02" else 96) + 32
    return [(at + 64, at + 68), (entry, entry + 8)]


class PageHashTests(unittest.TestCase):
    def test_intact(self):
        for label, data in SIGNED.items():
            with self.subTest(label):
                r = check(data)
                p = r["pages"]
                self.assertEqual((r["status"], p["algorithm"], p["equal"], p["end_fits"], p["table_only"]), ("match", label, p["pages"], True, []))
                self.assertGreater(p["pages"], 3)
                text = authenticode.finding(r)
                self.assertIn(f"all {p['pages']} pages fit", text["detail"])
                self.assertEqual(text["severity"], "info")

    def test_one_changed_byte_names_its_page(self):
        for label, data in SIGNED.items():
            parsed = pe.parse(data)
            end = max(s["raw_offset"] + s["raw_size"] for s in parsed["sections"]) if "raw_offset" in parsed["sections"][0] else 0
            for at in (70, 1100, 1535, 2000, (end or 3000) - 1):
                if any(a <= at < b for a, b in holes(data)):
                    continue
                with self.subTest(label, at=at):
                    bad = bytearray(data)
                    bad[at] ^= 1
                    r = check(bad)
                    self.assertEqual(r["status"], "mismatch")
                    self.assertEqual(len(r["pages"]["changed"]), 1)
                    self.assertTrue(0 <= at - r["pages"]["changed"][0]["offset"] < 4096)
                    self.assertIn("Pages that differ: 1", authenticode.finding(r)["detail"])

    def test_bytes_after_the_signature_are_in_no_page(self):
        r = check(SIGNED["SHA-256"] + b"added")
        self.assertEqual((r["status"], r["pages"]["changed"]), ("mismatch", []))

    def test_without_page_hashes_nothing_is_said(self):
        r = check((DATA / "signed-chain.exe").read_bytes())
        self.assertIsNone(r.get("pages"))
        self.assertNotIn("age hash", authenticode.finding(r)["detail"])

    def test_damaged_tables_never_crash_or_fit(self):
        data = SIGNED["SHA-256"]
        at = data.index(authenticode.OID_PE_IMAGE) - 6              # the signed block: its first byte, checked in the next test
        for i in range(at, at + 266):
            with self.subTest(i):
                bad = bytearray(data)
                bad[i] ^= 0xFF
                r = check(bad)
                self.assertNotEqual(r["status"], "match")
                p = r.get("pages")
                self.assertTrue(p is None or "not_read" in p or p["equal"] <= p["pages"])

    def test_where_the_signed_block_starts(self):
        """The stored messageDigest is the hash of exactly this block. The two bytes 05 00 at the end of the list of hash kinds, in the
        outer wrapper, are outside it: no signature covers them, so a change there is no mismatch."""
        data = SIGNED["SHA-256"]
        at = data.index(authenticode.OID_PE_IMAGE) - 6
        self.assertEqual(data[at - 4:at - 2], b"\x30\x82")
        block = data[at:at + int.from_bytes(data[at - 2:at], "big")]
        stored = data.index(bytes.fromhex("06092a864886f70d010904") + b"\x31\x22\x04\x20") + 15
        self.assertEqual(hashlib.sha256(block).digest(), data[stored:stored + 32])
        signed_data = data.index(authenticode.OID_SIGNED_DATA)
        null = data.index(b"\x05\x00", signed_data)
        self.assertLess(null + 1, at)
        bad = bytearray(data)
        bad[null] ^= 0xFF
        self.assertEqual(check(bad)["status"], "match")

    def test_impossible_page_size(self):
        data = bytearray(SIGNED["SHA-256"])
        at = struct.unpack_from("<I", data, 60)[0] + 24
        for size in (0, 1, 0xFFFFFFFF):
            struct.pack_into("<I", data, at + 32, size)
            self.assertIn("not_read", authenticode.check(bytes(data), pe.parse(SIGNED["SHA-256"]))["pages"])


if __name__ == "__main__":
    unittest.main()
