"""rx-22 (gap G4): 32-bit x86 libraries packed by UPX 3.95 to 4.0.2. "upx -d" refuses them ("not packed by UPX"); UPX itself wrote
one loaded part over another there. The files are harmless libraries of our own (lab/upx_old_lib_samples.sh), packed in the Ubuntu VM.
The originals are not stored; the expected result is their SHA-256 after the named lost bytes were set to zero
(lab/oracle_upx_versions.py and lab/oracle_upx_old_lib.py compare with the originals byte by byte)."""
import random
import struct
import unittest
from pathlib import Path

from forensicsre.engines.binary import upx
from forensicsre.engines.binary import upx_unpack as u
from tests import test_upx_unpack as base
from tests.test_upx_unpack import wiped

DATA = Path(__file__).resolve().parent / "data" / "rx22"
# name: (size of the original, lost range, SHA-256 of the original with the lost range set to zero, SHA-256 of the original)
FILES = {
    "upx395-nrv2b-lib32.so": (49568, [(32496, 32948)], "791d564f60e33f7e4fcac51615c654a09923876ffff0831cad1abae5883e0924",
                              "6cb6d8b3106ec4a6cc5a53d8c6904d42714a3b89c3bbbee1a38e0cfb6bb447d6"),
    "upx402-lzma-lib32.so": (81012, [(20208, 36580)], "44e6aa9f9395bcd6a941fa884c4c249d4129c7f99c1aa777261f2efd133888db",
                             "1030db911a776aa01963be4bf1c3c35747f6015bf68e38c8723115e7773acd9e"),
}


def read(name):
    return (DATA / name).read_bytes()


class OldLibraryTests(unittest.TestCase):
    def test_rebuilt_except_the_named_bytes_and_both_checksums_fit(self):
        for name, (size, lost, sha, _) in FILES.items():
            data = read(name)
            r = u.unpack(data, upx.find(data))
            self.assertEqual(r["status"], "unpacked", (name, r["reason"]))
            self.assertEqual((r["size"], r["not_restored"], r["sha256"]), (size, lost, sha), name)
            self.assertEqual(r["checks"], ["checksum of the packed data fits", "checksum of the unpacked data fits"])
            self.assertTrue(all(r["data"][a:b] == bytes(b - a) for a, b in lost))
            notes = " ".join(r["notes"])
            for part in ("UPX itself wrote one part over another", "upx -d", "original section table", "start function was put back"):
                self.assertIn(part, notes)

    def test_headers_point_to_the_old_places(self):
        out = u.unpack(read("upx395-nrv2b-lib32.so"), upx.find(read("upx395-nrv2b-lib32.so")))["data"]
        loads = [r for r in u._elf_table(out, False) if r[0] == 1]
        self.assertEqual([(p, a) for _, p, _, a in loads], [(0, 0), (0x1000, 0x1000), (0x7000, 0x7000), (0xaef0, 0xbef0)])   # the data part: place and address differ by 0x1000

    def test_without_the_label(self):
        for name, (size, lost, sha, _) in FILES.items():
            data = wiped(read(name))
            self.assertIsNone(upx.find(data))
            self.assertTrue(u.looks_packed(data))
            r = u.unpack(data, None)
            self.assertEqual((r["status"], r["not_restored"], r["sha256"]), ("unpacked", lost, sha), name)
            self.assertEqual(r["checks"], ["no checksum was left to compare; only the layout fits"])

    def test_without_the_label_and_the_sizes(self):
        data = wiped(read("upx395-nrv2b-lib32.so"), with_sizes=True)
        r = u.unpack(data, None)
        self.assertEqual(r["sha256"], FILES["upx395-nrv2b-lib32.so"][2])
        self.assertIn("taken from the end of the section table", " ".join(r["notes"]))

    def test_the_result_is_not_taken_for_packed(self):
        data = read("upx402-lzma-lib32.so")
        self.assertFalse(u.looks_packed(u.unpack(data, upx.find(data))["data"]))

    def test_one_changed_byte_in_the_packed_code(self):
        data = bytearray(read("upx395-nrv2b-lib32.so"))
        data[0x1000 + 36 + 200] ^= 0x10
        r = u.unpack(bytes(data), upx.find(bytes(data)))
        self.assertEqual(r["status"], "not_unpacked")
        self.assertNotIn("data", r)

    def test_damaged_section_table_is_refused(self):
        data = bytearray(read("upx395-nrv2b-lib32.so"))
        struct.pack_into("<I", data, 32, 0x100)                           # the section table "at the start of the file"
        r = u.unpack(bytes(data), upx.find(bytes(data)))
        self.assertEqual(r["status"], "not_unpacked")

    def test_cut_and_random_damage_never_crash(self):
        rnd = random.Random(22)
        for name in FILES:
            good = read(name)
            for n in (len(good) // 2, 0x1100, 200):
                r = u.unpack(good[:n], upx.find(good[:n]))
                self.assertIn(r["status"], ("unpacked", "not_unpacked"))
            for _ in range(40):
                data = bytearray(good)
                for _ in range(rnd.randrange(1, 8)):
                    data[rnd.randrange(len(data))] = rnd.randrange(256)
                r = u.unpack(bytes(data), upx.find(bytes(data)), seconds=5)
                self.assertIn(r["status"], ("unpacked", "not_unpacked"))
                u.looks_packed(bytes(data))

    def test_line_and_finding_name_the_lost_bytes(self):
        data = read("upx395-nrv2b-lib32.so")
        r = u.unpack(data, upx.find(data))
        self.assertIn("452 bytes could not be restored (zeros)", u.line(r, {"summary": {"headline": "x"}}))
        inside = {"parsed": {}, "capabilities": {"capabilities": [], "not_checked": []}, "summary": {"headline": "x"}}
        f = u.finding(r, inside)
        self.assertIn("UPX itself wrote over", " ".join(f["not_checked"]))
        self.assertIn("0x7ef0 to 0x80b4", f["detail"])


class OldLibraryAddonTests(unittest.TestCase):
    """The whole add-on on such a library: one finding names the lost bytes; the saved copy is the rebuilt file."""
    def test_finding_and_saved_copy(self):
        found, result, report, saved, _ = base.AddonTests.run_on(self, read("upx395-nrv2b-lib32.so"), "save")
        f = next(f for f in found if "upx-unpacked" in f.tags)
        self.assertIn("0x7ef0 to 0x80b4", f.detail)
        self.assertIn("UPX itself wrote over", " ".join(f.not_checked))
        self.assertIn("452 bytes could not be restored", result["summary_text"])
        self.assertEqual(report["upx_unpacked"]["sha256"], FILES["upx395-nrv2b-lib32.so"][2])
        self.assertEqual([__import__("hashlib").sha256(b).hexdigest() for b in saved.values()], [FILES["upx395-nrv2b-lib32.so"][2]])


if __name__ == "__main__":
    unittest.main()
