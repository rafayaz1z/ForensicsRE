"""lab/verify_usb.py: read a written live USB stick back and compare it with the ISO over the ISO's length
(owner request 2026-12-15, real-PC boot test). Only reads; refuses the wrong ISO and the wrong disk.

The raw disk is replaced here by ordinary files: a "stick" that is the ISO followed by other bytes (equal), one
with a changed byte (different, offset reported), and one that is too short (short).
"""
import importlib.util
import io
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("verify_usb", ROOT / "lab" / "verify_usb.py")
vu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vu)

ISO = bytes((i * 7 + i // 251) % 256 for i in range(3 * 4096 + 2048))   # 14336 bytes, not a whole 4 KiB
STICK = {"Number": 1, "FriendlyName": "USB DISK 2.0", "SerialNumber": "00112233AABB ", "Size": 15938355200,
         "BusType": "USB", "IsBoot": False, "IsSystem": False}


class CompareTests(unittest.TestCase):
    def run_cmp(self, dev: bytes, chunk=8192):
        return vu.compare_streams(io.BytesIO(ISO), io.BytesIO(dev), len(ISO), chunk=chunk)

    def test_equal_ignores_bytes_after_iso(self):
        r = self.run_cmp(ISO + b"\x00" * 50000)
        self.assertTrue(r["equal"])
        self.assertEqual(r["read"], len(ISO))
        self.assertEqual(r["iso_sha256"], r["dev_sha256"])

    def test_one_changed_byte(self):
        dev = bytearray(ISO + b"\xff" * 4096)
        dev[9000] ^= 1
        r = self.run_cmp(bytes(dev))
        self.assertFalse(r["equal"])
        self.assertEqual(r["first_diff"], 9000)
        self.assertEqual(r["diff_chunks"], 1)

    def test_short_stick(self):
        r = self.run_cmp(ISO[:10000])
        self.assertFalse(r["equal"])
        self.assertEqual(r["read"], 10000)

    def test_last_byte_differs(self):
        dev = bytearray(ISO)
        dev[-1] ^= 0x80
        r = self.run_cmp(bytes(dev), chunk=4096)
        self.assertFalse(r["equal"])
        self.assertEqual(r["first_diff"], len(ISO) - 1)


class DiskCheckTests(unittest.TestCase):
    def test_stick_accepted(self):
        text = vu.check_windows_disk(STICK, "00112233aabb", 350224384)
        self.assertIn("serial 00112233AABB", text)

    def test_refusals(self):
        cases = [dict(STICK, SerialNumber="OTHER"), dict(STICK, BusType="SATA"), dict(STICK, BusType="NVMe"),
                 dict(STICK, IsBoot=True), dict(STICK, IsSystem=True), dict(STICK, Size=1000)]
        for info in cases:
            with self.subTest(info=info), self.assertRaises(vu.Refused):
                vu.check_windows_disk(info, "00112233AABB", 350224384)
        with self.assertRaises(vu.Refused):
            vu.check_windows_disk(STICK, "", 350224384)


class MainTests(unittest.TestCase):
    def test_wrong_iso_hash_refused_before_disk(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.iso"
            p.write_bytes(ISO)
            self.assertEqual(vu.main(["--iso", str(p), "--sha256", "0" * 64, "--disk", "1",
                                      "--serial", "00112233AABB"]), 2)
            self.assertEqual(vu.main(["--iso", str(p), "--sha256", "nothex", "--disk", "1",
                                      "--serial", "x"]), 2)


class ReadOnlyTests(unittest.TestCase):
    def test_no_write_calls(self):
        src = (ROOT / "lab" / "verify_usb.py").read_text(encoding="utf-8")
        code = "\n".join(l for l in src.splitlines() if not l.lstrip().startswith("#"))
        code = code.split('"""', 2)[2]          # leave out the module docstring
        for pat in (r"\.write\(", r"\.write_bytes\(", r"\.write_text\(", r"\.truncate\(", r"os\.open\(",
                    r"O_RDWR", r"O_WRONLY", r"open\([^)]*['\"][wax+]", r"['\"]r\+b?['\"]", r"diskpart",
                    r"Clear-Disk", r"Format-", r"Initialize-Disk", r"Set-Disk", r"\bdd\b"):
            self.assertIsNone(re.search(pat, code), pat)
        self.assertEqual(len(re.findall(r"\bopen\(", code)), len(re.findall(r"\bopen\([^)]*\"rb\"", code)))


if __name__ == "__main__":
    unittest.main()
