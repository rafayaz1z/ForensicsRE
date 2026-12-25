"""Signs of obfuscation in ARM code, 32 and 64 bit (reva-final-10, gap G65). Programs: lab/obfuscation_arm_samples.py, planted and plain twins (tests/data/final10/obf.tar.xz)."""
import random
import sys
import tarfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from forensicsre.engines.binary import elf, obf_arm, obfuscation, pe  # noqa: E402

WANT = {"xor": "decryption_loop", "flat": "flattened_flow", "opaque": "opaque_jumps", "hashes": "api_hashing"}


def scan(data):
    return obfuscation.scan(data, pe.parse(data) if data[:2] == b"MZ" else elf.parse(data))


class PlantedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tarfile.open(ROOT / "tests" / "data" / "final10" / "obf.tar.xz") as t:
            cls.files = {m.name: t.extractfile(m).read() for m in t.getmembers()}

    def test_planted_signs_are_found_and_plain_twins_are_silent(self):
        self.assertEqual(len(self.files), 16)
        for name, data in self.files.items():
            with self.subTest(name):
                want = {next(v for k, v in WANT.items() if name.startswith(k))} if "planted" in name else set()
                self.assertEqual({s["id"] for s in scan(data)["signs"]}, want)

    def test_places_are_in_the_code(self):
        data = self.files["xor0-planted-O2-a32-gcc"]
        sign = scan(data)["signs"][0]
        self.assertEqual(sign["count"], 6)                                 # six texts, six loops
        self.assertEqual(sign["confidence"], "low")
        self.assertTrue(all(0 < x < len(data) for x in sign["offsets"]))

    def test_what_is_not_looked_for_is_said(self):
        self.assertTrue(any("Linux programs for ARM" in x for x in scan(self.files["xor0-plain-O2-a32-gcc"])["not_checked"]))

    def test_damaged_programs_do_not_stop_the_tool(self):
        r = random.Random(10)
        for name in ("xor1-planted-O0-t32-gcc", "flat3-planted-Os-t32-gcc", "hashes0-planted-O2-win-a64"):
            for _ in range(6):
                data = bytearray(self.files[name])
                for _ in range(300):
                    data[r.randrange(600, len(data))] = r.randrange(256)
                self.assertIsInstance(scan(bytes(data))["signs"], list)


class PatternTests(unittest.TestCase):
    def test_not_is_no_decoding(self):                                     # eor r2, r2, #1: how "not" is written
        load, eor, store, step, back = 0xE4D32001, 0xE2222001, 0xE5432001, 0xE1530001, 0x1AFFFFFA
        code = b"".join(w.to_bytes(4, "little") for w in (load, eor, store, step, back, 0xE12FFF1E, 0xE1A00000, 0xE1A00000))
        self.assertEqual(obf_arm.decoding(code, "arm"), [])
        self.assertEqual(obf_arm.decoding(code.replace(eor.to_bytes(4, "little"), (eor + 0x54).to_bytes(4, "little")), "arm"), [4])

    def test_opposite_jumps(self):
        self.assertEqual(obf_arm.opaque(bytes.fromhex("0ad009d1"), "thumb"), [0])
        self.assertEqual(obf_arm.opaque(bytes.fromhex("0ad008d1"), "thumb"), [])          # two places
        self.assertEqual(obf_arm.opaque(bytes.fromhex("0ad009d2"), "thumb"), [])          # not opposite
        self.assertEqual(obf_arm.opaque(bytes.fromhex("0200000a0100001a"), "arm"), [0])
        self.assertEqual(obf_arm.opaque(bytes.fromhex("6000005441000054"), "64"), [0])       # b.eq, b.ne
        self.assertEqual(obf_arm.opaque(bytes.fromhex("6000005461000054"), "64"), [])
        self.assertEqual(obf_arm.opaque(bytes.fromhex("6000003440000035"), "64"), [0])       # cbz w0, cbnz w0
        self.assertEqual(obf_arm.opaque(bytes.fromhex("6000003441000035"), "64"), [])        # two registers


if __name__ == "__main__":
    unittest.main()
