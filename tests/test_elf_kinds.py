"""Gap G1 (part): two real ELF files built in the Ubuntu VM from our own assembly (lab/elf_kinds.sh), kept as test
data: a big-endian MIPS program and an AArch64 program, both static and unstripped. Values checked with readelf 2.46
(docs/oracle/elf-kinds-2026-12-18.txt)."""
import unittest
from pathlib import Path

from forensicsre.engines.binary import elf

DATA = Path(__file__).resolve().parent / "data" / "elf_kinds"


def parse(name):
    return elf.parse((DATA / name).read_bytes())


class MipsBigEndian(unittest.TestCase):
    def setUp(self):
        self.r = parse("mips-be-static")

    def test_header(self):
        h = self.r["header"]
        self.assertTrue(self.r["ok"])
        self.assertEqual((h["class"], h["endian"], h["machine"], h["type_name"]), ("ELF32", "big", 8, "EXEC (executable)"))
        self.assertEqual(h["entry_point"], 0x4000F0)

    def test_section_type_names_like_readelf(self):
        names = {s["name"]: s["type_name"] for s in self.r["sections"]}
        self.assertEqual(names[".MIPS.abiflags"], "MIPS_ABIFLAGS")
        self.assertEqual(names[".reginfo"], "MIPS_REGINFO")
        self.assertEqual(names[".gnu.attributes"], "GNU_ATTRIBUTES")

    def test_segment_type_names_like_readelf(self):
        self.assertEqual([s["type_name"] for s in self.r["segments"]][:2], ["ABIFLAGS", "REGINFO"])

    def test_static_and_symbols(self):
        self.assertEqual(self.r["linking"], "static")
        self.assertFalse(self.r["symbols"]["stripped"])


class AArch64(unittest.TestCase):
    def test_header(self):
        r = parse("aarch64-static")
        h = r["header"]
        self.assertEqual((h["class"], h["endian"], h["machine"], r["linking"]), ("ELF64", "little", 183, "static"))

    def test_mips_names_only_for_mips(self):
        # 0x70000003 is ABIFLAGS only on MIPS; on another machine the number is shown.
        r = parse("aarch64-static")
        self.assertNotIn("ABIFLAGS", [s["type_name"] for s in r["segments"]])


if __name__ == "__main__":
    unittest.main()
