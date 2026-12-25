"""rx-16: the rest of MIPS MSA, MIPS16e and microMIPS (gap G68). Expected texts are GNU objdump's (lab/oracle_msa.py,
lab/oracle_compressed.py, lab/oracle_compressed_prog.py); objdump writes compressed-code targets with the lowest bit set, ours
without it."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.binary import elf, micromips, mips, mips16, native  # noqa: E402

DEMO = ROOT / "lab" / "demo_files" / "mips16"


def msa(word: int, at: int = 0, bits: int = 32) -> str:
    return mips.decode(word.to_bytes(4, "big"), 0, at, bits, True).text


def mm(hexes: str, at: int = 0, bits: int = 32) -> str:
    return micromips.decode(bytes.fromhex(hexes), 0, at, True, bits).text


def m16(hexes: str, at: int = 0, bits: int = 32) -> str:
    return mips16.decode(bytes.fromhex(hexes), 0, at, True, bits).text


class MsaRestTests(unittest.TestCase):
    def test_element_words(self):
        for word, text in ((0x78A45D99, "copy_s.h s6,$w11[4]"), (0x78C740D9, "copy_u.b v1,$w8[7]"), (0x79327A59, "insert.w $w9[2],t7"),
                           (0x794F5BD9, "insve.b $w15[15],$w11[0]"), (0x78024459, "sldi.b $w17,$w8[2]"), (0x7841A3D9, "splati.b $w15,$w20[1]"),
                           (0x78BEC399, "move.v $w14,$w24"), (0x783EBCD9, "ctcmsa $19,s7"), (0x787E7119, "cfcmsa a0,$14"),
                           (0x787E1B19, "cfcmsa t4,msa_save")):
            self.assertEqual(msa(word), text)

    def test_float_and_fixed_point_words(self):
        for word, text in ((0x7836FD1B, "fadd.d $w20,$w31,$w22"), (0x7819D79A, "fcaf.w $w30,$w26,$w25"), (0x7A48159C, "fsor.w $w22,$w2,$w8"),
                           (0x79303E5C, "mul_q.w $w25,$w7,$w16"), (0x7A2A081B, "fexdo.w $w0,$w1,$w10"), (0x7A80399B, "ftq.h $w6,$w7,$w0"),
                           (0x7A9C68DC, "fsune.w $w3,$w13,$w28")):
            self.assertEqual(msa(word), text)

    def test_two_register_words(self):
        for word, text in ((0x7B02E75E, "fill.w $w29,gp"), (0x7B05B39E, "pcnt.h $w14,$w22"), (0x7B0B701E, "nloc.d $w0,$w14"),
                           (0x7B216F5E, "fclass.d $w29,$w13"), (0x7B30BE9E, "fexupl.w $w26,$w23"), (0x7B34759E, "ffql.w $w22,$w14"),
                           (0x7B3974DE, "ftint_s.d $w19,$w14"), (0x7B3E7A5E, "ffint_u.w $w9,$w15")):
            self.assertEqual(msa(word), text)

    def test_64_bit_only_forms_are_not_read_on_32_bits(self):
        self.assertEqual(mips.decode((0x7B03C61E).to_bytes(4, "big"), 0, 0, 32, True).name, "(bad)")   # fill.d
        self.assertEqual(msa(0x7B03C61E, bits=64), "fill.d $w24,t8")

    def test_branches(self):
        self.assertEqual(msa(0x45732250, 0x8), "bz.v $w19,0x894c")
        self.assertEqual(msa(0x47C5508A, 0xA4), "bnz.w $w5,0x142d0")

    def test_jalx(self):
        self.assertEqual(msa(0x74100045, 0x4000F8), "jalx 0x400114")


class MicroMipsTests(unittest.TestCase):
    def test_short_words(self):
        for hexes, at, text in (("0400", 0, "addu s0,s0,s0"), ("2401", 0, "srl s0,s0,8"), ("4c01", 0, "addiu sp,sp,1024"),
                                ("8c00", 0x7000, "beqz s0,0x7002"), ("cc00", 0xA000, "b 0xa002"), ("4500", 0, "lwm s0,ra,0(sp)"),
                                ("4700", 0, "jraddiusp 0"), ("0c00", 0, "nop"), ("8402", 0, "movep a1,a2,s1,zero"), ("080f", 0, "lbu s0,-1(s0)"),
                                ("ec7f", 0, "li s0,-1"), ("4441", 0, "xor s0,s0,s1"), ("45a0", 0, "jrc zero")):
            self.assertEqual(mm(hexes, at), text)
            self.assertEqual(micromips.decode(bytes.fromhex(hexes), 0, at, True).size, 2)

    def test_long_words(self):
        for hexes, at, text in (("12263a51", 0, "addi s1,a2,14929"), ("b6044244", 0x14, "bne a0,s0,0x84a0"), ("00060f3c", 0, "jr a2"),
                                ("03e60f3c", 0, "jalr a2"), ("01260f3c", 0, "jalr t1,a2"), ("00008b7c", 0, "syscall"),
                                ("00000047", 0, "break 0x0,0x1"), ("41a20002", 0, "lui v0,0x2"), ("00a60150", 0, "addu zero,a2,a1"),
                                ("00060150", 0, "move zero,a2"), ("00a00190", 0, "neg zero,a1"), ("00050d7c", 0, "mfhi a1"),
                                ("7b0048f1", 0, "addiu a2,$pc,74692"), ("217ad630", 0, ".word 0x217a")):
            self.assertEqual(mm(hexes, at), text)

    def test_64_bit_words_only_on_64_bits(self):
        self.assertEqual(mm("5c8c781e"), ".word 0x5c8c")
        self.assertEqual(mm("5c8c781e", bits=64), "daddiu a0,t4,30750")

    def test_a_long_word_cut_by_the_end(self):
        one = micromips.decode(bytes.fromhex("0000"), 0, 0, True)
        self.assertEqual((one.name, one.text), ("(bad)", ".word end"))


class Mips16Tests(unittest.TestCase):
    def test_short_words(self):
        for hexes, at, text in (("6480", 0, "save 128"), ("64f1", 0, "save 8,ra,s0-s1"), ("3000", 0, "sll s0,8"), ("3020", 0, "sll s0,s1,8"),
                                ("e001", 0, "addu s0,s0"), ("e005", 0, "addu s1,s0,s0"), ("e81a", 0, "div zero,s0,s0"), ("6508", 0, "move t0,s0"),
                                ("e8a0", 0, "jrc ra"), ("e80b", 0, "neg s0"), ("e824", 0, "sllv s1,s0"), ("0810", 0x1020, "la s0,0x1060"),
                                ("1000", 0x2000, "b 0x2002"), ("6500", 0, "nop"), ("e811", 0, "zeb s0")):
            self.assertEqual(m16(hexes, at), text)

    def test_extended_and_jal(self):
        for hexes, at, text in (("f1e74244", 0, "addiu v0,v0,14820"), ("f50164f1", 0, "save 8,ra,s0-s6,a3"), ("f13964 86".replace(" ", ""), 0, "save a0-a1,432,s2,a3"),
                                ("1a0e048c", 4, "jal 0x7401230"), ("f4b7358a", 0, "srl a1,a0,18"), ("f3c537fa", 0, "srl a3,15")):
            self.assertEqual(m16(hexes, at), text)

    def test_64_bit_forms(self):
        self.assertEqual(m16("3001"), ".word 0x3001")
        self.assertEqual(m16("3001", bits=64), "dsll s0,8")
        self.assertEqual(m16("6508", bits=64), "move a4,s0")

    def test_extend_before_extend_is_not_read(self):
        self.assertEqual(mips16.decode(bytes.fromhex("f000f000"), 0, 0, True).name, "(bad)")


class ProgramTests(unittest.TestCase):
    def listing(self, name):
        data = (DEMO / name).read_bytes()
        prog = native.read(data, elf.parse(data))
        return prog, list(prog.listing())

    def test_mips16e_functions_get_a_listing(self):
        prog, lines = self.listing("m16prog")
        self.assertEqual(sorted(prog.short_isa.values()), ["MIPS16e", "MIPS16e"])
        self.assertIn("sum16:    // at 0x400114 (MIPS16e), listing only: no blocks, loops or pseudo-C for this instruction set", lines)
        for line in ("    400114  save 32,ra,s0-s1", "    40016e  jrc ra", "    4000f8  jalx 0x400114"):
            self.assertIn(line, lines)
        self.assertEqual(prog.counts["not_decoded"], 0)

    def test_micromips_functions_get_a_listing(self):
        prog, lines = self.listing("mmprog")
        self.assertEqual(sorted(prog.short_isa.values()), ["microMIPS", "microMIPS"])
        self.assertIn("    400122  bnez at,0x40011c", lines)
        self.assertIn("    // 2 bytes at the end not read: padding, or a word cut by the end of the function", lines)
        self.assertEqual(prog.counts["not_decoded"], 0)

    def test_no_pseudo_c_for_them(self):
        prog, _ = self.listing("mmprog")
        self.assertFalse(any("count" in line for line in prog.pseudo()))


if __name__ == "__main__":
    unittest.main()
