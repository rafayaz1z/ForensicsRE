"""The last vector forms in the pseudo-C and in the readers (reva-final-08, gap G68).
Programs: lab/pseudo_last.c and lab/pseudo_neon.py, compiled in the VM. Their pseudo-C was compiled again and gave the same results (lab/oracle_pseudo_last.py, lab/oracle_pseudo_neon.py)."""
import json
import lzma
import random
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from forensicsre.engines.binary import arm32, arm64, elf, micromips, native, neon_last, risc_helpers, risc_last, vectors_last  # noqa: E402

DATA = ROOT / "tests" / "data" / "final08"


def text_of(name):
    data = lzma.decompress((DATA / f"{name}.xz").read_bytes())
    p = native.read(data, elf.parse(data))
    list(p.listing())
    return "\n".join(p.pseudo())


class ProgramTests(unittest.TestCase):
    def test_pseudo_c_is_the_text_that_gave_the_same_results(self):
        for name in ("arm64", "thumb", "x86", "x86-3dnow"):
            with self.subTest(name):
                mine, want = text_of(name).split("\n"), lzma.decompress((DATA / f"{name}.c.xz").read_bytes()).decode().split("\n")
                self.assertEqual([x for x in zip(mine, want) if x[0] != x[1]][:3], [])
                self.assertEqual(len(mine), len(want))

    def test_no_line_of_the_new_forms_stays_assembly(self):
        for name, few in (("arm64", 130), ("thumb", 24), ("x86", 25), ("x86-3dnow", 20)):
            with self.subTest(name):
                parts = [x for x in text_of(name).split("\n// ")[1:] if re.search(r"^u\d\d [ni]_\w+\(", x, re.M)]
                self.assertGreaterEqual(len(parts), few)
                self.assertEqual([x[:200] for x in parts if "ASM(" in x], [])


class WordTests(unittest.TestCase):
    def test_words_on_which_objdump_agrees(self):
        rows = json.loads((DATA / "words.json").read_text(encoding="utf-8"))
        self.assertGreater(len(rows), 2500)
        for kind, raw, at, text in rows:
            word = bytes.fromhex(raw)
            one = arm64.decode(word[::-1], 0, at) if kind == "arm64" else arm32.decode(word[::-1], 0, at, False) if kind == "arm" else micromips.decode(word, 0, at, True, 64)
            self.assertEqual(one.text, text, raw)

    def test_sizes_no_processor_has_stay_numbers(self):
        for raw in ("5e7955c4", "7eb75497", "6ee1cbca", "4ee1cb4e", "1ee8c1a7"):
            self.assertEqual(arm64.decode(bytes.fromhex(raw)[::-1], 0, 0).name, "(bad)", raw)
        self.assertEqual(arm32.decode(bytes.fromhex("fe147bc8")[::-1], 0, 0, False).name, "(bad)")

    def test_any_word_gives_an_answer(self):
        r = random.Random(8)
        for _ in range(20000):
            word = r.randbytes(3) + bytes([r.choice((0x0E, 0x0F, 0x1E, 0x1F, 0x2E, 0x2F, 0x4E, 0x5E, 0x6E, 0x7E, 0xCE, 0xF2, 0xF3, 0xFC, 0xFD, 0xFE))])
            self.assertTrue(arm64.decode(word, 0, 0).text and arm32.decode(word, 0, 0, False).text)


class HelperTests(unittest.TestCase):
    def test_the_table_of_sm4(self):                                       # the first and last numbers of the published table
        table = [int(x) for x in risc_last._box().split(", ")]
        self.assertEqual((table[:8], table[-4:], len(set(table))), ([0xD6, 0x90, 0xE9, 0xFE, 0xCC, 0xE1, 0x3D, 0xB7], [0xD7, 0xCB, 0x39, 0x48], 256))

    def test_helpers_are_whole(self):
        for name in (*risc_last.TEXT, "asx_s", "sax_uq", "ge_asx_u", "cas_pair", "linked_first"):
            text = risc_helpers.helper(name)[0]
            self.assertEqual((text.count("("), text.count("{")), (text.count(")"), text.count("}")), name)
            self.assertNotIn("{{", text, name)
        self.assertIsNone(risc_last.helper("asx_x"))
        self.assertIsNone(vectors_last.helper("nothing_like_this"))

    def test_reader_refuses_what_it_does_not_know(self):
        with self.assertRaises((neon_last.Unknown, KeyError)):
            neon_last.simd(0x0E91FD67)                                     # bfloat and dot products of half-size numbers


if __name__ == "__main__":
    unittest.main()
