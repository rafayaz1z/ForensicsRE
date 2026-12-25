"""re-39 (G68): AVX-512 in the pseudo-C. The behaviour is compared in the VM (lab/oracle_pseudo_float.py 512); here the text of small pieces of machine code is checked."""
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_vectors import pseudo  # noqa: E402

from forensicsre.engines.binary import pseudo as pseudo_c, wide  # noqa: E402

TO_EAX = " c5f97ec0 c3"                                                  # vmovd eax,xmm0; ret


def value(e, given):
    """A small calculator for the expressions of vpternlog."""
    if e[0] == "k":
        return e[1]
    if e[0] == "v":
        return given[e[1]]
    if e[0] == "un":
        return ~value(e[2], given) & wide.ONES
    a, b = value(e[2], given), value(e[3], given)
    return {"&": a & b, "|": a | b, "^": a ^ b}[e[1]]


class WideTests(unittest.TestCase):
    def test_512_bits(self):
        text = pseudo("62f17d48fec1 62f3fd483bc101 c5fdfec1" + TO_EAX)       # vpaddd zmm0,zmm0,zmm1; vextracti64x4 ymm1,zmm0,1; vpaddd ymm0,ymm0,ymm1
        self.assertIn("add32(add32(xmm0, xmm1), add32(xmm0_4, xmm1_4))", text)
        self.assertNotIn('ASM("', text)

    def test_mask_keeps_or_clears(self):
        kept, cleared = pseudo("62f16d49fec3" + TO_EAX), pseudo("62f16dc9fec3" + TO_EAX)      # vpaddd zmm0{k1},zmm2,zmm3 without and with {z}
        for text in (kept, cleared):
            self.assertIn("spread32(k1, 0)", text)
        self.assertRegex(kept, r"& t\d+\) \| \(xmm0 & ~\(t\d+\)\)")
        self.assertNotIn("~(", cleared)

    def test_compare_gives_a_mask(self):
        text = pseudo("62f17d4866c9 c5f893c1 c3")                           # vpcmpgtd k1,zmm0,zmm1; kmovw eax,k1
        self.assertIn("tops32(gt32(xmm0, xmm1), 0)", text)
        self.assertIn("tops32(gt32(xmm0_7, xmm1_7), 0) << 0xe", text)
        text = pseudo("62f37d083ec902 c5f893c1 c3")                         # vpcmpleub k1,xmm0,xmm1: not greater, without sign
        self.assertIn("tops8(gtu8(xmm0, xmm1), 0)", text)
        self.assertIn("^ 0xffff", text)

    def test_kortest(self):
        self.assertIn("(k1 & 0xffff) == 0", pseudo("c5f898c9 0f94c0 c3"))
        self.assertIn("(k1 & 0xffff) == 0xffff", pseudo("c5f898c9 0f92c0 c3"))

    def test_every_rule_of_three_bits(self):
        f = pseudo_c.Function.__new__(pseudo_c.Function)
        a, b, c = (("v", n, 8) for n in "abc")
        given = {"a": 0xF0F0F0F0F0F0F0F0, "b": 0xCCCCCCCCCCCCCCCC, "c": 0xAAAAAAAAAAAAAAAA}
        for table in range(256):
            self.assertEqual(value(f.truth(table, a, b, c), given), table * 0x0101010101010101, table)
        self.assertEqual(f.truth(0xFF, a, b, c), ("k", wide.ONES, 8))

    def test_store_under_a_mask(self):
        text = pseudo("62f17e497f07 c3")                                    # vmovdqu32 [rdi]{k1},zmm0
        self.assertEqual(text.count("*(u64 *)(rdi"), 14)                    # seven parts with a distance, read and written back
        self.assertIn("spread32(k1, 0)", text)

    def test_one_value_for_all_places(self):
        text = pseudo("62f1fd385807" + TO_EAX)      # vaddpd ymm0,ymm0,QWORD BCST [rdi]
        self.assertIn("f64_(xmm0) + ", text)
        self.assertNotIn('ASM("', text)

    def test_not_known_is_said(self):
        for code, name in (("62f27e4872c1", "vcvtneps2bf16"), ("62f2764852c2", "vdpbf16ps")):    # bfloat16; vfixupimmps and vdbpsadbw are rebuilt since reva-final-08
            text = pseudo(code + TO_EAX)
            self.assertIn(f'ASM("{name}', text)
            self.assertIn("AFTER(xmm0)", text, name)                        # and the old content is not taken for the new one

    def test_known_since_rx09(self):
        for code, word in (("62f2754836c2", "pick32of8("), ("62f1f70958c2", "spread64("), ("62f1f51858c2", "f64_(xmm1) + f64_(xmm2)"), ("62f27d4990048f", "(k1 & 1)")):
            text = pseudo(code + TO_EAX)
            self.assertIn(word, text)
            self.assertNotIn('ASM("', text)

    def test_blend_pack_and_turn(self):
        self.assertIn("packu16(xmm0, xmm0h)", pseudo("c5f967c1" + TO_EAX))
        self.assertIn("0xffff0000ffff", pseudo("c4e3790ec155" + TO_EAX))
        self.assertIn("ror32(", pseudo("c4e37bf0c707 c3"))

    def test_older_code_is_not_touched(self):
        self.assertNotIn("_4", pseudo("c5fdfec1" + TO_EAX).split("*/")[-1])

    def test_random_code(self):
        rng = random.Random(39)
        for _ in range(150):
            code = b"".join(bytes([0x62, 0xF1 + rng.randrange(3), rng.choice((0x7D, 0xFD, 0x7E, 0x7F, 0xFF, 0x7C)), rng.choice((0x08, 0x28, 0x48, 0x49, 0xC9, 0x58)), rng.randrange(256), 0xC0 | rng.randrange(64), *([rng.randrange(256)] if rng.random() < 0.4 else [])])
                            for _ in range(8))
            self.assertNotIn("unexpected code", pseudo((code + b"\xc3").hex()), code.hex())


if __name__ == "__main__":
    unittest.main()
