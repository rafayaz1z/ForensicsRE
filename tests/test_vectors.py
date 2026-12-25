"""re-29 (G68): floating point and vector instructions in the pseudo-C. The behaviour is compared in the VM (lab/oracle_pseudo_float.py); here the
text of small pieces of machine code is checked."""
import random
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_flow import pe_program  # noqa: E402

from forensicsre.engines.binary import vectors  # noqa: E402


def pseudo(code, bits=64):
    p = pe_program(bytes.fromhex(code), bits)
    if type(p) is tuple:
        p = p[0]
    list(p.listing())
    return "\n".join(p.pseudo())


class FloatTests(unittest.TestCase):
    def test_one_float(self):
        text = pseudo("f20f58c1 f20f59c0 c3")                           # addsd xmm0,xmm1; mulsd xmm0,xmm0; ret
        self.assertIn("f64 entry(", text)
        self.assertIn("(f64 xmm0_, f64 xmm1_)", text)
        self.assertIn("f64_(xmm0) + f64_(xmm1)", text)
        self.assertNotIn("ASM(\"", text)

    def test_result_in_rax_stays_whole(self):
        text = pseudo("f20f2cc0 c3")                                    # cvttsd2si eax,xmm0; ret
        self.assertIn("u64 entry(", text)
        self.assertIn("int32(f64_(xmm0))", text)

    def test_compare_and_no_number(self):
        self.assertIn("f64_(xmm0) > f64_(xmm1)", pseudo("660f2ec1 0f97c0 c3"))          # ucomisd; seta al
        self.assertIn("!(f64_(xmm0) >= f64_(xmm1))", pseudo("660f2ec1 0f92c0 c3"))     # setb is true when a value is no number
        self.assertIn("__builtin_isunordered(f64_(xmm0), f64_(xmm1))", pseudo("660f2ec1 0f9ac0 c3"))

    def test_upper_half(self):
        text = pseudo("660f68c1 660f7ec0 c3")                           # punpckhbw xmm0,xmm1; movd eax,xmm0; ret
        self.assertIn("mixlo8(xmm0h, xmm1h)", text)
        self.assertIn("mixlo8(xmm0, xmm1)", pseudo("660f60c1 660f7ec0 c3"))             # punpcklbw

    def test_lanes(self):
        text = pseudo("660ffec1 660f72f003 660f7ec0 c3")                # paddd; pslld xmm0,3; movd eax,xmm0
        self.assertIn("shl32(add32(xmm0, xmm1), 3)", text)
        self.assertIn("EACH(add32, u32, a[i] + b[i])", text)
        self.assertNotIn("EACH(add8,", text)                            # only what is used is explained

    def test_unknown_instruction_is_said(self):
        text = pseudo("0fc7f8 660f7ec0 c3")                             # rdseed eax (a random number of the processor, not rebuilt); movd eax,xmm0; ret
        self.assertIn('ASM("', text)
        self.assertIn("1 instructions were not rebuilt", text)

    def test_no_helpers_without_floats(self):
        self.assertNotIn("f64_", pseudo("488d0437 c3"))

    def test_unknown_start_of_a_register_in_32_bit_code(self):
        self.assertIn("ASM(\"", pseudo("f20f58c1 660f7ec0 c3", 32))         # no float comes in a register there: the older way is used

    def test_literals(self):
        for value, want in ((1.5, "1.5"), (0.1, "0.1"), (3.0, "3.0"), (-2.0, "-2.0")):
            self.assertEqual(vectors.literal(struct.unpack("<Q", struct.pack("<d", value))[0], 8), want)
            self.assertEqual(vectors.literal(struct.unpack("<I", struct.pack("<f", value))[0], 4), want + "f")
        self.assertEqual(vectors.literal(struct.unpack("<I", struct.pack("<f", 1e9))[0], 4), "1e+09f")
        self.assertIsNone(vectors.literal(0x7FF8000000000000, 8))        # no number: stays as its bits

    def test_random_code(self):
        rng = random.Random(29)
        for _ in range(60):
            code = b"".join(bytes([rng.choice((0x66, 0xF2, 0xF3, 0x66)), 0x0F, rng.randrange(0x10, 0xFF), 0xC0 | rng.randrange(64)]) + bytes([rng.randrange(256)]) * rng.randrange(2) for _ in range(12))
            text = pseudo((code + b"\xc3").hex())
            self.assertNotIn("unexpected code", text, code.hex())


if __name__ == "__main__":
    unittest.main()
