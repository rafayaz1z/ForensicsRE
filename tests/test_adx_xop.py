"""rx-18 (G68): adcx, adox and AMD's XOP in the pseudo-C of x86 code.

The results were compared in lab/oracle_pseudo_adx_xop.py (docs/oracle/adx-xop-2026-12-22.txt): adcx and adox against the real instructions, XOP against
plain C written from AMD's description (no lab computer has XOP). Here: the text says what it should, and what is still not rebuilt stays an ASM line."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_vectors import pseudo  # noqa: E402

from forensicsre.engines.binary import vector_helpers  # noqa: E402

EAX = " 660f7ec0 c3"                                                       # movd eax,xmm0; ret


class AdxTests(unittest.TestCase):
    def test_adcx_chain_needs_no_unknown_flag(self):
        text = pseudo("31c0 66480f38f6ca 66480f38f6ca 0f92c0 c3")           # xor eax,eax; adcx rcx,rdx; adcx rcx,rdx; setc al; ret
        self.assertNotIn('ASM("', text)
        self.assertNotIn("flag_", text)

    def test_adox_keeps_the_carry_of_the_add_before(self):
        text = pseudo("4801d1 f3480f38f6ca 0f92c0 0f90c4 c3")              # add rcx,rdx; adox rcx,rdx; setc al; seto ah; ret
        self.assertNotIn('ASM("', text)
        self.assertNotIn("flag_", text)

    def test_other_flags_after_adcx_are_said_unknown(self):
        text = pseudo("31c0 66480f38f6ca 0f94c0 c3")                        # adcx changes only the carry: the zero flag of xor is not followed
        self.assertIn("flag_e", text)


class XopTests(unittest.TestCase):
    def test_forms_are_rebuilt(self):
        for code, word in (("8fe97092c0", "xop_rot32("), ("8fe878c0c003", "xop_rot8("), ("8fe97099c0", "xop_sha16("), ("8fe878ecc100", "xop_comltu8("),
                           ("8fe978c3c1", "xop_haddi8_64("), ("8fe8788ec120", "xop_macss32(")):
            with self.subTest(word):
                text = pseudo(code + EAX)
                self.assertIn(word, text)
                self.assertNotIn('ASM("', text)

    def test_vpcmov_is_plain_logic(self):
        text = pseudo("8fe87ca2c120" + EAX)                                 # vpcmov ymm0,ymm0,ymm1,ymm2
        self.assertNotIn('ASM("', text)
        self.assertIn("~", text)

    def test_vpperm(self):                                                 # rebuilt since reva-final-08
        text = pseudo("8fe878a3c120" + EAX)
        self.assertNotIn('ASM("vpperm', text)
        self.assertIn("xop_perm(", text)

    def test_helpers_are_whole(self):
        for name in ("xop_rot8", "xop_shl64", "xop_sha16", "xop_comfalsei32", "xop_comtrueu64", "xop_haddu8_16", "xop_hsubi32_64", "xop_macs16", "xop_macss32"):
            with self.subTest(name):
                text = vector_helpers.helper(name)[0]
                self.assertEqual(text.count("("), text.count(")"))
                self.assertIn(name, text)
        self.assertIsNone(vector_helpers.helper("xop_rot128"))


if __name__ == "__main__":
    unittest.main()
