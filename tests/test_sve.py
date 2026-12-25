"""rx-17: ARM64 SVE words (bits 28:25 = 0010) read by our own reader, checked against GNU objdump 2.46 text.

Every sample below is one word per instruction name, taken from objdump's listing of 200,000 random SVE words and of loops that
clang built with -march=armv8.2-a+sve and armv9-a+sve2 (lab/sve_run.sh, lab/oracle_sve.py). READ_LATER are words of families
that were unknown before reva-more-04 (table data/arm64_words.txt); NO_WORDS are no instructions: they must stay "(bad)".
"""
import random
import unittest

from forensicsre.engines.binary import arm64, risc_lift

SAMPLES = [
    (0x0460e3e9, "cnth x9"),
    (0x04bf504a, "rdvl x10, #2"),
    (0x25b8c060, "mov z0.s, #3"),
    (0x2518e3e0, "ptrue p0.b"),
    (0xa40a4021, "ld1b {z1.b}, p0/z, [x1, x10]"),
    (0x85804583, "ldr z3, [x12, #1, mul vl]"),
    (0x0470e7eb, "dech x11"),
    (0x04804441, "mla z1.s, p1/m, z2.s, z0.s"),
    (0x0420bc62, "movprfx z2, z3"),
    (0xe40a4001, "st1b {z1.b}, p0, [x0, x10]"),
    (0x0431e3ea, "incb x10, all, mul #2"),
    (0xe5804582, "str z2, [x12, #1, mul vl]"),
    (0x65820821, "fmul z1.s, z1.s, z2.s"),
    (0x65982020, "fadda s0, p0, s0, z1.s"),
    (0x24828012, "cmpgt p2.s, p0/z, z0.s, z2.s"),
    (0x048a0022, "smin z2.s, p0/m, z2.s, z1.s"),
    (0x05636842, "uzp1 z2.h, z2.h, z3.h"),
    (0x05a5d403, "sel z3.s, p5, z0.s, z5.s"),
    (0x04a0e3e8, "cntw x8"),
    (0x04b0e7eb, "decw x11"),
    (0x25e8c002, "smax z2.d, z2.d, #0"),
    (0x04e00040, "add z0.d, z2.d, z0.d"),
    (0x04c12000, "uaddv d0, p0, z0.d"),
    (0x058000e1, "and z1.s, z1.s, #0xff"),
    (0x04b0e3e8, "incw x8"),
    (0x2481a061, "cmpeq p1.s, p0/z, z3.s, z1.s"),
    (0x04a1a801, "adr z1.s, [z0.s, z1.s, lsl #2]"),
    (0xe4ca4001, "st1h {z1.s}, p0, [x0, x10, lsl #1]"),
    (0xc4834960, "ld1h {z0.d}, p2/z, [x11, z3.d, uxtw]"),
    (0xe5e2fc57, "st1d {z23.d}, p7, [x2, #2, mul vl]"),
    (0x24b85f3f, "cmphi p15.s, p7/z, z25.s, #97"),
    (0xa447c0ce, "ld3b {z14.b-z16.b}, p0/z, [x6, x7]"),
    (0x844996ef, "ld1rb {z15.b}, p5/z, [x23, #9]"),
    (0xa550666d, "ldff1w {z13.s}, p1/z, [x19, x16, lsl #2]"),
    (0x04339464, "lsr z4.h, z3.h, #13"),
    (0xc4b0090d, "ld1sh {z13.d}, p2/z, [x8, z16.d, uxtw #1]"),
    (0xa513c171, "ldnt1w {z17.s}, p0/z, [x11, x19, lsl #2]"),
    (0x6568b48e, "fmsb z14.h, p5/m, z4.h, z8.h"),
    (0xa5f96f0e, "ldff1d {z14.d}, p3/z, [x24, x25, lsl #3]"),
    (0xc4a8f065, "ldff1h {z5.d}, p4/z, [z3.d, #16]"),
    (0xa569ec07, "ld4w {z7.s-z10.s}, p3/z, [x0, #-28, mul vl]"),
    (0xc40724a1, "ldff1sb {z1.d}, p1/z, [x5, z7.d, uxtw]"),
    (0x24a2658f, "cmplo p15.s, p1/z, z12.s, #9"),
    (0xc5425ec3, "ld1w {z3.d}, p7/z, [x22, z2.d, sxtw]"),
    (0x25c33744, "cmplt p4.d, p5/z, z26.d, #3"),
    (0xa530d88f, "ld2w {z15.s-z16.s}, p6/z, [x4, x16, lsl #2]"),
    (0xa586a3a0, "ld1sb {z0.d}, p0/z, [x29, #6, mul vl]"),
    (0x04f50791, "sub z17.d, z28.d, z21.d"),
    (0x85dda9da, "ld1rsb {z26.s}, p2/z, [x14, #29]"),
    (0xe5837ba8, "stnt1d {z8.d}, p6, [x29, x3, lsl #3]"),
    (0x0490ca26, "mad z6.s, p2/m, z16.s, z17.s"),
    (0xe517a775, "st1w {z21.d}, p1, [x27, z23.d]"),
    (0xe515f751, "stnt1w {z17.s}, p5, [x26, #5, mul vl]"),
    (0xc55613ef, "ld1sw {z15.d}, p4/z, [sp, z22.d, sxtw]"),
    (0xa55da6cc, "ldnf1w {z12.s}, p1/z, [x22, #-3, mul vl]"),
    (0xa497b98f, "ldnf1sw {z15.d}, p6/z, [x12, #7, mul vl]"),
    (0xe4b6e53d, "st2h {z29.h-z30.h}, p1, [x9, #12, mul vl]"),
    (0x840e6e2b, "ldff1b {z11.s}, p3/z, [x17, z14.s, uxtw]"),
    (0x04eb4870, "index z16.d, #3, x11"),
    (0xa51e77b2, "ldff1sh {z18.d}, p5/z, [x29, x30, lsl #1]"),
    (0xe4f8746d, "st4h {z13.h-z16.h}, p5, [x3, x24, lsl #1]"),
    (0x84fd9ce2, "ld1rsw {z2.d}, p7/z, [x7, #244]"),
    (0xa54cca3e, "ld3w {z30.s-z0.s}, p2/z, [x17, x12, lsl #2]"),
    (0xe5b67503, "st2d {z3.d-z4.d}, p5, [x8, x22, lsl #3]"),
    (0xc5032239, "ldff1sw {z25.d}, p0/z, [x17, z3.d, uxtw]"),
    (0x24ebdd04, "cmphs p4.d, p7/z, z8.d, #47"),
    (0xe5fd749b, "st4d {z27.d-z30.d}, p5, [x4, x29, lsl #3]"),
    (0x249aed1d, "cmpls p13.s, p3/z, z8.s, z26.d"),
    (0x04dbbb62, "cnot z2.d, p6/m, z27.d"),
    (0x65436ce7, "fcmeq p7.h, p3/z, z7.h, z3.h"),
    (0x84c9b762, "ld1rh {z2.h}, p5/z, [x27, #18]"),
    (0xa4f1d748, "ld4h {z8.h-z11.h}, p5/z, [x26, x17, lsl #1]"),
    (0xe539e15e, "st2w {z30.s-z31.s}, p0, [x10, #-14, mul vl]"),
    (0x25d52d7a, "cmple p10.d, p3/z, z11.d, #-11"),
    (0x04996e73, "mls z19.s, p3/m, z19.s, z25.s"),
    (0xa590dea6, "ldnt1d {z6.d}, p7/z, [x21, x16, lsl #3]"),
    (0x85d1e2d3, "ld1rd {z19.d}, p0/z, [x22, #136]"),
    (0x65ef624e, "fnmls z14.d, p0/m, z18.d, z15.d"),
    (0x65985078, "fcmgt p8.s, p4/z, z3.s, z24.s"),
    (0x65a21704, "fmla z4.s, p5/m, z24.s, z2.s"),
    (0x2455291b, "cmpne p11.h, p2/z, z8.h, z21.d"),
    (0xa497c0e1, "ldnt1h {z1.h}, p0/z, [x7, x23, lsl #1]"),
    (0x0502d1f5, "orr z21.d, z21.d, #0x3fffc000000000"),
    (0x04b09ec5, "lsl z5.d, z22.d, #16"),
    (0xa435deee, "ld2b {z14.b-z15.b}, p7/z, [x23, x21]"),
    (0x8547e38b, "ld1rw {z11.d}, p0/z, [x28, #28]"),
    (0x6594c5ba, "facge p10.s, p1/z, z13.s, z20.s"),
    (0x65a5c205, "fnmad z5.s, p0/m, z16.s, z5.s"),
    (0x0542e3ad, "eor z13.d, z13.d, #0xfffffff000000003"),
    (0x053a0d26, "ext z6.b, z6.b, z9.b, #211"),
    (0xc5aec41c, "ld1d {z28.d}, p1/z, [z0.d, #112]"),
    (0x855daa8f, "ld1rsh {z15.s}, p2/z, [x20, #58]"),
    (0xa438acdc, "ldnf1b {z28.h}, p3/z, [x6, #-8, mul vl]"),
    (0xe571e7e7, "st4w {z7.s-z10.s}, p1, [sp, #4, mul vl]"),
    (0x65d0cba5, "fcmuo p5.d, p2/z, z29.d, z16.d"),
    (0x041206c1, "smulh z1.b, p1/m, z1.b, z22.b"),
    (0x654a47a9, "fcmge p9.h, p1/z, z29.h, z10.h"),
    (0x65a4ea41, "fnmsb z1.s, p2/m, z18.s, z4.s"),
    (0x241a90e1, "cmpge p1.b, p4/z, z7.b, z26.b"),
    (0x65752953, "fmls z19.h, p2/m, z10.h, z21.h"),
    (0x0411ea49, "msb z9.b, p2/m, z17.b, z18.b"),
    (0x04a41623, "uqadd z3.s, z17.s, z4.s"),
    (0xe42d7525, "st2b {z5.b-z6.b}, p5, [x9, x13]"),
    (0xe551664f, "st3w {z15.s-z17.s}, p1, [x18, x17, lsl #2]"),
    (0xa4c5f6d7, "ld3h {z23.h-z25.h}, p5/z, [x22, #15, mul vl]"),
    (0xa4b5da30, "ld2h {z16.h-z17.h}, p6/z, [x17, x21, lsl #1]"),
    (0x65f3921d, "fmad z29.d, p4/m, z16.d, z19.d"),
    (0x659c0ee3, "ftsmul z3.s, z23.s, z28.s"),
    (0xe44c74b8, "st3b {z24.b-z26.b}, p5, [x5, x12]"),
    (0x65421c72, "frsqrts z18.h, z3.h, z2.h"),
    (0x05376484, "zip2 z4.b, z4.b, z23.b"),
    (0x04695373, "addpl x19, x9, #27"),
    (0xa5d2aef3, "ldnf1sb {z19.h}, p3/z, [x23, #2, mul vl]"),
    (0x04771951, "sqsub z17.h, z10.h, z23.h"),
    (0x6545813f, "fminnm z31.h, p0/m, z31.h, z9.h"),
    (0x658c9363, "fdivr z3.s, p4/m, z3.s, z27.s"),
    (0x05e66117, "zip1 z23.d, z8.d, z6.d"),
    (0x041084e8, "asr z8.b, p1/m, z8.b, z7.b"),
    (0xa4fea6b1, "ldnf1h {z17.d}, p1/z, [x21, #-2, mul vl]"),
    (0xa5f4bdcc, "ldnf1d {z12.d}, p7/z, [x14, #4, mul vl]"),
    (0xe47b65de, "st4b {z30.b-z1.b}, p1, [x14, x27]"),
    (0x2567c87d, "uqsub z29.h, z29.h, #67"),
    (0x25b108ba, "whilehi p10.s, w5, w17"),
    (0x053c711a, "trn1 z26.b, z8.b, z28.b"),
    (0xe411faeb, "stnt1b {z11.b}, p6, [x23, #1, mul vl]"),
    (0x25600c12, "whilels p2.h, w0, w0"),
    (0xa407f116, "ldnt1b {z22.b}, p4/z, [x8, #7, mul vl]"),
    (0x04049d9b, "asrd z27.b, p7/m, z27.b, #4"),
    (0x05bd6f3d, "uzp2 z29.s, z25.s, z29.s"),
    (0xe495ea9b, "stnt1h {z27.h}, p2, [x20, #5, mul vl]"),
    (0xe5d8f9bb, "st3d {z27.d-z29.d}, p6, [x13, #-24, mul vl]"),
    (0x0492a2e4, "sxth z4.s, p0/m, z23.s"),
    (0x65dd63ff, "fcmne p15.d, p0/z, z31.d, z29.d"),
    (0xe4d86100, "st3h {z0.h-z2.h}, p0, [x8, x24, lsl #1]"),
    (0x04940457, "sdiv z23.s, p1/m, z23.s, z2.s"),
    (0x25ab027e, "whilegt p14.s, w19, w11"),
    (0x04d51b67, "udiv z7.d, p6/m, z7.d, z27.d"),
    (0x046411df, "sqadd z31.h, z14.h, z4.h"),
    (0xa5adc03a, "ld2d {z26.d-z27.d}, p0/z, [x1, x13, lsl #3]"),
    (0xa53cbf22, "ldnf1sh {z2.s}, p7/z, [x25, #-4, mul vl]"),
    (0x65c682c9, "fmax z9.d, p0/m, z9.d, z22.d"),
    (0xa5cbe389, "ld3d {z9.d-z11.d}, p0/z, [x28, #-15, mul vl]"),
    (0xa462c8cf, "ld4b {z15.b-z18.b}, p2/z, [x6, x2]"),
    (0x65990278, "fadd z24.s, z19.s, z25.s"),
    (0x05e4752c, "trn2 z12.d, z9.d, z4.d"),
    (0x65fc42ff, "fnmla z31.d, p0/m, z23.d, z28.d"),
    (0x65849782, "fmaxnm z2.s, p5/m, z2.s, z28.s"),
    (0x658ae6b2, "facgt p2.s, p1/z, z21.s, z10.s"),
    (0xa5e1ca1f, "ld4d {z31.d-z2.d}, p2/z, [x16, x1, lsl #3]"),
    (0x04cb30f1, "uminv d17, p4, z7.d"),
    (0x044d0050, "uabd z16.h, p0/m, z16.h, z2.h"),
    (0x65c03bc0, "faddv d0, p6, z30.d"),
    (0x257a0448, "whilelt p8.h, w2, w26"),
    (0x04d9a5dd, "clz z29.d, p1/m, z14.d"),
    (0x04960fe6, "sdivr z6.s, p3/m, z6.s, z31.s"),
    (0x659a04bd, "fsub z29.s, z5.s, z26.s"),
    (0x25b8057f, "whilele p15.s, w11, w24"),
    (0x04558c79, "lsrr z25.h, p3/m, z25.h, z3.h"),
    (0x0483183a, "subr z26.s, p6/m, z26.s, z1.s"),
    (0x0456a6e8, "abs z8.h, p1/m, z23.h"),
    (0x257e0382, "whilege p2.h, w28, w30"),
    (0x040c1b2d, "sabd z13.b, p6/m, z13.b, z25.b"),
    (0x256f0860, "whilehs p0.h, w3, w15"),
    (0x04d494a4, "asrr z4.d, p5/m, z4.d, z5.d"),
    (0x0493b7ac, "uxth z12.s, p5/m, z29.s"),
    (0x04931f48, "umulh z8.s, p7/m, z8.s, z26.s"),
    (0x04d7bc00, "neg z0.d, p7/m, z0.d"),
    (0x25a9c890, "umax z16.s, z16.s, #68"),
    (0x25370f0c, "whilelo p12.b, w24, w23"),
    (0x65c62d4b, "fmaxv d11, p3, z10.d"),
    (0x04fa329c, "bic z28.d, z20.d, z26.d"),
    (0x04482b8e, "smaxv h14, p2, z28.h"),
    (0x04ca3857, "sminv d23, p6, z2.d"),
    (0x04deb957, "not z23.d, p6/m, z10.d"),
    (0x049012ca, "mul z10.s, p4/m, z10.s, z22.s"),
    (0x659718b5, "frecps z21.s, z5.s, z23.s"),
    (0x0491b360, "uxtb z0.s, p4/m, z27.s"),
    (0x0490a982, "sxtb z2.s, p2/m, z12.s"),
    (0x045a2712, "andv h18, p1, z24.h"),
    (0x25abc38d, "umin z13.s, z13.s, #28"),
    (0x65488984, "fabd z4.h, p2/m, z4.h, z12.h"),
    (0x0497145d, "udivr z29.s, p5/m, z29.s, z2.s"),
    (0x04f8e700, "decd x0, #24, mul #9"),
    (0x65439f15, "fsubr z21.h, p7/m, z21.h, z24.h"),
    (0x04c93cd3, "umaxv d19, p7, z6.d"),
    (0x04e2e3bf, "cntd xzr, mul4, mul #3"),
    (0x045925b5, "eorv h21, p1, z13.h"),
    (0x049db117, "fneg z23.s, p4/m, z8.s"),
    (0x654a879e, "fmulx z30.h, p1/m, z30.h, z28.h"),
    (0x04002df5, "saddv d21, p3, z15.b"),
    (0x04d79e26, "lslr z6.d, p7/m, z6.d, z17.d"),
    (0x0422e267, "cntb x7, #19, mul #3"),
    (0x049caedd, "fabs z29.s, p3/m, z22.s"),
    (0x042353a0, "addvl x0, x3, #29"),
    (0x04d4ab14, "sxtw z20.d, p2/m, z24.d"),
    (0x0473e1a8, "inch x8, vl256, mul #4"),
    (0x0498b824, "cls z4.s, p6/m, z1.s"),
    (0x04f1e3bd, "incd x29, mul4, mul #2"),
    (0x65c79b99, "fmin z25.d, p6/m, z25.d, z28.d"),
    (0x65453908, "fminnmv h8, p6, z8.h"),
    (0x65c99713, "fscale z19.d, p5/m, z19.d, z24.d"),
    (0x65c730f6, "fminv d22, p4, z7.d"),
    (0x043de77d, "decb x29, #27, mul #14"),
    (0x04d8266d, "orv d13, p1, z19.d"),
    (0x654d950d, "fdiv z13.h, p5/m, z13.h, z8.h"),
    (0x04d5bf3e, "uxtw z30.d, p7/m, z25.d"),
    (0x65842e3d, "fmaxnmv s29, p3, z17.s"),
    (0x049abf29, "cnt z9.s, p7/m, z25.s"),
]

NO_WORDS = (0x00010000, 0xDAC05800, 0xFFFFFFFF)
READ_LATER = [
    (0x64590992, "fcmla z18.h, p2/m, z12.h, z25.h, #0"),
    (0x84690847, "prfb #7, p2, [x2, z9.s, sxtw]"),
    (0x44de1411, "cdot z17.d, z0.h, z30.h, #90"),
    (0x45f4cb50, "histcnt z16.d, p2/z, z26.d, z20.d"),
    (0xa419003b, "ld1rqb {z27.b}, p0/z, [x1, x25]"),
    (0x64dab43f, "fcvt z31.d, p5/z, z1.h"),
    (0x4527b35c, "luti2 z28.b, {z26.b}, z7[0]"),
    (0x4537930b, "match p11.b, p4/z, z24.b, z23.b"),
]


def text(word: int) -> str:
    return arm64.decode(word.to_bytes(4, "little"), 0, 0x1000).text


class SveTest(unittest.TestCase):
    def test_every_sample_reads_as_objdump_writes_it(self):
        for word, want in SAMPLES:
            with self.subTest(word=hex(word)):
                self.assertEqual(text(word), want)

    def test_no_instruction_stays_unknown(self):
        for word in NO_WORDS:
            self.assertTrue(text(word).startswith(".inst"), text(word))

    def test_families_read_later(self):
        for word, theirs in READ_LATER:
            with self.subTest(word=hex(word), objdump=theirs):
                self.assertEqual(text(word), theirs)

    def test_random_sve_words_never_break_the_reader(self):
        rng = random.Random(17)
        for _ in range(20000):
            word = rng.getrandbits(32) & ~(15 << 25) | 2 << 25
            one = arm64.decode(word.to_bytes(4, "little"), 0, 0)
            self.assertTrue(one.name)

    def test_compiled_loop_words(self):
        """Words from the clang-built loops: predicate set-up, loads, compare, minimum, store and the loop counter."""
        self.assertEqual(text(0x2518E3E0), "ptrue p0.b")
        self.assertEqual(text(0x24828012), "cmpgt p2.s, p0/z, z0.s, z2.s")
        self.assertEqual(text(0x04804441), "mla z1.s, p1/m, z2.s, z0.s")
        self.assertEqual(text(0xE58045C2), "str z2, [x14, #1, mul vl]")

    def test_pseudo_c_keeps_sve_as_asm_lines(self):
        """The pseudo-C must not read z and p registers as x registers: every SVE step stays an ASM(...) line."""
        arch = risc_lift.Arm64()
        for word in (0xE58045C2, 0x04BF5020, 0x04A0E3E8, 0x2518E3E0, 0x04200020, 0x0420BC62):
            step = risc_lift.Step(arm64.decode(word.to_bytes(4, "little"), 0, 0x1000))
            with self.subTest(text=step.text):
                with self.assertRaises(risc_lift.Unlifted):
                    arch._lift(step)


if __name__ == "__main__":
    unittest.main()
