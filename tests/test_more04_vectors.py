"""reva-more-04 (G68): new instruction forms of ARM and MIPS: SME, SVE2, bfloat16, half-size numbers, memory tags (ARM); DSP and MSA (MIPS).
The words come from objdump, the meanings were compared with the real instructions under qemu (docs/oracle/vectors-more04-2026-12-23.txt)."""
import random
import re
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import mips_vectors, mips_words, risc, risc_helpers, risc_lift, vector_helpers, vectors  # noqa: E402

DSP = {  # word: (objdump's text, a helper its meaning uses)
    0x7C832B90: ("addq_s.ph a1,a0,v1", "dsp_addq_s_ph"), 0x7C832990: ("muleu_s.ph.qbl a1,a0,v1", "dsp_mulu_s_ph"), 0x7C832E51: ("cmpgdu.lt.qb a1,a0,v1", "dsp_cmp_lt_qb"), 0x7C85000C: ("insv a1,a0", "dsp_insv"),
    0x7C8316B0: ("dpaqx_sa.w.ph $ac2,a0,v1", "acc_stop32"), 0x7C831430: ("maq_sa.w.phl $ac2,a0,v1", "acc_stop33"), 0x7C0511B8: ("extr_rs.w a1,$ac2,0x0", "acc_extr_rs"), 0x7C0512B8: ("extpdp a1,$ac2,0x0", "acc_field"),
    0x7C6016F8: ("shilov $ac2,v1", "acc_shift"), 0x7C8017F8: ("mthlip a0,$ac2", None), 0x70831000: ("madd $ac2,a0,v1", None), 0x70831005: ("msubu $ac2,a0,v1", None)}
MSA = {
    0x78820810: ("adds_a.b $w0,$w1,$w2", "msa_adds_a8"), 0x7B820814: ("ilvod.b $w0,$w1,$w2", None), 0x78050819: ("sldi.b $w0,$w1[5]", "msa_slide"), 0x79001019: ("insert.b $w0[0],v0", None),
    0x7B22080D: ("binsl.h $w0,$w1,$w2", "msa_binsl16"), 0x78A20814: ("splat.h $w0,$w1[v0]", "msa_vshf16"), 0x78420815: ("vshf.w $w0,$w1,$w2", "msa_vshf32"), 0x7B24081E: ("ftrunc_u.w $w0,$w1", "msa_ftrunc_u32"),
    0x7BE2081B: ("fmax_a.d $w0,$w1,$w2", "msa_fmax_a64"), 0x7B21081E: ("fclass.d $w0,$w1", "msa_fclass64"), 0x7A02081B: ("fexdo.h $w0,$w1,$w2", "msa_to_f16"), 0x7BA2081C: ("msubr_q.w $w0,$w1,$w2", "msa_msubr_q32")}
ARM = {0x2E42FC20: ("bfdot", "bf_dot"), 0x6E42EC20: ("bfmmla", "bf_grid"), 0x1E634000: ("bfcvt", "bf_of32"), 0x1E28C020: ("frint32x", "round_fit32x_32"), 0xD9200820: ("stg", "tag_store"), 0x9AC21020: ("irg", "tag_random")}


def names(e, out: set) -> set:
    if type(e) in (tuple, list):
        if len(e) > 1 and e[0] == "fn":
            out.add(e[1])
        for x in e:
            names(x, out)
    return out


def known(name: str) -> bool:
    """Has the pseudo-C a text for this helper?"""
    return risc_helpers.helper(name) is not None or name in {x[0] for x in vectors.LANES} or name in "\n".join(vector_helpers.helpers({name}))


class MipsTests(unittest.TestCase):
    def test_words_read_like_objdump_and_have_a_meaning(self):
        for table, wide in ((DSP, False), (MSA, True)):
            for big in (False, True):
                arch = risc_lift.Mips(32, big, wide)
                for word, (text, helper) in table.items():
                    with self.subTest(text, big=big):
                        step, _ = arch.step(word.to_bytes(4, "big" if big else "little"), 0, 0x1000, None)
                        self.assertEqual(re.sub(r"\s+", " ", step.text).replace(", ", ","), text)
                        used = names(arch.lift(step), set())
                        if helper:
                            self.assertTrue(any(u.startswith(helper) for u in used), used)

    def test_branches(self):
        arch = risc_lift.Mips(32, False, True)
        for word, name in ((0x47C10002, "bnz.w"), (0x45610002, "bz.v"), (0x041C0003, "bposge32")):
            step, _ = arch.step(word.to_bytes(4, "little"), 0, 0x1000, None)
            self.assertEqual(step.name, name)
            way = arch.way(step)
            self.assertEqual((way[0], way[2]), ("if", 0x1004 + 4 * (word & 0xFF)))

    def test_msa_needs_registers_of_64_bits(self):
        arch = risc_lift.Mips(32, False)
        step, _ = arch.step((0x78820810).to_bytes(4, "little"), 0, 0x1000, None)
        self.assertRaises(risc_lift.Unlifted, arch.lift, step)

    def test_the_program_says_how_wide_its_registers_are(self):
        def ask(flags: bytes, header: int = 0) -> bool:
            return risc._wide_floats(b"\x7fELF\x01" + bytes(11) + flags, {"format": "elf", "header": {"flags": header}, "sections": [{"name": ".MIPS.abiflags", "offset": 16}] if flags else []})
        self.assertTrue(ask(bytes((0, 0, 32, 5, 1, 3, 0, 6))))             # MSA
        self.assertFalse(ask(bytes((0, 0, 32, 2, 1, 1, 0, 1))))            # the ordinary kind
        self.assertFalse(ask(b""))
        self.assertTrue(ask(b"", 0x200))

    def test_any_word_is_either_explained_or_refused(self):
        r, start = random.Random(4), time.monotonic()
        rows = [(m, v) for found in mips_words.rows().values() for m, v, _ in found]
        for wide in (False, True):
            arch, used = risc_lift.Mips(32, False, wide), set()
            for i in range(12_000):
                mask, value = rows[r.randrange(len(rows))] if i % 2 else (0xFC000000, 0x78000000)
                step, _ = arch.step((r.getrandbits(32) & ~mask | value).to_bytes(4, "little"), 0, 0x1000, None)
                if step.name == "(bad)":
                    continue
                try:
                    names(arch.lift(step), used)
                except risc_lift.Unlifted:
                    pass
            for name in used:
                self.assertTrue(known(name), name)
        self.assertLess(time.monotonic() - start, 60)

    def test_helpers_are_whole(self):
        for name, (text, needs) in mips_vectors.TEXT.items():
            self.assertEqual((text.count("{"), text.count("(")), (text.count("}"), text.count(")")), name)
            for other in needs:
                self.assertTrue(known(other), other)

    def test_what_stays_assembly(self):
        arch = risc_lift.Mips(32, False, True)
        for word in (0x7C4100A8, 0x787E0059):                              # lbe at,1(v0): memory of the user; cfcmsa: control register
            step, _ = arch.step(word.to_bytes(4, "little"), 0, 0x1000, None)
            if step.name != "(bad)":
                self.assertRaises(risc_lift.Unlifted, arch.lift, step)


class ArmTests(unittest.TestCase):
    def test_new_words_have_a_meaning(self):
        arch = risc_lift.Arm64()
        for word, (name, helper) in ARM.items():
            with self.subTest(name):
                step, _ = arch.step(word.to_bytes(4, "little"), 0, 0, None)
                self.assertEqual(step.name, name)
                self.assertIn(helper, str(arch.lift(step)))

    def test_compare_and_branch_is_a_condition(self):
        arch = risc_lift.Arm64()
        for word, name in ((0x74000020, "cbgt"), (0x74C00020, "cbeq")):
            step, _ = arch.step(word.to_bytes(4, "little"), 0, 0x1000, None)
            self.assertEqual((step.name, arch.way(step)[0], arch.way(step)[2]), (name, "if", 0x1004))

    def test_words_of_whole_scalable_vectors_are_read_but_stay_assembly(self):
        arch = risc_lift.Arm64()
        for word, text in ((0x4527B35C, "luti2 z28.b, {z26.b}, z7[0]"), (0x45F4CB50, "histcnt z16.d, p2/z, z26.d, z20.d")):
            step, _ = arch.step(word.to_bytes(4, "little"), 0, 0, None)
            self.assertEqual(step.text, text)
            self.assertRaises(risc_lift.Unlifted, arch.lift, step)

    def test_an_authenticated_load_is_not_taken_for_a_byte_load(self):
        step, _ = risc_lift.Arm64().step((0xF8A00420).to_bytes(4, "little"), 0, 0, None)     # ldrab x0, [x1]
        self.assertEqual(step.name, "ldrab")
        self.assertRaises(risc_lift.Unlifted, risc_lift.Arm64().lift, step)


if __name__ == "__main__":
    unittest.main()
