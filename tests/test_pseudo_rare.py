"""rx-09 (G68): rare instructions in the pseudo-C: x86 (string compares, AES, atomic steps, old floating point unit, AVX-512 forms) and ARM (numbers that stop at their
limit, mixed trays, memory shared between threads, system calls). The results were compared with the real instructions in lab/oracle_pseudo_rare.py, oracle_pseudo_old.py
and oracle_pseudo_neon.py (docs/oracle/pseudo-rare-2026-12-20.txt); here: the text says what it should, and nothing odd stops the tool."""
import random
import re
import struct
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_vectors import pseudo  # noqa: E402

from forensicsre.engines.binary import arm32, arm64, armflow, pseudo_more, risc, risc_helpers, risc_lift, risc_more, vector_helpers  # noqa: E402

EAX = " 660f7ec0 c3"                                                       # movd eax,xmm0; ret
ARM64 = {  # word: a helper or a sign that its meaning must hold
    0x0E7E0FFE: "sqadd16", 0x4E209C00: None, 0x4EFE8FFE: "eq64", 0x6E3E5FFE: "uqrshl8", 0x0F0F27FF: "srshr8", 0x0F0F8FFF: "shrink16", 0x0E214BFF: "shrinks16", 0x4C408C1E: "unmix2_64",
    0x4C00401C: None, 0xB8E08040: "atomic_swap32", 0xB8E00040: "atomic_add32", 0x885FFC43: "load_linked32", 0x8804FC40: "store_linked32", 0xC87F9041: "load_linked_pair", 0xD4000001: "linux_call_arm64",
    0x1AC14000: "crc32_8", 0x1AC15800: "crc32c_32", 0x4E284BFE: "aes_enclast", 0x5E1D03DF: "sha1_c", 0x5E1D43DF: "sha256_four", 0xD53B4400: "read_fpcr", 0xD51B4400: "set_fpcr", 0x7EBED7FE: "fabd32",
    0x1E210000: None, 0x6E218BFF: "__builtin_round", 0x4EA1DBFF: "about_recpe32"}
THUMB = {"83faf183": "each_", "a3faa1fc": "each_", "c3faa1f3": "ge_", "e2f7": None}


def lifted(arch, word: bytes, state=None):
    step, _ = arch.step(word, 0, 0, state)
    return step, arch.lift(step)


class X86Tests(unittest.TestCase):
    def test_forms_that_stayed_assembly_before(self):
        for code, word in (("660f3800c1", "shuffle8("), ("660f38dcc1", "aes_enc"), ("660f3a44c100", "clmul_lo("), ("c4e27536c2", "pick32of4(")):
            with self.subTest(word):
                text = pseudo(code + EAX)
                self.assertIn(word, text)
                self.assertNotIn('ASM("', text)

    def test_string_compare_gives_its_number_and_flags(self):
        text = pseudo("660f3a63c10c 89c8 c3")                              # pcmpistri xmm0,xmm1,0xc; mov eax,ecx
        self.assertIn("string_match(", text)
        self.assertNotIn('ASM("', text)

    def test_one_step_that_no_other_thread_can_split(self):
        self.assertIn("atomic_add32(rdi, ", pseudo("f00fc107 c3"))         # lock xadd [rdi],eax
        self.assertIn("atomic_cas64(rdi, ", pseudo("f0480fb137 c3"))       # lock cmpxchg [rdi],rsi

    def test_what_stays_is_said(self):
        text = pseudo("0fae07 c3")                                          # fxsave [rdi]
        self.assertIn('ASM("fxsave', text)

    def test_rounding_is_not_moved_behind_a_change_of_the_rule(self):
        # addss xmm0,xmm1; ldmxcsr [rdi]; ret: the sum belongs before the change
        text = pseudo("f30f58c1 0fae17 c3")
        self.assertLess(text.index("+ f32_((u32)xmm1)"), text.rindex("set_mxcsr("))

    def test_helpers_are_whole(self):
        for name in ("string_match", "half_to32", "aes_step", "clmul_hi", "shuffle8"):
            text = "\n".join(vector_helpers.helpers({name}) + pseudo_more.helpers({name}))
            self.assertEqual(text.count("{"), text.count("}"), name)
            self.assertEqual(text.count("("), text.count(")"), name)


class ArmTests(unittest.TestCase):
    def test_arm64_words(self):
        arch = risc_lift.Arm64()
        for word, want in ARM64.items():
            if want:
                with self.subTest(hex(word)):
                    self.assertIn(want, repr(lifted(arch, word.to_bytes(4, "little"))[1]))

    def test_arm32_words(self):
        arch = risc_lift.Arm32()
        for word, want in ((0xE19F3F92, None), (0xE1923F9F, "load_linked32"), (0xE1821F93, "store_linked32"), (0xE6530F91, None), (0xE753F133, "whole_smmulr"), (0xE1001052, "whole_qadd"), (0xE6511F92, "each_uadd8"),
                           (0xE6812FB3, "choose_bytes"), (0xEF000000, "linux_call_arm"), (0xF2400011, "qadd8"), (0xF462000F, None), (0xF462080F, "unmix2_8"), (0xEEF10A10, "read_fpscr")):
            if want:
                with self.subTest(hex(word)):
                    self.assertIn(want, repr(lifted(arch, word.to_bytes(4, "little"), (False, ()))[1]))

    def test_what_stays_is_said(self):
        arch = risc_lift.Arm64()
        for word in (0x4527B35C, 0xD4000021, 0x2E80A400, 0xD5033F5F ^ 0x20000000):     # luti2 z28.b; svc #1; a form for matrices
            try:
                step, _ = arch.step(word.to_bytes(4, "little"), 0, 0, None)
            except Exception:                                              # not an instruction at all: that is fine as well
                continue
            if step.name in ("luti2", "svc"):
                self.assertRaises(risc_lift.Unlifted, arch.lift, step)

    def test_any_word_is_either_explained_or_refused(self):
        r = random.Random(9)
        for arch, state in ((risc_lift.Arm64(), None), (risc_lift.Arm32(), (False, ())), (risc_lift.Arm32(), (True, ()))):
            used = set()
            for _ in range(30_000):
                word = r.getrandbits(32)
                if state is None and r.random() < 0.7:
                    word = word & ~0x1E000000 | 0x0E000000                  # vectors
                elif state and r.random() < 0.7:
                    word = word & 0x01FFFFFF | 0xF2000000 if not state[0] else word & 0x01FFEFFF | 0xEF000000
                try:
                    step, _ = arch.step(word.to_bytes(4, "little"), 0, 0, state)
                except Exception:
                    continue
                try:
                    used |= set(re.findall(r"'([a-z]\w+)'", repr(arch.lift(step))))
                except (risc_lift.Unlifted, *risc.UNREAD):
                    pass
            self.assertGreater(sum(risc_helpers.helper(n) is not None for n in used), 20)

    def test_the_overflow_condition(self):
        a, b = ("v", "a", 4), ("v", "b", 4)
        for how in ("sub", "add"):
            self.assertEqual(risc.flag_condition((how, 4, a, b), "vs")[:2], ("rel", "<"))
            self.assertEqual(risc.flag_condition((how, 4, a, b), "vc")[:2], ("rel", ">="))
        self.assertIsNone(risc.flag_condition(("shift", 4, a, b), "vs"))

    def test_names_of_helpers_do_not_exist_twice(self):
        names = [f"{n}{w}" for n in ("sqadd", "uqsub", "srshl", "shrinks", "neon_fmax", "unmix3_", "mix_to4_", "load_linked", "store_linked", "crc32_", "atomic_smax") for w in (32,)] + ["whole_qadd", "each_uadd8", "ge_uadd8", "sat_s", "calm32"]
        for name in names:
            with self.subTest(name):
                text = risc_helpers.helpers({name})
                self.assertTrue(text)
                self.assertEqual("".join(text).count("{"), "".join(text).count("}"))
                self.assertFalse(vector_helpers.helpers({name}) or pseudo_more.helpers({name}))
                self.assertNotIn(name, risc.HELPERS)
        self.assertEqual(risc_helpers.helpers({"linked_second"}, {"linked_second"}), [])

    def test_a_number_with_two_halves_is_filled_in(self):
        self.assertEqual(risc_more.filled(("op", "+", ("v", "?", 8), ("k", 1, 8), 8), ("v", "t1", 8)), ("op", "+", ("v", "t1", 8), ("k", 1, 8), 8))


class FinderTests(unittest.TestCase):
    """What went wrong in rx-06: ARM functions were cut, because ARM code can look like Thumb."""
    later = staticmethod(lambda: time.monotonic() + 20)

    def test_arm_and_thumb_are_told_apart(self):
        arm = struct.pack("<3I", 0xE2800001, 0xE0800001, 0xE12FFF1E)        # add; add; bx lr
        self.assertIs(armflow.reading(arm, 0), False)
        thumb = struct.pack("<4H", 0xB510, 0x2001, 0xBD10, 0xBF00)
        self.assertIs(armflow.reading(thumb, 0), True)
        self.assertIs(armflow.reading(thumb, 2), True)

    def test_both_halves_of_a_number_behind_the_code(self):
        # vldr d0,[pc,#4]; bx lr; nop; 8 bytes; mov r0,#1; bx lr
        code = struct.pack("<3I", 0xED9F0B01, 0xE12FFF1E, 0xE1A00000) + struct.pack("<d", 1.5) + struct.pack("<2I", 0xE3A00001, 0xE12FFF1E)
        end = armflow.walk(code, 0, False)[0]
        self.assertGreaterEqual(end, 20)

    def test_smmul_does_not_end_a_function(self):
        code = struct.pack("<3I", 0xE753F113, 0xE5823000, 0xE12FFF1E)       # smmul r3,r3,r1; str; bx lr: the bits of "pc" stand for "no number to add"
        self.assertEqual(armflow.walk(code, 0, False)[0], 12)

    def test_jumps_behind_add_pc(self):
        # cmp r0,#1; addls pc,pc,r0,lsl #2; b end; b a; b b; a: mov r0,#1; bx lr; b: mov r0,#2; bx lr; end: mov r0,#3; bx lr
        code = struct.pack("<11I", 0xE3500001, 0x908FF100, 0xEA000005, 0xEA000000, 0xEA000001, 0xE3A00001, 0xE12FFF1E, 0xE3A00002, 0xE12FFF1E, 0xE3A00003, 0xE12FFF1E)
        self.assertEqual(armflow.walk(code, 0, False)[0], 44)

    def test_two_new_rows_of_the_readers(self):
        self.assertEqual(arm64.decode((0xB8E08040).to_bytes(4, "little"), 0, 0).text, "swpal w0, w0, [x2]")
        self.assertEqual(arm32.decode(bytes.fromhex("62fee70d"), 0, 0, True, ()).text, "vsdot.s8 q8, q9, d7[1]")


if __name__ == "__main__":
    unittest.main()
