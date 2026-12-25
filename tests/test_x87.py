"""re-35 (G68): the x87 unit, and vectors in 32-bit code, in the pseudo-C. The behaviour is compared in the VM (lab/oracle_pseudo_float.py 32 and x87); here the text of small
pieces of machine code is checked."""
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_vectors import pseudo  # noqa: E402


class UnitTests(unittest.TestCase):
    def test_two_doubles(self):
        text = pseudo("dd442404 dc44240c c3", 32)                        # fld [esp+4]; fadd [esp+12]; ret
        self.assertIn("f80 entry(u64 a_4, u64 a_c)", text)
        self.assertIn("return ((f80)f64_(a_4) + (f80)f64_(a_c));", text)
        self.assertIn("typedef long double f80;", text)
        self.assertNotIn('ASM("', text)

    def test_order_of_minus_and_division(self):
        for code, want in (("dee9", "f64_(a_4) - (f80)f64_(a_c)"), ("dee1", "f64_(a_c) - (f80)f64_(a_4)"), ("def9", "f64_(a_4) / (f80)f64_(a_c)"), ("def1", "f64_(a_c) / (f80)f64_(a_4)")):
            self.assertIn(want, pseudo(f"dd442404 dd44240c {code} c3", 32), code)       # fsubp, fsubrp, fdivp, fdivrp st(1),st

    def test_exchange_and_constants(self):
        self.assertIn("(1.0L - (f80)f64_(a_4))", pseudo("d9e8 dd442404 dee9 c3", 32))
        self.assertIn("((f80)f64_(a_4) - 1.0L)", pseudo("d9e8 dd442404 d9c9 dee9 c3", 32))
        self.assertIn("__builtin_sqrtl(", pseudo("dd442404 d9fa c3", 32))
        self.assertIn("(f80)(i32)a_4", pseudo("db442404 c3", 32))          # fild

    def test_compare(self):
        text = pseudo("dd442404 dd44240c dfe9 ddd8 0f97c0 0fb6c0 c3", 32)      # fucomip st,st(1); fstp st(0); seta al; movzx eax,al
        self.assertIn("u32 entry(u64 a_4, u64 a_c)", text)
        self.assertIn("(f80)f64_(a_c) > (f80)f64_(a_4)", text)
        old = pseudo("dd442404 dc5c240c dfe0 f6c445 0f94c0 0fb6c0 c3", 32)     # fcomp [esp+12]; fnstsw ax; test ah,0x45; sete al
        self.assertIn("fpu_status(", old)
        self.assertNotIn('ASM("', old)

    def test_flags_through_sahf(self):
        text = pseudo("5589e5dd4508dc7510dde0dfe09e7a11dc1d38a30408dfe09e0f97c00fb6c0eb07ddd8b8ffffffff5dc3", 32)        # gcc -Os -march=i386: c = a / b; c != c ? -1 : c > 3
        self.assertIn("__builtin_isunordered(", text)
        self.assertNotIn('ASM("', text)

    def test_cut_to_a_whole_number(self):
        # fnstcw; movzx eax,[..]; or ah,0xc; mov [..],ax; fld; fldcw; fistp; fldcw; mov eax,[..]
        text = pseudo("83ec08 d97c2406 0fb7442406 80cc0c 6689442404 dd44240c d96c2404 db1c24 d96c2406 8b0424 83c408 c3", 32)
        self.assertIn("whole32(__builtin_truncl((f80)f64_(a_4)))", text)
        self.assertIn("whole32(__builtin_rintl(", pseudo("83ec08 dd44240c db1c24 8b0424 83c408 c3", 32))

    def test_long_double_argument(self):
        self.assertIn("f80 entry(f80 a_4)", pseudo("db6c2404 dcc0 c3", 32))                # fld tbyte [esp+4]; fadd st(0),st

    def test_vectors_in_32_bit_code(self):
        text = pseudo("f20f10442404 f20f5844240c 83ec0c f20f110424 dd0424 83c40c c3", 32)   # movsd; addsd; movsd [esp]; fld [esp]
        self.assertIn("f80 entry(u64 a_4, u64 a_c)", text)
        self.assertIn("f64_(a_4) + f64_(a_c)", text)
        self.assertNotIn('ASM("', text)

    def test_what_is_not_known_stays_assembly(self):
        self.assertNotIn('ASM("', pseudo("dd442404 d9fe c3", 32))         # fsin: its own helper since rx-09
        text = pseudo("dd442404 ddc0 c3", 32)                             # ffree st(0)
        self.assertIn('ASM("ffree', text)
        self.assertIn("instructions were not rebuilt", text)
        self.assertIn('ASM("', pseudo("ddd8 c3", 32))                     # fstp st(0) with nothing on the pile

    def test_random_code(self):
        rng = random.Random(35)
        for bits in (32, 64):
            for _ in range(60):
                code = b"".join(bytes([0xD8 + rng.randrange(8), 0xC0 | rng.randrange(64)]) if rng.random() < 0.6 else bytes([0xD8 + rng.randrange(8), 0x44 | rng.randrange(8) << 3, 0x24, 4 * rng.randrange(8)])
                                for _ in range(10))
                self.assertNotIn("unexpected code", pseudo((code + b"\xc3").hex(), bits), code.hex())


class OtherTests(unittest.TestCase):
    def test_low_byte_does_not_make_an_argument(self):
        self.assertIn("u32 entry(u32 a_4)", pseudo("837c240403 0f97c2 0fb6c2 c3", 32))     # cmp [esp+4],3; seta dl; movzx eax,dl

    def test_copy_and_fill(self):
        text = pseudo("57 56 8b7c240c 8b742410 b905000000 f3a5 5e 5f c3", 32)             # rep movsd
        self.assertIn("copy32(a_4, a_8, 5);", text)
        self.assertIn("static inline u32 copy32(", text)
        self.assertIn("fill64(", pseudo("31c0 b904000000 f348ab c3"))

    def test_address_on_the_stack_with_a_register(self):
        text = pseudo("4883ec28 488d0424 4801c8 c60001 4883c428 c3")       # lea rax,[rsp]; add rax,rcx; mov byte [rax],1
        self.assertIn("&stack[", text)

    def test_jump_when_ecx_is_zero(self):
        self.assertNotIn("not rebuilt", pseudo("8b4c2404 e303 b8 01000000 c3 31c0 c3".replace("e303", "e306"), 32).split("*/")[1])


if __name__ == "__main__":
    unittest.main()
