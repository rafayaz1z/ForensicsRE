"""rx-05 (G68): ARM64, ARM/Thumb and MIPS: instructions, functions and simple pseudo-C. tests/data/risc: our own harmless functions
(lab/pseudo_shapes.c) and words on which objdump and our reader agree (lab/risc_samples.sh, docs/oracle/arm-mips-2026-12-20.txt).
The .c.txt files are pseudo-C that was compiled again and gave the same results as the original under qemu (lab/oracle_risc_pseudo.py);
a change here means: run that check again."""
import json
import random
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_dotnet_listing import AddonTests as _Base  # noqa: E402

from forensicsre.engines.binary import arm32, arm64, elf, mips, native, risc, risc_lift  # noqa: E402

analyze = _Base.analyze
del _Base
DATA = Path(__file__).resolve().parent / "data" / "risc"
NAMES = "arm64", "arm", "thumb", "mips", "mips64el"
MADE = {}


def program(name):
    if name not in MADE:
        data = (DATA / name).read_bytes()
        p = native.read(data, elf.parse(data))
        MADE[name] = p, "\n".join(p.listing()), "\n".join(p.pseudo())
    return MADE[name]


def ours(text):
    """The pseudo-C of our own functions f_..."""
    return "\n".join("// " + x.rstrip() for x in text.split("\n// ")[1:] if re.search(r"^u\d\d f_", x, re.M)) + "\n"


class WordTests(unittest.TestCase):
    def test_the_words_on_which_objdump_agrees(self):
        for kind, least in (("arm64", 700), ("arm", 1500), ("mips", 800)):
            rows = json.loads((DATA / f"words-{kind}.json").read_text(encoding="utf-8"))
            self.assertGreater(len(rows), least, kind)
            for raw, address, way, text in rows:
                word = bytes.fromhex(raw)
                one = (arm64.decode(word, 0, address) if kind == "arm64" else arm32.decode(word, 0, address, bool(way)) if kind == "arm"
                       else mips.decode(word, 0, address, way, True))
                self.assertEqual(one.text, text, raw)

    def test_any_bytes_give_an_answer(self):
        r = random.Random(5)
        for _ in range(4000):
            data = r.randbytes(r.choice((1, 2, 3, 4, 4, 4)))
            for one in (arm64.decode(data, 0, 0), arm32.decode(data, 0, 0), arm32.decode(data, 0, 0, True), mips.decode(data, 0, 0, 64, True), mips.decode(data, 0, 0)):
                self.assertTrue(one.size >= 1 and one.text)

    def test_msa_part(self):                                                  # rx-14: words and texts copied from mips-linux-gnu-objdump -M msa
        for word, text in (("7acf7294", "ilvr.w $w10,$w14,$w15"), ("7a9bb0e7", "st.d $w3,-2856(s6)"), ("785baf20", "ld.b $w28,91(s5)"),
                           ("7aefad42", "shf.w $w21,$w21,0xef"), ("790dd740", "ori.b $w29,$w26,0xd"), ("7b1c2d4e", "max_a.b $w21,$w5,$w28"),
                           ("7b759a8d", "binsl.d $w10,$w19,$w21"), ("79ebf7c9", "bclri.h $w31,$w30,0xb"), ("78cb150a", "sat_u.w $w20,$w2,0xb"),
                           ("7814aa1e", "and.v $w8,$w21,$w20"), ("78d7061e", "bsel.v $w24,$w0,$w23"), ("7810b906", "addvi.b $w4,$w23,16"),
                           ("79001ac7", "clti_s.b $w11,$w3,0"), ("7b30da07", "ldi.h $w8,-485"), ("78119554", "sld.b $w21,$w18[s1]"),
                           ("7860f1d3", "dotp_s.d $w7,$w30,$w0")):
            data = bytes.fromhex(word)[::-1]
            self.assertEqual(mips.decode(data, 0, 0).text, text, word)
            self.assertEqual(mips.decode(bytes.fromhex(word), 0, 0, 32, True).text, text, word)
        self.assertEqual(mips.decode(bytes.fromhex("7abca79b")[::-1], 0, 0).text, "ftq.w $w30,$w20,$w28")    # ftq.w: read since rx-16 (objdump: the same)
        self.assertEqual(mips.decode(bytes.fromhex("7800f1d3")[::-1], 0, 0).text, ".word 0x7800f1d3")    # dotp_s has no .b form (objdump: .word)

    def test_msa_program_of_the_tour(self):                                   # tests/data/risc/msa: lab/msa_demo.c, built with clang -mmsa
        data = (DATA / "msa").read_bytes()
        text = "\n".join(native.read(data, elf.parse(data)).listing())
        for line in ("ld.w $w0,0(a2)", "addv.w $w0,$w1,$w0", "xor.v $w0,$w1,$w0", "max_s.w $w0,$w1,$w0", "st.w $w0,0(a0)"):
            self.assertIn(line, text)
        self.assertNotIn(".word", text)

    def test_byte_order_of_mips(self):
        self.assertEqual(mips.decode(bytes.fromhex("27bdffe0"), 0, 0, 32, True).text, mips.decode(bytes.fromhex("e0ffbd27"), 0, 0, 32, False).text)


class ProgramTests(unittest.TestCase):
    def test_functions_and_imports_have_their_names(self):
        for name in NAMES:
            with self.subTest(name):
                p, text, _ = program(name)
                self.assertIn("f_switch:    // at 0x", text)
                self.assertRegex(text, r"// (dlopen|puts|memcpy|memcmp|strlen)\b")
                self.assertEqual(p.counts["not_decoded"], 0)
                self.assertGreater(p.counts["loops"], 5)

    def test_pseudo_c_is_the_text_that_gave_the_same_results(self):
        for name in NAMES:
            with self.subTest(name):
                self.assertEqual(ours(program(name)[2]), (DATA / f"{name}.c.txt").read_text(encoding="utf-8"))

    def test_a_switch_is_followed(self):
        for name in ("arm", "thumb"):
            with self.subTest(name):
                _, text, code = program(name)
                self.assertIn("switch with 10 ways: loc_", text)
                self.assertIn("switch (", code)

    def test_without_names_the_same_functions_are_found(self):
        p, _, _ = program("arm64")
        q, text, _ = program("arm64-stripped")
        self.assertEqual({a for a in p.starts if p.name(a).startswith("f_")} - set(q.starts), set())
        self.assertIn("// strlen", text)

    def test_a_call_that_is_not_known_gives_no_invented_number(self):
        self.assertNotIn("= F0;\n    return", program("mips64el")[2].replace("F0 = t", ""))

    def test_damaged_programs_do_not_stop_the_tool(self):
        r, keep = random.Random(8), (risc.TIME_LIMIT, risc.PSEUDO_LIMIT)
        risc.TIME_LIMIT = risc.PSEUDO_LIMIT = 1.0
        try:
            for name in ("arm64", "thumb", "mips"):
                for _ in range(3):
                    data = bytearray((DATA / name).read_bytes())
                    for _ in range(300):
                        data[r.randrange(0x200, len(data))] = r.randrange(256)
                    parsed = elf.parse(bytes(data))
                    if parsed.get("ok"):
                        p = native.read(bytes(data), parsed)
                        shown = list(p.listing()), list(p.pseudo())
                        self.assertTrue(all(shown) or p.limits, name)      # on a busy PC the second is over before the first function: then it is said
        finally:
            risc.TIME_LIMIT, risc.PSEUDO_LIMIT = keep

    def test_x86_still_has_its_own_reader(self):
        data = (DATA.parent / "flow" / "shapes64").read_bytes()
        self.assertIs(type(native.read(data, elf.parse(data))), native.Program)


class LiftTests(unittest.TestCase):
    def test_what_is_not_translated_says_so(self):
        arch = risc_lift.Arm64()
        step, _ = arch.step(bytes.fromhex("5cb32745"), 0, 0, None)         # luti2 z28.b, {z26.b}, z7[0]: a vector of unknown length
        self.assertRaises(risc_lift.Unlifted, arch.lift, step)

    def test_division_by_zero_gives_zero_on_arm(self):
        arch = risc_lift.Arm64()
        step, _ = arch.step(bytes.fromhex("2008c21a"), 0, 0, None)         # udiv w0, w1, w2
        self.assertEqual(arch.lift(step)[0][2][1][0], "if")


class AddonTests(unittest.TestCase):
    def test_the_finding_names_the_processor(self):
        for name, shown in (("arm64", "ARM64"), ("thumb", "ARM (32-bit)"), ("mips", "MIPS (32-bit)")):
            with self.subTest(name):
                _, _, found = analyze(self, (DATA / name).read_bytes())
                text = found[0].title + "\n" + found[0].detail
                self.assertIn(f"{shown} instructions (not source code)", text)
                self.assertIn("pseudo-C", text)


if __name__ == "__main__":
    unittest.main()
