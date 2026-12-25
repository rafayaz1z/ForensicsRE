"""re-16 (G68): jump tables, blocks and simple pseudo-C. tests/data/flow: our own harmless functions (lab/pseudo_shapes.c, built by lab/flow_samples.sh).
The .c.txt files are the pseudo-C that was compiled again and gave the same results as the original functions for 3,000 random inputs each
(lab/oracle_pseudo.py, docs/oracle/pseudo-2026-12-19.txt); a change here means: run that check again."""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from builders import build_pe  # noqa: E402
from test_dotnet_listing import AddonTests as _Base  # noqa: E402

from forensicsre.engines.binary import elf, flow, native, pe, pseudo  # noqa: E402

analyze = _Base.analyze
del _Base
DATA = Path(__file__).resolve().parent / "data" / "flow"


def program(name):
    data = (DATA / name).read_bytes()
    p = native.Program(data, elf.parse(data))
    return p, "\n".join(p.listing())


def pe_program(code, bits=64):
    data = build_pe(bits=bits, sections=[{"name": ".text", "data": code.ljust(0x200, b"\xcc"), "chars": 0x60000020}], entry=0x1000)
    p = native.Program(data, pe.parse(data))
    list(p.listing())
    return p


class JumpTableTests(unittest.TestCase):
    def test_every_switch_of_our_own_program_is_followed(self):
        for name, tables in (("shapes64", 4), ("shapes32", 2)):
            with self.subTest(name):
                p, text = program(name)
                self.assertEqual(p.counts["jump_tables"], tables)
                part = re.search(r"f_switch:.*?\n\n", text, re.S)[0]
                self.assertIn("switch with 10 ways: loc_", part)
                self.assertEqual(p.counts["not_decoded"], 0)

    def test_msvc_table_of_bytes(self):
        # cmp ecx,3; ja end; lea rdx,[rip+base]; movsxd rax,ecx; movzx eax,[rdx+rax+0x1060]; mov ecx,[rdx+rax*4+0x1050]; add rcx,rdx; jmp rcx
        code = bytes.fromhex("83f903" "7723" "488d15f4efffff" "4863c1" "0fb6840260100000" "8b8c8250100000" "4803ca" "ffe1")
        code = code.ljust(0x28, b"\xcc") + bytes.fromhex("33c0c3" "cc" "b801000000c3")
        code = code.ljust(0x50, b"\xcc") + (0x1028).to_bytes(4, "little") + (0x102C).to_bytes(4, "little") + b"\xcc" * 8 + bytes([1, 0, 1, 1])
        p = pe_program(code)
        self.assertEqual(p.counts["jump_tables"], 1)
        arms = next(iter(next(t for _s, t in p.found.values() if t).values()))
        base = 0x140000000 if p.entry > 0x140000000 else p.entry - 0x1000
        self.assertEqual([a - base for a in arms], [0x102C, 0x1028, 0x102C, 0x102C])
        self.assertIn("case 0: case 2: case 3:", "\n".join(p.pseudo()))

    def test_a_table_with_a_wrong_row_is_not_followed(self):
        data = bytearray((DATA / "shapes64").read_bytes())
        p, _ = program("shapes64")
        jump = next(a for s, (steps, t) in p.found.items() if p.name(s) == "f_switch" for a in t)
        steps = next(steps for s, (steps, t) in p.found.items() if jump in t)
        table = next(o.target for one in steps.values() if one.name == "lea" for o in one.operands[1:] if o.base == "rip")
        at = p.image.offset(table)
        data[at + 8:at + 12] = b"\x00\x00\x00\x40"
        q = native.Program(bytes(data), elf.parse(bytes(data)))
        list(q.listing())
        self.assertEqual((q.counts["jump_tables"], q.counts["computed_jumps"]), (p.counts["jump_tables"] - 1, p.counts["computed_jumps"] + 1))

    def test_starts_of_the_stripped_twin(self):
        whole, bare = program("shapes64")[0], program("shapes64-stripped")[0]
        named = {a for a, n in whole.names.items() if n.startswith("f_")}
        self.assertEqual(len(named), 33)
        self.assertEqual(named - set(bare.starts), set())


class BlockTests(unittest.TestCase):
    def test_loops_and_dominators(self):
        graph = {1: [2, 3], 2: [4], 3: [4], 4: [2, 5], 5: []}
        self.assertEqual(flow.dominators(graph, 1)[0], {1: 1, 2: 1, 3: 1, 4: 1, 5: 4})
        self.assertEqual(flow.loops(graph, 1), set())                   # a circle with two ways in is not a natural loop
        self.assertEqual(flow.loops({1: [2], 2: [3, 4], 3: [2], 4: []}, 1), {2})

    def test_listing_says_blocks_and_loops(self):
        text = program("shapes64")[1]
        self.assertRegex(text, r"f_sum:    // at 0x\w+, \d+ blocks, 1 loops")
        self.assertIn("// a loop starts here", text)


class PseudoTests(unittest.TestCase):
    def test_same_text_as_the_checked_one(self):
        for name in ("shapes64", "shapes32"):
            with self.subTest(name):
                p = program(name)[0]
                text = "\n".join(p.pseudo()).replace("\r\n", "\n")
                want = (DATA / f"{name}.c.txt").read_text(encoding="utf-8").split("\n// ")
                self.assertGreater(len(want), 25)
                for part in want:
                    self.assertIn(part.removeprefix("// ").strip(), text)
                self.assertLessEqual(p.counts["pseudo_not"], 1)            # main of the 32-bit build: the address of an argument is used

    def test_what_is_not_rebuilt_is_said(self):
        # fxsave is not translated: it stays as a line; and a function that changes its stack pointer by rax is refused
        p = pe_program(bytes.fromhex("0fae07" "33c0" "c3"))
        text = "\n".join(p.pseudo())
        self.assertIn('ASM("fxsave [rdi]");', text)
        self.assertEqual((p.counts["pseudo_with_asm"], p.counts["pseudo_whole"]), (1, 0))
        p = pe_program(bytes.fromhex("482be0" "c3"))
        self.assertIn("not rebuilt: its stack height can not be followed", "\n".join(p.pseudo()))
        self.assertEqual(p.counts["pseudo_not"], 1)

    def test_signs_and_sizes(self):
        a, b = ("v", "x", 4), ("v", "y", 4)
        self.assertEqual(pseudo.text(("rel", "<", a, b, True), True), "(i32)x < (i32)y")
        self.assertEqual(pseudo.text(pseudo.sx(a, 8)), "(u64)(i64)(i32)x")
        self.assertEqual(pseudo.op("-", pseudo.op("+", a, pseudo.k(5, 4), 4), pseudo.k(5, 4), 4), a)
        self.assertEqual(pseudo.text(pseudo.op("+", a, pseudo.k(-3, 4), 4), True), "x - 3")
        self.assertEqual(pseudo.cut(pseudo.zx(a, 8), 4), a)

    def test_damaged_code_never_crashes(self):
        import random
        rng, data = random.Random(16), (DATA / "shapes64").read_bytes()
        p = program("shapes64")[0]
        start = p.image.offset(min(a for a, n in p.names.items() if n.startswith("f_")))
        for _ in range(12):
            broken = bytearray(data)
            for _ in range(60):
                broken[start + rng.randrange(6000)] = rng.randrange(256)
            q = native.Program(bytes(broken), elf.parse(bytes(broken)))
            self.assertTrue(list(q.listing()) and list(q.pseudo()))


class AddonTests(unittest.TestCase):
    analyze = analyze

    def test_pseudo_file(self):
        case, _result, found = self.analyze((DATA / "shapes64").read_bytes())
        f = found[0]
        self.assertIn("pseudo-C", f.detail)
        self.assertTrue(any("not the original source" in n for n in f.not_checked))
        text = (case.dir / "work" / "E001-code_viewer-001-pseudo.txt").read_text(encoding="utf-8")
        self.assertIn("u64 f_gcd(u64 rdi, u64 rsi)", text)
        self.assertIn("Not the original source", text)
        for word in (" safe", "clean", "malicious", "proof", "decompiled"):
            self.assertNotIn(word, (f.title + f.detail + " ".join(f.not_checked)).lower())


if __name__ == "__main__":
    unittest.main()
