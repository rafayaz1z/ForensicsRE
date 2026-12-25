"""re-15 (Level 3): own x86 and x86-64 disassembler. disasm_objdump.json: 2,811 different instructions from real libraries, the texts are written
by objdump (lab/disasm_golden.py). More comparisons: docs/oracle/disasm-2026-12-19.txt."""
import json
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from builders import build_pe  # noqa: E402
from test_dotnet_listing import AddonTests as _Base  # noqa: E402

from forensicsre.engines.binary import disasm, native, pe  # noqa: E402

analyze = _Base.analyze
del _Base


def one(hexed, bits=64, address=0x1000):
    return disasm.decode(bytes.fromhex(hexed), 0, address, bits)


class DecodeTests(unittest.TestCase):
    def test_same_text_as_objdump(self):
        rows = json.loads((Path(__file__).parent / "data" / "disasm_objdump.json").read_text(encoding="utf-8"))
        self.assertGreater(len(rows), 2500)
        wrong = []
        for bits, raw, at, want in rows:
            data = bytes.fromhex(raw)
            got = disasm.decode(data + b"\x90" * 16, 0, int(at, 16), bits)
            if (got.text, got.size) != (want, len(data)):
                wrong.append((bits, raw, want, got.text))
        self.assertEqual(wrong, [])

    def test_operands_stay_structured(self):
        x = one("488b849180000000")                                    # mov rax,[rcx+rdx*4+0x80]
        m = x.operands[1]
        self.assertEqual((x.operands[0], m.base, m.index, m.scale, m.disp, m.size), ("rax", "rcx", "rdx", 4, 0x80, 8))
        self.assertEqual(one("e8fbffffff").operands[0].value, 0x1000)
        self.assertEqual(one("488d0500010000").operands[1].target, 0x1107)

    def test_not_an_instruction(self):
        for raw in ("", "0f", "48", "e80000", "62", "c4e1", "ffff", "0f0a", "66" * 20):
            x = one(raw)
            self.assertEqual((x.name, x.size), ("(bad)", 1), raw)

    def test_random_bytes_never_crash(self):
        rng = random.Random(15)
        for bits in (32, 64):
            data = rng.randbytes(60_000)
            total = 0
            for x in disasm.sweep(data, 0x400000, bits):
                self.assertTrue(1 <= x.size <= 15)
                self.assertTrue(x.text)
                total += x.size
            self.assertEqual(total, len(data))


# xor, cmp, je, call f, ret, then data, then f: push, mov, mov eax 1, pop, ret
CODE = bytes.fromhex("31c0" "83f905" "7405" "e8 15000000" "c3" "deadbeefdeadbeef" "cccccccccccc" "cccccccccccc" "5589e5" "b801000000" "5dc3").ljust(0x100, b"\xcc")


class FunctionTests(unittest.TestCase):
    analyze = analyze

    def program(self, bits):
        data = build_pe(bits=bits, sections=[{"name": ".text", "data": CODE, "chars": 0x60000020}], entry=0x1000)
        return data, native.Program(data, pe.parse(data))

    def test_functions_and_jumps(self):
        for bits in (32, 64):
            p = self.program(bits)[1]
            text = "\n".join(p.listing())
            self.assertIn("entry:", text)
            self.assertRegex(text, r"je loc_\w+\n")
            self.assertRegex(text, r"call 0x\w+    // sub_\w+")
            self.assertEqual((p.counts["functions"], p.counts["instructions"], p.counts["not_decoded"]), (2, 10, 0))
            self.assertNotIn("dead", text)                              # the data between the code is not read as code

    def test_addon(self):
        case, result, found = self.analyze(self.program(64)[0])
        f = found[0]
        self.assertEqual(f.title, "Machine code listing: 2 functions, 10 x86-64 instructions (not source code)")
        self.assertEqual((f.severity, f.confidence), ("info", "medium"))
        self.assertTrue(any("not run" in n for n in f.not_checked))
        self.assertIn("mov eax,0x1", (case.dir / "work" / "E001-code_viewer-001.txt").read_text(encoding="utf-8"))
        for word in ("safe", "clean", "malicious", "proof", "decompiled"):
            self.assertNotIn(word, (f.title + " ".join(f.not_checked)).lower())

    def test_other_processor(self):
        data = bytearray(self.program(64)[0])
        at = int.from_bytes(data[60:64], "little")
        data[at + 4:at + 6] = b"\x64\xaa"                              # ARM64
        with self.assertRaises(native.NotReadable):
            native.Program(bytes(data), pe.parse(bytes(data)))

    def test_limit_is_said(self):
        p = self.program(64)[1]
        old, native.MAX_FUNCTIONS = native.MAX_FUNCTIONS, 1
        try:
            list(p.listing())
        finally:
            native.MAX_FUNCTIONS = old
        self.assertIn("1 of 2 functions were not listed", p.limits[0])


if __name__ == "__main__":
    unittest.main()
