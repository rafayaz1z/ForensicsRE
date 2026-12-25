"""re-02: signs of obfuscation in a program. Each sign is planted by hand in an otherwise ordinary program; the same
program without it must stay silent. Real compiled samples: lab/obfuscation_samples.sh and lab/oracle_obfuscation.py."""
import random
import struct
import unittest

from forensicsre.engines.binary import elf, obfuscation as ob, pe
from tests.builders import build_elf, build_pe

RND = random.Random(4)
PLAIN = (b"\x55\x8b\xec\x83\xec\x10\x8b\x45\x08\x89\x45\xfc\x85\xc0\x74\x05\xe8\x10\x00\x00\x00\x8b\xe5\x5d\xc3\x90\x90\x90"
         b"\x90\x90\x90\x90") * 300
PEB32 = b"\x64\xa1\x30\x00\x00\x00\x8b\x40\x0c\x8b\x70\x14"
PEB64 = b"\x65\x48\x8b\x04\x25\x60\x00\x00\x00\x48\x8b\x40\x18"
ROR13 = b"\x31\xff\x31\xc0\xac\xc1\xcf\x0d\x01\xc7\x38\xe0\x75\xf6"             # lodsb; ror edi,13; add edi,eax; jnz back
XORLOOP = b"\x80\x34\x0e\x5a\x41\x3b\xca\x7c\xf7"                              # xor [esi+ecx],5a; inc; cmp; jl back


def program(code, bits=32):
    return build_pe(bits=bits, sections=[{"name": ".text", "data": PLAIN[:4096] + code + PLAIN, "chars": 0x60000020}])


def signs(data):
    parsed = elf.parse(data) if data[:4] == b"\x7fELF" else pe.parse(data)
    assert parsed["ok"], parsed
    return {s["id"]: s for s in ob.scan(data, parsed)["signs"]}


def flattened(states=14, seed=3):
    """while (1) switch (state) with large random state numbers, every block jumping back to one place"""
    rnd, numbers = random.Random(seed), []
    for _ in range(states):
        numbers.append(rnd.randrange(1 << 24, 1 << 32))
    head = b"".join(b"\x3d" + struct.pack("<I", n) + b"\x0f\x84" + struct.pack("<i", 0x100 + 16 * i)
                    for i, n in enumerate(numbers))
    out = b"\x8b\x45\xf8" + head
    for n in numbers:
        block = b"\xc7\x45\xf8" + struct.pack("<I", n) + b"\x90" * 4 + b"\xe9"
        out += block + struct.pack("<i", -(len(out) + len(block) + 4))
    return out


class PlantedTests(unittest.TestCase):
    def test_ordinary_code_is_silent(self):
        for bits in (32, 64):
            self.assertEqual(signs(program(b"", bits)), {})
        self.assertEqual(signs(build_elf()), {})

    def test_function_names_by_hash(self):
        for peb, bits in ((PEB32, 32), (PEB64, 64)):
            s = signs(program(peb + b"\x90" * 20 + ROR13, bits))["api_hashing"]
            self.assertEqual((s["confidence"], s["count"]), ("medium", 1))
            self.assertEqual(s["offsets"][0] % 4096 % 2, s["offsets"][0] % 2)
        self.assertNotIn("api_hashing", signs(program(PEB32)))           # only one half of the pattern

    def test_text_decryption_loops(self):
        one = signs(program(XORLOOP))["decryption_loop"]
        self.assertEqual((one["confidence"], one["count"]), ("low", 1))
        many = signs(program((XORLOOP + b"\xc3" + b"\x90" * 40) * 12))["decryption_loop"]
        self.assertEqual((many["confidence"], many["count"]), ("medium", 12))
        self.assertNotIn("decryption_loop", signs(program(b"\x80\x34\x0e\x5a\x41\x3b\xca\x7c\x05")))     # jump forward

    def test_jumps_that_always_jump(self):
        pair = b"\x74\x03\x75\x01\xe8"                                   # jz +3; jnz +1: both to the same place
        s = signs(program((pair + b"\x90" * 30) * 4))["opaque_jumps"]
        self.assertEqual((s["count"], s["confidence"]), (4, "medium"))
        self.assertNotIn("opaque_jumps", signs(program(b"\x74\x09\x75\x01\xe8" * 4)))

    def test_flattened_control_flow(self):
        s = signs(program(flattened()))["flattened_flow"]
        self.assertEqual(s["count"], 1)
        self.assertIn(s["confidence"], ("low", "medium"))
        self.assertNotIn("flattened_flow", signs(program(flattened(states=4))))

    def test_code_that_looks_random(self):
        data = build_pe(sections=[{"name": ".text", "data": random.Random(9).randbytes(20000), "chars": 0x60000020}])
        self.assertEqual(signs(data)["high_entropy_code"]["confidence"], "medium")

    def test_elf_code_is_read_too(self):
        data = build_elf(machine=62, text=PLAIN[:512] + (XORLOOP + b"\xc3" + b"\x90" * 40) * 12)
        self.assertIn("decryption_loop", signs(data))

    def test_other_processors_are_named_as_not_read(self):
        data = build_elf(machine=22, text=PLAIN[:512] + (XORLOOP + b"\xc3" + b"\x90" * 40) * 12)      # S390 (ARM is read since reva-final-10, MIPS, RISC-V and PowerPC since reva-more-08)
        r = ob.scan(data, elf.parse(data))
        self.assertEqual(r["signs"], [])
        self.assertTrue(any("processor" in n for n in r["not_checked"]))
        data = build_elf(machine=243, text=PLAIN[:512] + (XORLOOP + b"\xc3" + b"\x90" * 40) * 12)     # x86 bytes in a RISC-V file
        self.assertEqual(ob.scan(data, elf.parse(data))["signs"], [])
        data = build_elf(machine=183, text=PLAIN[:512] + (XORLOOP + b"\xc3" + b"\x90" * 40) * 12)    # x86 bytes in an AArch64 file
        r = ob.scan(data, elf.parse(data))
        self.assertEqual(r["signs"], [])
        self.assertTrue(any("Linux programs for ARM" in n for n in r["not_checked"]))


class DotnetNameTests(unittest.TestCase):
    def names(self, types, methods, text=b""):
        return {s["id"]: s for s in ob.dotnet_signs(types, methods, text)}

    def test_marks_of_known_tools(self):
        s = self.names(["App.Main"], ["Run"], b"\0ConfusedByAttribute\0")["dotnet_tool_mark"]
        self.assertIn("ConfuserEx", s["text"])
        self.assertEqual(s["confidence"], "medium")

    def test_unreadable_names(self):
        odd = [chr(0x200b + i % 5) * (i % 7 + 1) for i in range(60)]
        self.assertEqual(self.names(odd, odd)["dotnet_odd_names"]["confidence"], "medium")
        short = [a + b for a in "abcdefgh" for b in "abcdefgh"]
        self.assertEqual(self.names(short, short)["dotnet_odd_names"]["confidence"], "low")

    def test_ordinary_names_are_silent(self):
        names = ["Program", "Settings", "<Main>b__0", "<>c__DisplayClass1_0", "ReadFile", "OnClick", "T", "x"] * 12
        self.assertEqual(self.names(names, names), {})


class WordingTests(unittest.TestCase):
    def test_finding_is_a_list_of_signs_never_a_verdict(self):
        data = program(PEB32 + b"\x90" * 20 + ROR13 + (b"\x74\x03\x75\x01\xe8" + b"\x90" * 30) * 4)
        f = ob.finding(ob.scan(data, pe.parse(data)))
        self.assertEqual(f["title"], "Signs of obfuscation: 2 kinds")
        self.assertEqual((f["severity"], f["confidence"]), ("low", "medium"))
        for word in ("not proof", "confidence medium", "0x"):
            self.assertIn(word, f["detail"])
        self.assertTrue(any("ordinary" in n or "protect" in n for n in f["not_checked"] + [f["detail"]]))
        for bad in ("malicious", "malware", "is obfuscated", "safe"):
            self.assertNotIn(bad, f["title"] + f["detail"])

    def test_no_signs_no_finding(self):
        data = program(b"")
        self.assertIsNone(ob.finding(ob.scan(data, pe.parse(data))))

    def test_in_the_add_on(self):
        import tempfile
        from pathlib import Path
        from tests import cases
        for code, want in ((PEB32 + ROR13, 1), (b"", 0)):
            with tempfile.TemporaryDirectory() as tmp:
                case = cases.new_case(Path(tmp))
                ev = cases.add_evidence(case, "p.exe", program(code))
                cases.analyze(case, ev["id"])
                self.assertEqual(len([f for f in case.findings.all() if "obfuscation" in f.tags]), want)


if __name__ == "__main__":
    unittest.main()
