"""rx-31 leftovers. G65: XOR decoding loops in AArch64 code (programs built in the lab by aarch64-linux-gnu-gcc, lab/oracle_obf_arm.py:
a loop with the key in the code, and a twin that copies the same bytes without XOR). G14: archives other than ZIP inside the
resources of a program are opened (lab/nested_more_samples.sh; res-answers.txt holds the SHA-256 of every file put in)."""
import unittest
from pathlib import Path

from forensicsre.engines.binary import capabilities, elf, nested, obfuscation, pe, resources

DATA = Path(__file__).resolve().parent / "data" / "rx31"
ANSWERS = {line.split()[1]: line.split()[0] for line in (DATA / "res-answers.txt").read_text(encoding="utf-8").splitlines() if line}


def signs(name):
    data = (DATA / name).read_bytes()
    return {s["id"] for s in obfuscation.scan(data, elf.parse(data))["signs"]}


class Arm64Signs(unittest.TestCase):
    def test_xor_loop_with_the_key_in_the_code(self):
        self.assertIn("decryption_loop", signs("arm64-xor-O0"))             # eor with an immediate, or with MOVN for a key over 0x7F
        self.assertIn("decryption_loop", signs("arm64-xor-O2"))             # mov w4, #key before the loop; eor w3, w3, w4

    def test_the_twin_without_xor_is_silent(self):
        self.assertEqual(signs("arm64-twin-O0"), set())
        self.assertEqual(signs("arm64-twin-O2"), set())

    def test_arm64_says_what_is_not_looked_for(self):
        data = (DATA / "arm64-twin-O2").read_bytes()
        self.assertTrue(any("Linux programs for ARM" in n for n in obfuscation.scan(data, elf.parse(data))["not_checked"]))

    def test_a_branch_back_is_needed(self):
        eor = (0x52000000 | 7 << 10 | 1 << 5 | 1).to_bytes(4, "little")       # eor w1, w1, #...
        ldrb, strb = (0x39400000 | 2 << 5 | 1).to_bytes(4, "little"), (0x39000000 | 3 << 5 | 1).to_bytes(4, "little")
        back = (0x54000000 | ((-4) & 0x7FFFF) << 5 | 1).to_bytes(4, "little")  # b.ne to the load
        self.assertEqual(obfuscation._decoding_arm64(ldrb + eor + strb + back), [4])
        self.assertEqual(obfuscation._decoding_arm64(ldrb + eor + strb + b"\x1f\x20\x03\xd5"), [])   # a nop instead: no loop


class ArchivesInResources(unittest.TestCase):
    def found(self, name):
        data = (DATA / name).read_bytes()
        p = pe.parse(data)
        r = nested.examine(data, p, resources.examine(data, p), capabilities.load_rule_packs(capabilities.project_root()))
        return {(n["kind"], n["sha256"]) for _d, n in nested.walk(r["nodes"])}

    def test_7z_cab_and_rar_inside_resources_are_opened(self):
        self.assertEqual(self.found("res-7z.exe"), {("7z", ANSWERS["a.7z"]), ("pe", ANSWERS["inner64.exe"])})
        self.assertEqual(self.found("res-rar.exe"), {("rar", ANSWERS["c.rar"]), ("elf", ANSWERS["inner.elf"])})
        self.assertEqual(self.found("res-7z-cab.exe"), {("7z", ANSWERS["g.7z"]), ("cab", ANSWERS["b.cab"]), ("pe", ANSWERS["inner32.exe"]),
                                                        ("png", ANSWERS["dot.png"])})


if __name__ == "__main__":
    unittest.main()
