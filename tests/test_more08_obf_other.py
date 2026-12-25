"""reva-more-08 (G65): XOR decoding loops in MIPS, RISC-V and PowerPC programs. The samples are our own C programs, built by clang 21 for nine
targets at -O0 and -O2 and never run (lab/obfuscation_other_samples.py); every planted loop has a twin that copies without XOR."""
import random
import sys
import tarfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.binary import elf, obf_other, obfuscation  # noqa: E402

with tarfile.open(ROOT / "tests" / "data" / "more08" / "samples.tar.xz") as tar:
    FILES = {m.name: tar.extractfile(m).read() for m in tar.getmembers() if m.isfile()}


def scan(data):
    return obfuscation.scan(data, elf.parse(data))


def loop_signs(res):
    return [s for s in res["signs"] if s["id"] == "decryption_loop"]


class OtherProcessors(unittest.TestCase):
    def test_every_planted_loop_is_found_and_no_twin(self):
        self.assertEqual(len(FILES), 27)
        for name, data in FILES.items():
            with self.subTest(name):
                res = scan(data)
                self.assertEqual(len(loop_signs(res)), 0 if "-twin-" in name else 1)
                self.assertIn("on MIPS, RISC-V and PowerPC only decoding loops are looked for", " ".join(res["not_checked"]))
                self.assertGreater(res["scanned_bytes"], 0)

    def test_one_loop_alone_makes_no_finding_but_many_do(self):
        res = scan(FILES["riscv64-linux-gnu-planted-O2"])
        self.assertIsNone(obfuscation.finding(res))
        s = loop_signs(res)[0]
        many = {**res, "signs": [{**s, "count": 12, "confidence": "medium"}]}
        self.assertEqual(obfuscation.finding(many)["severity"], "low")

    def test_kinds(self):
        seen = {name.split("-")[0]: obf_other.kind(elf.parse(data)) for name, data in FILES.items()}
        self.assertEqual(seen, {"mips": "mips", "mipsel": "mips", "mips64el": "mips", "mips64": "mips", "riscv64": "riscv", "riscv32": "riscv",
                                "powerpc": "ppc", "powerpc64": "ppc", "powerpc64le": "ppc"})

    def test_other_processors_are_named_not_read(self):
        data = bytearray(FILES["mips-linux-gnu-planted-O0"])
        data[18:20] = (22).to_bytes(2, "big")                              # S390
        res = scan(bytes(data))
        self.assertEqual(res["signs"], [])
        self.assertIn("x86, x86-64, ARM, AArch64, MIPS, RISC-V and PowerPC", " ".join(res["not_checked"]))

    def test_short_risc_v_words(self):
        # c.lbu a0,0(a0); xori a0,a0,0xf0; c.sb a0,0(a1); c.j back to the c.lbu
        code = bytes.fromhex("0881") + (0x0F054513).to_bytes(4, "little") + bytes.fromhex("8889") + bytes.fromhex("e5bf")
        lines = obf_other._riscv(code)
        self.assertEqual([l[1] for l in lines], ["load", "xori", "store", "branch"])
        self.assertEqual(lines[3][2], 0)
        self.assertEqual(obf_other.loops(lines), [2])
        self.assertEqual(obf_other.loops(obf_other._riscv(code[:2] + (0xFFF54513).to_bytes(4, "little") + code[6:])), [])   # xori -1 is "not"

    def test_damaged_programs_never_stop_the_tool(self):
        r = random.Random(8)
        for data in FILES.values():
            for _ in range(15):
                bad = bytearray(data[:r.randrange(64, len(data) + 1)])
                for _ in range(6):
                    bad[r.randrange(24, len(bad))] = r.randrange(256)
                parsed = elf.parse(bytes(bad))
                if parsed.get("ok"):
                    obfuscation.scan(bytes(bad), parsed)


if __name__ == "__main__":
    unittest.main()
