"""reva-final-05 (G23): C library names in stripped static programs for PowerPC, MIPS64 (n32), microMIPS and RISC-V."""
import lzma
import re
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, functions, riscv_shape  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "final05"
WANTED = {"micromipsel-musl": ("micromipsel", 120), "powerpc-440fp-uclibc": ("ppc", 200), "powerpc64le-power8-musl": ("ppc64le", 90),
          "riscv64-lp64d-musl": ("riscv64", 80), "riscv32-ilp32d-uclibc": ("riscv32", 180), "mips64-n32-uclibc": ("mips64", 200)}


def plain(n):
    return re.sub(r"^(_+|libc_|GI_|nocancel_)+|@.*$", "", n).replace("_nocancel", "")


def load(name):
    data = lzma.decompress((DATA / (name + ".xz")).read_bytes())
    truth = {int(row.split()[0], 16): row.split()[1:] for row in (DATA / (name + ".txt")).read_text(encoding="utf-8").splitlines()}
    return data, elf.parse(data), truth


class Names(unittest.TestCase):
    def test_names_against_the_unstripped_twins(self):
        for name, (kind, least) in WANTED.items():
            with self.subTest(name):
                data, parsed, truth = load(name)
                self.assertEqual(functions.machine(data), kind)
                got = functions.find(data, parsed)
                known = functions.recognise(got["image"], got["starts"])
                right = [a for a, (names, _size, _libs) in known.items() if a in truth and {plain(n) for n in names} & {plain(n) for n in truth[a]}]
                self.assertGreaterEqual(len(right), least)
                self.assertEqual([(hex(a), known[a][0], truth[a]) for a in known if a in truth and a not in right], [])
                self.assertGreater(len(set(truth) & set(got["starts"])), 0.7 * len(truth))

    def test_the_finding_names_the_processor(self):
        data, parsed, _ = load("riscv64-lp64d-musl")
        found = functions.finding(functions.scan(data, parsed), True)
        self.assertIn("RISC-V", " ".join(found["not_checked"]))

    def test_damaged_and_cut_off_files_do_not_stop_it(self):
        for name in WANTED:
            data, _parsed, _ = load(name)
            for cut in (300, 5000, len(data) // 2):
                part = data[:cut]
                parsed = elf.parse(part)
                if parsed.get("ok"):
                    functions.scan(part, parsed)
            noisy = bytearray(data)
            for i in range(700, len(noisy), 97):
                noisy[i] ^= 0x5A
            parsed = elf.parse(bytes(noisy))
            if parsed.get("ok"):
                functions.scan(bytes(noisy), parsed)


class Shape(unittest.TestCase):
    def test_a_call_is_a_call_in_the_long_and_in_the_short_form(self):
        long = struct.pack("<IIH", 0x00000097, 0x000080E7, 0x8082)        # auipc ra,0; jalr ra,0(ra); ret: before the linker
        short = struct.pack("<IH", 0x7F0000EF, 0x8082)                    # jal ra,somewhere; ret: after it
        self.assertEqual(riscv_shape.shape(long, True)[0], riscv_shape.shape(short, True)[0])


if __name__ == "__main__":
    unittest.main()
