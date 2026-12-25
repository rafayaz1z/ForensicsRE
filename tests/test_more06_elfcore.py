"""reva-more-06 (G1): core dumps of MIPS (32 bit, n32, n64), S390 and 32-bit PowerPC. Made by qemu from our own crashing program
(lab/elfcore_samples_more.sh, lab/elfcore_samples.sh) with an empty environment; truth.json: what the program printed about
itself and where readelf puts its crash() function. RISC-V: qemu 10.2 writes no core file for it, so there is no sample."""
import json
import lzma
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.binary import elf, elfcore  # noqa: E402

HERE = ROOT / "tests" / "data" / "more06"
TRUTH = json.loads((HERE / "truth.json").read_text(encoding="utf-8"))


def look(name):
    data = lzma.decompress((HERE / f"{name}.xz").read_bytes())
    return data, elfcore.read(data, elf.parse(data))


class Dumps(unittest.TestCase):
    def test_what_the_program_said_about_itself(self):
        for name, t in TRUTH.items():
            with self.subTest(name):
                _, core = look(name)
                self.assertEqual((core["pid"], core["parent"], core["signal_name"], len(core["threads"])),
                                 (t["pid"], t["parent"], t["signal"], 2))
                self.assertTrue(core["arguments"].endswith("two words"))
                self.assertEqual(len(core["files"]), t["files_in_memory_readelf"])

    def test_the_first_thread_stands_in_crash_where_the_registers_were_saved(self):
        for name in ("mips-fault", "mips64-n64-fault", "mips64el-n32-fault", "s390x-fault", "powerpc32-fault"):
            with self.subTest(name):
                _, core = look(name)
                start, size = TRUTH[name]["crash"]
                self.assertTrue(start <= core["threads"][0]["pc"] < start + size + 4, hex(core["threads"][0]["pc"]))
                self.assertTrue(core["threads"][0]["sp"])

    def test_qemu_order_of_mips64_registers_is_named(self):
        _, core = look("mips64-n64-fault")
        self.assertIn("qemu", " ".join(core["problems"]))
        self.assertIn("qemu", " ".join(elfcore.lines(core)))

    def test_registers_all_zero_are_not_a_place(self):
        _, core = look("mips64-n32-fault")                                 # qemu 10.2 saves no registers for big-endian n32
        self.assertIsNone(core["threads"][0]["pc"])
        self.assertIsNone(core["threads"][0]["sp"])
        self.assertIn("registers were not saved", " ".join(elfcore.lines(core)))

    def test_kernel_order_of_mips64_registers_is_kept(self):
        data, core = look("mips64-n64-fault")
        parsed = elf.parse(data)
        # the same dump with its registers moved into the order of the kernel's asm/reg.h (EPC 34, sp 29): read as it stands
        notes = [s for s in parsed["segments"] if s["type"] == 4][0]
        raw = bytearray(data)
        p, end = notes["offset"], notes["offset"] + notes["filesz"]
        while p + 12 <= end:                                               # every thread's registers
            n, size, kind = struct.unpack_from(">III", raw, p)
            a = p + 12 + (n + 3 & ~3)
            if kind == 1:
                regs = a + 112
                words = list(struct.unpack_from(">45Q", raw, regs))
                kernel = words[6:6 + 32] + words[38:45] + [0] * 6
                struct.pack_into(">45Q", raw, regs, *kernel[:45])
            p = a + (size + 3 & ~3)
        moved = elfcore.read(bytes(raw), elf.parse(bytes(raw)))
        self.assertEqual(moved["threads"][0]["pc"], core["threads"][0]["pc"])
        self.assertNotIn("qemu", " ".join(moved["problems"]))

    def test_finding_and_damaged_dumps(self):
        for name in TRUTH:
            data, core = look(name)
            f = elfcore.finding(core)
            self.assertIn(TRUTH[name]["signal"], f["detail"])
            for cut in (200, 3000, len(data) // 3):
                part = data[:cut]
                elfcore.read(part, elf.parse(part))


if __name__ == "__main__":
    unittest.main()
