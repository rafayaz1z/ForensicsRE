"""Core dumps of Linux programs (reva-final-10, gap G1). Made by qemu from our own crashing program (lab/elfcore_samples.sh); the program printed its own number."""
import lzma
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from forensicsre.engines.binary import elf, elfcore  # noqa: E402

DATA = {n: lzma.decompress((ROOT / "tests" / "data" / "final10" / f"core-{n}.xz").read_bytes()) for n in ("aarch64-abort", "armhf-fault", "powerpc64-power8")}


def look(data):
    return elfcore.read(data, elf.parse(data))


class CoreTests(unittest.TestCase):
    def test_what_the_program_said_about_itself(self):
        for name, pid, signal in (("aarch64-abort", 765343, "SIGABRT"), ("armhf-fault", 765364, "SIGSEGV"), ("powerpc64-power8", 765420, "SIGSEGV")):
            with self.subTest(name):
                core = look(DATA[name])
                self.assertEqual((core["pid"], core["parent"], core["signal_name"], len(core["threads"])), (pid, 765281, signal, 2))
                if name[0] == "a":                                         # qemu 10.2 writes the user number in the wrong byte order for big-endian programs
                    self.assertEqual(core["user"], 1000)
                self.assertTrue(core["arguments"].endswith("two words"))
                self.assertEqual(core["problems"], [])
                self.assertTrue(core["threads"][0]["pc"])

    def test_finding(self):
        core = look(DATA["armhf-fault"])
        f = elfcore.finding(core)
        self.assertIn("SIGSEGV (access to memory that is not its own)", f["detail"])
        self.assertEqual(f["severity"], "info")
        self.assertTrue(f["not_checked"])
        core["files"] = [{"start": 0, "end": 1, "offset": 0, "name": "/tmp/x (deleted)"}]
        self.assertEqual(elfcore.finding(core)["severity"], "low")

    def test_place_in_a_file(self):
        core = {"files": [{"start": 0x1000, "end": 0x2000, "offset": 0x400, "name": "/lib/a.so"}]}
        self.assertEqual(elfcore.place_of(core, 0x1010), "/lib/a.so + 0x410")
        self.assertIsNone(elfcore.place_of(core, 0x2000))

    def test_other_files_have_none(self):
        self.assertIsNone(elfcore.read(b"", {}))
        self.assertIsNone(elfcore.read(b"", {"header": {"type": 2}}))

    def test_damaged_dumps_never_stop_the_tool(self):
        r = random.Random(1)
        for data in DATA.values():
            small = data[:12000]
            for _ in range(60):
                bad = bytearray(small[:r.randrange(100, len(small))])
                for _ in range(8):
                    bad[r.randrange(20, len(bad))] = r.randrange(256)
                look(bytes(bad))


if __name__ == "__main__":
    unittest.main()
