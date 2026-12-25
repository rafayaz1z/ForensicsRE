"""Tests for names hidden as numbers with their own start value (rx-03, G66)."""
import random
import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent)]
from forensicsre.engines.binary import lookups, seedhash, wordhashes  # noqa: E402

NAMES = ["LoadLibraryA", "GetProcAddress", "VirtualAlloc", "CreateThread", "WinExec"]


class RecipeTests(unittest.TestCase):
    def test_every_recipe_runs_backwards(self):
        r = random.Random(3)
        for table, size in ((seedhash.WAYS, 32), (seedhash.WAYS64, 64)):
            for way, ((forward, backward), _s, _e) in table.items():
                for _ in range(40):
                    seed, text = r.getrandbits(size), r.randbytes(r.randrange(1, 16 if way == "xxHash32" else 30))       # longer texts start xxHash32 from four numbers
                    self.assertEqual(backward(text, forward(text, seed)), seed, way)

    def test_the_usual_start_values_give_the_known_numbers(self):
        for table, old in ((seedhash.WAYS, lookups.HASHES | lookups.MORE_HASHES), (seedhash.WAYS64, lookups._LONG)):
            same = 0
            for way, ((forward, _b), start, end) in table.items():
                if way in old:
                    same += 1
                    for text in (b"LoadLibraryA", b"connect", b"a"):
                        self.assertEqual(forward(text, start) ^ end, old[way](text), way)
            self.assertGreaterEqual(same, 6)
        self.assertEqual(seedhash.WAYS["MurmurHash3"][0][0](b"abcd", 0), wordhashes.murmur3(b"abcd"))


class NumberTests(unittest.TestCase):
    def test_arm64(self):
        movz, movk = 0x52800000 | 0x5678 << 5 | 3, 0x72A00000 | 0x1234 << 5 | 3
        wide = [0xD2800000 | 0x1111 << 5, 0xF2A00000 | 0x2222 << 5, 0xF2C00000 | 0x3333 << 5, 0xF2E00000 | 0x4444 << 5]
        code = struct.pack("<8I", movz, movk, *wide, 0x18000040 | 4, 0xD65F03C0) + struct.pack("<I", 0xCAFEBABE)
        short, long = seedhash._arm64(code)
        self.assertIn(0x12345678, [v for _, v in short])
        self.assertIn(0xCAFEBABE, [v for _, v in short])
        self.assertIn(0x4444333322221111, [v for _, v in long])

    def test_arm32_and_thumb(self):
        arm = struct.pack("<3I", 0xE3053678, 0xE3413234, 0xE51F0004)
        self.assertIn(0x12345678, [v for _, v in seedhash._arm32(arm)[0]])
        thumb = struct.pack("<4H", 0xF245, 0x6378, 0xF2C1, 0x2334)
        self.assertIn(0x12345678, [v for _, v in seedhash._arm32(thumb)[0]])


def with_numbers(short, long=(), kind="pe", plain=()):
    """scan() with the numbers of a program that does not have to be built."""
    with mock.patch.object(seedhash, "numbers", return_value=(list(short), list(long), list(plain))), mock.patch.object(seedhash, "own_ways", return_value=({}, {}, False, {}, {}, False)):
        return seedhash.scan(b"", {"format": kind}, lookups.known_names())


class SearchTests(unittest.TestCase):
    def plant(self, way, shape, start, end, names, noise=8, table=seedhash.WAYS, size=32):
        r, forward = random.Random(way + shape), table[way][0][0]
        row = [(1000 + 40 * i, forward(seedhash.SHAPES[shape](n.encode()), start) ^ end) for i, n in enumerate(names)]
        return sorted(row + [(1010 + 37 * i, r.getrandbits(size)) for i in range(noise)])

    def test_own_start_value_in_every_way(self):
        for way, (_f, _s, end) in seedhash.WAYS.items():
            got = with_numbers(self.plant(way, "", 0x1B2C3D4E, end, NAMES))
            self.assertEqual(len(got), 1, way)
            self.assertTrue(set(NAMES) <= {n["name"] for n in got[0]["names"]}, way)
            self.assertTrue(got[0]["own"])

    def test_the_start_value_is_named(self):
        got = with_numbers(self.plant("djb2", "", 0x1505 + 2, 0, NAMES))[0]
        self.assertEqual((got["way"], got["seed"]), ("djb2, start value 0x1507", 0x1507))

    def test_own_xor_number_and_small_letters(self):
        got = with_numbers(self.plant("FNV-1a", ", name in small letters", 0x811C9DC5, 0x5EEDF00D, NAMES))[0]
        self.assertEqual(got["way"], "FNV-1a, name in small letters, result XOR 0x5eedf00d")

    def test_rare_names_join_when_the_start_value_is_known(self):
        got = with_numbers(self.plant("ROR-13", "", 0xDEAD1234, 0, NAMES[:2] + ["SetThreadpoolTimer", "CoGetObject"]))[0]
        self.assertTrue({"SetThreadpoolTimer", "CoGetObject"} <= {n["name"] for n in got["names"]})

    def test_a_fingerprint_that_looks_ordinary(self):
        row = self.plant("djb2", "", 0x777, 0, NAMES)
        got = with_numbers(row[:-1] if row[-1][0] < 1160 else [x for x in row if x[0] != 1160], plain=[x for x in row if x[0] == 1160])[0]
        self.assertIn("WinExec", {n["name"] for n in got["names"]})

    def test_64_bits_and_elf(self):
        got = with_numbers([], self.plant("FNV-1a, 64 bits", "", 0x1122334455667788, 0, NAMES[:2], 4, seedhash.WAYS64, 64))
        self.assertEqual(got[0]["seed"], 0x1122334455667788)
        got = with_numbers(self.plant("djb2", "", 0x777, 0, ["execve", "socket", "connect", "dup2"]), kind="elf")
        self.assertEqual({n["name"] for n in got[0]["names"]}, {"execve", "socket", "connect", "dup2"})

    def test_a_and_w_count_once(self):
        self.assertEqual(with_numbers(self.plant("djb2", "", 0x777, 0, ["CreateFileA", "CreateFileW", "ReadFile"], 0)), [])

    def test_names_that_are_alike_count_once(self):
        for group in (("close", "fclose", "pclose"), ("setgid", "setsid", "setuid"), ("SystemFunction032", "SystemFunction033", "SystemFunction036"), ("inet_ntoa", "inet_ntop", "inet_pton")):
            self.assertFalse(seedhash._different(group, 2), group)
        self.assertTrue(seedhash._different(NAMES, 5))

    def test_random_numbers_give_nothing(self):
        r = random.Random(9)
        for _ in range(3):
            self.assertEqual(with_numbers(sorted((i * 60, r.getrandbits(32)) for i in range(60))), [])


if __name__ == "__main__":
    unittest.main()
