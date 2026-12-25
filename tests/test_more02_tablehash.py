"""reva-more-02 (G66): names hidden as numbers with a recipe that uses a table of the program's own (a CRC with an own polynomial, an own table of numbers or of letters)."""
import binascii
import lzma
import random
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, lookups, pe, seedhash, tablehash  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "more02"


class Programs(unittest.TestCase):
    """Harmless programs of lab/seedhash_table_samples.sh with their list of planted names; they are read, never run."""
    def test_planted_names(self):
        truth = {r[0]: r for r in (line.split("\t") for line in (DATA / "truth.tsv").read_text(encoding="utf-8").splitlines())}
        files = sorted(DATA.glob("*.xz"))
        self.assertEqual(len(files), 12)
        for p in files:
            with self.subTest(p.name):
                data = lzma.decompress(p.read_bytes())
                parsed = (elf if data[:4] == b"\x7fELF" else pe).parse(data)
                got = lookups.scan(data, parsed)["hashed"]
                _, way, start, _end, want = truth[p.name.split("-")[0]]
                self.assertEqual({n["name"] for g in got for n in g["names"]}, set(want.split(",")))
                self.assertTrue(any(way in g["way"] and (start in g["way"] or start == "0x0" and "start value 0x" not in g["way"]) for g in got), [g["way"] for g in got])

    def test_nothing_when_the_numbers_do_not_fit(self):
        rng = random.Random(4)
        for p in sorted(DATA.glob("*x86_64.xz")):
            data = bytearray(lzma.decompress(p.read_bytes()))
            parsed = pe.parse(bytes(data))
            short, long, plain = seedhash.numbers(bytes(data), parsed)
            for at, _v in {*short, *plain, *long}:
                data[at + 1] = rng.randrange(256)
            self.assertEqual(seedhash.scan(bytes(data), parsed, lookups.known_names()), [])


class Chance(unittest.TestCase):
    """uexfat.dll of Windows 11 (3 names among 2,083 numbers, found by lab/falsealarm_seedhash.py) was called a program with hidden names."""
    def groups(self, names, others):
        rng = random.Random(9)
        forward = seedhash.WAYS["ROR-13 with XOR"][0][0]
        short = [(1000 + 30 * i, forward(n.encode(), 0x1234567)) for i, n in enumerate(names)]
        plain = [(900 + 4 * i, rng.randrange(1 << 24, 1 << 32)) for i in range(others)]
        with mock.patch.object(seedhash, "numbers", return_value=(short, [], plain)), mock.patch.object(seedhash, "own_ways", return_value=({}, {}, False, {}, {}, False)):
            return seedhash.scan(b"", {"format": "pe"}, lookups.known_names())

    def test_three_names_among_many_numbers_are_chance(self):
        three = ["FindResourceExW", "TerminateProcess", "MiniDumpWriteDump"]
        self.assertEqual(len(self.groups(three, 0)), 1)
        self.assertEqual(self.groups(three, 400), [])
        self.assertEqual(len(self.groups([*three, "LoadLibraryA"], 400)), 1)


class Recipes(unittest.TestCase):
    def test_backwards_gives_the_start_value(self):
        rng = random.Random(1)
        for bits in (32, 64):
            row = [rng.getrandbits(bits) for _ in range(256)]
            crcs = [tablehash.crc_table(rng.getrandbits(bits) | (1 if up else 1 << bits - 1), up, bits) for up in (False, True)]
            for forward, backward in (tablehash._down(crcs[0], bits), tablehash._up(crcs[1], bits), tablehash._turned(row, 9, bits), tablehash._times(row, 257, True, bits), tablehash._times(row, 257, False, bits)):
                for text in (b"", b"a", b"GetProcAddress"):
                    v = rng.getrandbits(bits)
                    self.assertEqual(backward(text, forward(text, v)), v)

    def test_the_ordinary_crc_comes_out_right(self):
        forward, _ = tablehash._down(tablehash.crc_table(0xEDB88320, False), 32)
        self.assertEqual(forward(b"LoadLibraryA", 0xFFFFFFFF) ^ 0xFFFFFFFF, binascii.crc32(b"LoadLibraryA"))
        forward, _ = tablehash._down(tablehash.crc_table(0xC96C5795D7870F42, False, 64), 64)
        self.assertEqual(forward(b"123456789", (1 << 64) - 1) ^ (1 << 64) - 1, 0x995DC9BBDF1939FA)      # the published check value of CRC-64/XZ
        forward, _ = tablehash._up(tablehash.crc_table(0x04C11DB7, True), 32)
        self.assertEqual(forward(b"123456789", 0xFFFFFFFF), 0x0376E6E7)                                 # CRC-32/MPEG-2

    def test_tables_are_recognised_by_their_build(self):
        rng = random.Random(2)
        for bits, up in ((32, False), (32, True), (64, False), (64, True)):
            poly = rng.getrandbits(bits) | (1 if up else 1 << bits - 1)
            raw = b"".join(v.to_bytes(bits // 8, "little") for v in tablehash.crc_table(poly, up, bits))
            self.assertEqual(tablehash.tables(b"\0" * 8 + raw, [8])[0], [(poly, up, bits)])
        letters = bytes(rng.sample(range(256), 256))
        self.assertEqual(tablehash.tables(letters, [0])[2], [(0, letters)])
        for ordinary in (bytes(range(256)), bytes(1024), b"".join((0x401000 + 16 * i).to_bytes(4, "little") for i in range(256)), b"The same text again. " * 60):
            self.assertEqual(tablehash.tables(ordinary, [0]), ([], [], []))


if __name__ == "__main__":
    unittest.main()
