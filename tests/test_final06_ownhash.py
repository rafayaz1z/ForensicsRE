"""reva-final-06 (G66): names hidden as numbers with a multiplier or a number of turned bits of the program's own, and xxHash and MurmurHash64A with an own start value."""
import lzma
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, lookups, pe, seedhash  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "final06"


class Programs(unittest.TestCase):
    """Harmless programs of lab/seedhash_own_samples.sh with their list of planted names."""
    def test_planted_names(self):
        truth = {r[0]: r for r in (line.split("\t") for line in (DATA / "truth.tsv").read_text(encoding="utf-8").splitlines())}
        files = sorted(DATA.glob("*.xz"))
        self.assertGreaterEqual(len(files), 7)
        for p in files:
            with self.subTest(p.name):
                data = lzma.decompress(p.read_bytes())
                parsed = (elf if data[:4] == b"\x7fELF" else pe).parse(data)
                got = lookups.scan(data, parsed)["hashed"]
                _, way, start, _end, want = truth[p.name.split("-")[0]]
                self.assertEqual({n["name"] for g in got for n in g["names"]}, set(want.split(",")))
                self.assertTrue(any(way in g["way"] and start in g["way"] for g in got), [g["way"] for g in got])

    def test_nothing_in_a_program_with_other_numbers(self):
        rng = random.Random(2)
        for p in sorted(DATA.glob("*.xz"))[:3]:
            data = bytearray(lzma.decompress(p.read_bytes()))
            parsed = (elf if data[:4] == b"\x7fELF" else pe).parse(bytes(data))
            short, long, plain = seedhash.numbers(bytes(data), parsed)
            for at, _v in {*short, *plain}:
                data[at] = rng.randrange(256)                             # the fingerprints no longer fit
            for at, _v in long:
                data[at:at + 2] = rng.randbytes(2)
            self.assertEqual(seedhash.scan(bytes(data), parsed, lookups.known_names()), [])


class Multipliers(unittest.TestCase):
    def test_numbers_that_only_shift_are_left_out(self):
        for k in (0x7FFFFFFF, 32767, 0x64830001, 0x10001):
            self.assertFalse(seedhash._mixes(k, 32), hex(k))
        for k in (37, 263, 1313, 16777619, 1000003, 0x5BD1E995):
            self.assertTrue(seedhash._mixes(k, 32), hex(k))
        self.assertFalse(seedhash._mixes(0x7FFFFFFFFFFFFFFF, 64))
        self.assertTrue(seedhash._mixes(0x9E3779B185EBCA87, 64))


if __name__ == "__main__":
    unittest.main()
