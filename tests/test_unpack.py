"""re-19 (gap G8): our own unpackers for RAR 4 and 5, PPMd, Deflate64 and the ARM64 filter; the answers come from unrar and 7z
(tests/data/packed/README.txt, lab/oracle_unpack.py compares more)."""
import hashlib
import json
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_archives import opened  # noqa: E402

from forensicsre.engines.binary import deflate64, ppmd, rar, unrar  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "packed"
ANSWERS = json.loads((DATA / "answers.json").read_text(encoding="utf-8"))


class SameAsTheRealTools(unittest.TestCase):
    def test_content(self):
        files = 0
        for name, want in ANSWERS.items():
            with self.subTest(name):
                _, got, why = opened((DATA / name).read_bytes(), 1 << 26)
                self.assertEqual(why, set())
                for path, (size, sha) in want.items():
                    if path == "testlink":                         # a link; unrar prints nothing for it
                        continue
                    files += 1
                    self.assertEqual((len(got[path]), hashlib.sha256(got[path]).hexdigest()), (size, sha), path)
        self.assertEqual((len(ANSWERS), files), (13, 29))

    def test_every_method_is_in_the_samples(self):
        kinds = {e["method"] for n in ANSWERS for e in opened((DATA / n).read_bytes(), 1 << 26)[0]["entries"] if not e["is_folder"]}
        self.assertTrue({"RAR method 3", "RAR method 5", "deflate64"} <= {k for k in kinds}, kinds)


class RefusalTests(unittest.TestCase):
    def test_changed_content_is_never_given_out(self):
        """Every blob that is given out fits the checksum in the archive, whatever was changed."""
        r, given, refused = random.Random(19), 0, 0
        for name in ("rar4-text.rar", "rar4.rar", "rar5-solid.rar", "rar5-blake2.rar", "ppmd-blocks.7z", "deflate64.7z", "rar4-lowdist.rar"):
            raw = (DATA / name).read_bytes()
            for _ in range(4 if name == "rar4-text.rar" else 12):
                broken = bytearray(raw)
                broken[r.randrange(len(raw) // 3, len(raw) - 20)] ^= 1 << r.randrange(8)
                _, got, why = opened(bytes(broken), 1 << 24)
                for path, blob in got.items():
                    given += 1
                    if path in ANSWERS[name] and path != "testlink":
                        self.assertEqual(hashlib.sha256(blob).hexdigest(), ANSWERS[name][path][1])
                refused += len(why)
        self.assertGreater(refused, 40)
        self.assertGreater(given, 20)

    def test_random_bytes(self):
        r = random.Random(5)
        for _ in range(150):
            junk = r.randbytes(r.randrange(1, 400))
            for work in (lambda: unrar.Unpacker().file5(junk, 5000, 1 << 20, False), lambda: unrar.Unpacker().file4(junk, 5000, 1 << 20, False),
                         lambda: ppmd.unpack_7z(b"\0" + junk, b"\6\0\0\0\1", 5000), lambda: deflate64.unpack(junk, 5000)):
                try:
                    work()
                except (ppmd.NotRead, IndexError):
                    pass

    def test_limits(self):
        with self.assertRaisesRegex(ppmd.NotRead, "larger than"):
            deflate64.unpack(_stored(b"x" * 300), 100)
        with self.assertRaisesRegex(ppmd.NotRead, "time"):
            unrar.Unpacker(0.0).file5(b"x" * 99, 10, 1 << 20, False)

    def test_blake2sp(self):
        # RAR 5 writes this checksum with -htb; the empty one is a known value
        self.assertEqual(rar.blake2sp(b"").hex(), "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f")


def _stored(data):
    return b"\1" + len(data).to_bytes(2, "little") + (len(data) ^ 0xFFFF).to_bytes(2, "little") + data


if __name__ == "__main__":
    unittest.main()
