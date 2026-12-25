"""re-24: other ways of writing text (G5), rarer ways to hide function names as numbers (G66), more C library builds (G23)."""
import base64
import json
import os
import random
import struct
import unittest
from pathlib import Path

from forensicsre.engines.binary import functions, hidden, lookups, strings

SECRET = b"http://example.com/get?id=7"


def decoded(blob):
    data = b"\x7f\x01\x02" + blob + b"\0\x03"
    return [(x["way"], x["decoded"]) for x in hidden.decode(data, strings.extract(data))["other"]]


class WritingTests(unittest.TestCase):
    def test_ways(self):
        for way, blob in (("hex digits", SECRET.hex().encode()), ("hex digits", SECRET.hex().upper().encode()), ("base32", base64.b32encode(SECRET)),
                          ("base32", base64.b32encode(SECRET).rstrip(b"=")), ("base64 without ending or with - and _", base64.b64encode(SECRET + b"1").rstrip(b"=")),
                          ("base64 without ending or with - and _", base64.urlsafe_b64encode(b"cmd.exe /c copy one two three four???")), ("written backwards", SECRET[::-1])):
            got = decoded(blob)
            self.assertTrue(got and got[0][0] == way, (way, blob, got))
        self.assertEqual(decoded("cmd.exe /c".encode()[::-1])[0][1], "cmd.exe /c")
        self.assertEqual(decoded(SECRET.hex().encode("utf-16-le"))[0], ("hex digits", SECRET.decode()))

    def test_finding_and_indicators(self):
        data = b"\0" + SECRET.hex().encode() + b"\0"
        res = hidden.decode(data, strings.extract(data))
        found = hidden.finding(res)
        self.assertEqual((found["title"], found["severity"]), ("Hidden text decoded: 1 in other ways of writing", "low"))
        self.assertIn("decoded hex digits", [i["source"] for i in hidden.indicators(res)])

    def test_ordinary_text(self):
        rng = random.Random(24)
        for blob in (b"0123456789abcdef0123456789abcdef", b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", b"GetModuleFileNameW_and_other_names", b"C:\\Windows\\System32\\kernel32.dll",
                     rng.randbytes(64).hex().encode(), base64.b32encode(rng.randbytes(64)), base64.urlsafe_b64encode(rng.randbytes(64)).rstrip(b"=")):
            self.assertEqual(decoded(blob), [], blob)


class NumberTests(unittest.TestCase):
    NAMES = [b"VirtualAlloc", b"CreateThread", b"LoadLibraryA", b"WriteProcessMemory", b"GetProcAddress"]

    def ways(self, way, names):
        data = random.Random(1).randbytes(512) + b"".join(struct.pack("<I", lookups.MORE_HASHES[way](n)) for n in names) + bytes(64)
        return [(g["way"], sorted(x["name"] for x in g["names"])) for g in lookups._hashes(data, {})]

    def test_every_new_way_is_found(self):
        for way in lookups.MORE_HASHES:
            self.assertIn((way, sorted(n.decode() for n in self.NAMES)), self.ways(way, self.NAMES))

    def test_three_names_are_not_enough(self):
        self.assertEqual(self.ways("times 131", self.NAMES[:3]), [])

    def test_known_numbers(self):
        self.assertEqual(lookups._one_at_a_time(b"a"), 0xCA2E9442)
        self.assertEqual(lookups.MORE_HASHES["times 31"](b"hello"), 99162322)

    def test_random_bytes(self):
        self.assertEqual(lookups._hashes(random.Random(24).randbytes(4 << 20), {}), [])


class LibraryTests(unittest.TestCase):
    def test_new_builds_are_in_the_list(self):
        doc = json.loads((Path(functions.__file__).resolve().parents[2] / "data" / "libc_patterns.json").read_text(encoding="utf-8"))
        for name in ("glibc 2.27 (Ubuntu 18.04)", "glibc 2.31 (Ubuntu 20.04)", "glibc 2.35 (Ubuntu 22.04)", "glibc 2.39 (Ubuntu 24.04)", "musl 1.2.5 (Ubuntu 26.04)"):
            self.assertIn(name, doc["libraries"])


if __name__ == "__main__":
    unittest.main()
