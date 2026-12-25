"""re-30 (G5, G66): 64-bit numbers for function names and the rarer ways to write text."""
import base64
import binascii
import codecs
import random
import struct
import sys
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from forensicsre.engines.binary import hidden, lookups, strings, wordhashes  # noqa: E402

NAMES = ["VirtualAlloc", "LoadLibraryA", "CreateFileW"]
TEXT = "http://example.com/stage two of the test"


def decoded(text):
    data = b"\0" * 40 + (text if type(text) is bytes else text.encode()) + b"\0" * 40
    res = hidden.decode(data, strings.extract(data))
    return {x.get("way", "base64"): x["decoded"] for x in res["other"] + res["base64"]}


def encode(raw, way, letters):
    if way == "base45":
        parts = [(int.from_bytes(raw[i:i + 2], "big"), len(raw[i:i + 2]) + 1) for i in range(0, len(raw), 2)]
        return "".join(letters[v // 45 ** k % 45] for v, n in parts for k in range(n))
    out, hold, bits = "", 0, 0
    for byte in raw:
        hold |= byte << bits
        bits += 8
        if bits > 13:
            value, size = hold & 8191, 13
            if value <= 88:
                value, size = hold & 16383, 14
            hold >>= size
            bits -= size
            out += letters[value % 91] + letters[value // 91]
    return out + (letters[hold % 91] + (letters[hold // 91] if bits > 7 or hold > 90 else "") if bits else "")


class HashTests(unittest.TestCase):
    def test_known_answers(self):
        long = lookups._LONG
        self.assertEqual(long["FNV-1a, 64 bits"](b"a"), 0xAF63DC4C8601EC8C)              # test values of the FNV authors
        self.assertEqual(long["FNV-1, 64 bits"](b"a"), 0xAF63BD4C8601B7BE)
        self.assertEqual(long["CRC-64 (XZ)"](b"123456789"), 0x995DC9BBDF1939FA)           # check values of the CRC catalogue
        self.assertEqual(long["CRC-64 (ISO)"](b"123456789"), 0x46A5A9388A5BEFFE)

    def test_murmur_and_xxhash(self):
        # published values: MurmurHash3 (Wikipedia), xxHash (its own specification: empty input), the others computed with GCC's library and xxhash in the lab
        for function, text, want in ((wordhashes.murmur3, b"", 0), (wordhashes.murmur3, b"test", 0xBA6BD213), (wordhashes.murmur3, b"Hello, world!", 0xC0363E43),
                                     (wordhashes.murmur3, b"The quick brown fox jumps over the lazy dog", 0x2E4FF723), (wordhashes.xx32, b"", 0x02CC5D05), (wordhashes.xx64, b"", 0xEF46DB3751D8E999)):
            self.assertEqual(function(text), want, text)
        for way, function in (("MurmurHash2", wordhashes.murmur2), ("MurmurHash3", wordhashes.murmur3), ("xxHash, 32 bits", wordhashes.xx32)):
            code = b"\x90" * 33 + b"".join(b"\x68" + struct.pack("<I", function(n.encode())) + b"\x90" * 9 for n in NAMES + ["WriteFile", "VirtualProtect"])
            self.assertEqual([g["way"] for g in lookups._hashes(code, {})], [way])

    def test_every_way_is_found(self):
        for way, function in lookups._LONG.items():
            for change, how in ((str, ""), (str.upper, ", name in capitals")):
                code = b"\x90" * 33 + b"".join(b"\x48\xb8" + struct.pack("<Q", function(change(n).encode())) + b"\x90" * 9 for n in NAMES)
                found = {g["way"]: sorted(x["name"] for x in g["names"]) for g in lookups._hashes(code, {})}
                self.assertEqual(found, {way + how: sorted(NAMES)}, way)

    def test_at_the_border_of_a_block(self):
        f = lookups._LONG["FNV-1a, 64 bits"]
        for at in range((1 << 20) - 9, (1 << 20) + 4):
            data = bytearray(1 << 20) + bytearray(4096)
            data[at:at + 8] = struct.pack("<Q", f(b"VirtualAlloc"))
            data[at + 40:at + 48] = struct.pack("<Q", f(b"LoadLibraryA"))
            self.assertEqual(len(lookups._hashes(bytes(data), {})), 1, at)

    def test_half_a_number_is_nothing(self):
        f = lookups._LONG["FNV-1a, 64 bits"]
        data = b"".join(struct.pack("<I", f(n.encode()) & 0xFFFFFFFF) + b"\1\2\3\4" for n in NAMES)
        self.assertEqual(lookups._hashes(data, {}), [])

    def test_random_bytes(self):
        self.assertEqual(lookups._hashes(random.Random(30).randbytes(2 << 20), {}), [])


class EncodingTests(unittest.TestCase):
    def test_ways(self):
        raw = TEXT.encode()
        z85 = base64.b85encode(raw).decode().translate(str.maketrans(hidden._B85, hidden._Z85))
        for way, text in (
                ("ascii85", base64.a85encode(raw)), ("ascii85", base64.a85encode(raw, adobe=True)), ("base85", base64.b85encode(raw)), ("Z85", z85),
                ("ROT13", codecs.encode(TEXT, "rot13")), ("uuencode", binascii.b2a_uu(raw).strip()),
                ("letters as percent signs", "".join(f"%{c:02X}" for c in raw)), ("\\x escapes", "".join(f"\\x{c:02x}" for c in raw)),
                ("\\u escapes", "".join(f"\\u{c:04x}" for c in raw)), ("letters as 0x numbers", ", ".join(f"0x{c:02x}" for c in raw)),
                ("letters as HTML numbers", "".join(f"&#{c};" for c in raw)), ("letters as decimal numbers", "x = [" + ",".join(str(c) for c in raw) + "]")):
            found = decoded(text)
            self.assertIn(TEXT, found.get(way, ""), (way, text, found))

    def test_base45_and_base91(self):
        for text, plain in (("BB8", b"AB"), ("%69 VD92EX0", b"Hello!!"), ("UJCLQE7W581", b"base-45"), ("QED8WEX0", b"ietf!")):      # RFC 9285
            self.assertEqual(hidden._base45(text), plain)
        self.assertEqual((hidden._base45("GGW"), hidden._base45("BB"), hidden._base45("A")), (b"", b"", b""))
        self.assertEqual(hidden._base91("fPNKd"), b"test")                                                                     # example of its author
        for way, letters in (("base45", hidden._B45), ("base91", hidden._B91)):
            self.assertIn(TEXT, decoded(encode(TEXT.encode(), way, list(letters))).get(way, ""), way)

    def test_base58(self):
        n, out = int.from_bytes(TEXT.encode(), "big"), ""
        while n:
            n, r = divmod(n, 58)
            out = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[r] + out
        self.assertEqual(decoded(out).get("base58"), TEXT)

    def test_packed_in_base64(self):
        import gzip
        for blob in (gzip.compress(TEXT.encode() * 3, mtime=0), zlib.compress(TEXT.encode() * 3)):
            self.assertIn(TEXT, " ".join(decoded(base64.b64encode(blob)).values()))

    def test_bomb_is_bounded(self):
        _, out = hidden._unpacked(zlib.compress(bytes(50 << 20)))
        self.assertLessEqual(len(out), hidden.MAX_B64)

    def test_ordinary_text_is_left_alone(self):
        for text in ("This program cannot be run in DOS mode.", "C:\\Windows\\System32\\drivers\\etc\\hosts", "AaBbCcDdEeFfGgHhIiJjKkLlMmNnOo", "{8A7B5C3D-1234-4ABC-9DEF-0123456789AB}",
                     "GetSystemTimeAsFileTime", "1,2,3,4,5,6,7,8,9,10,11,12", "10,20,30,40,50,60,70,80,90,100,110,120", "?AVexception@std@@", "api-ms-win-core-synch-l1-2-0"):
            self.assertEqual(decoded(text), {}, text)

    def test_random_strings(self):
        rng = random.Random(30)
        data = b"\0".join(bytes(rng.randrange(0x21, 0x7F) for _ in range(rng.randrange(12, 60))) for _ in range(20000))
        self.assertEqual(hidden.decode(data, strings.extract(data))["other"], [])


if __name__ == "__main__":
    unittest.main()
