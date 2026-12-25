"""Hidden texts behind the first 8 to 16 MiB of a big file (reva-final-10, gap G9), and DES, 3DES and AES ways without whole blocks (G5)."""
import base64
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from forensicsre.engines import ciphers  # noqa: E402
from forensicsre.engines.binary import hidden, hidden_deep, hidden_far, strings  # noqa: E402

URL = b"http://update.example.com/gate/check.php?id=1001"
WORDS = b"the quick brown fox jumps over the lazy dog while the control server waits for more orders"


def xor(text, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(text))


class FarTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = bytearray(25 << 20)
        r = random.Random(9)
        data[20 << 20:21 << 20] = r.randbytes(1 << 20)
        cls.places = {(9 << 20) + 77: xor(URL, b"\x5a"), (16 << 20) - 20: xor(URL, b"\x33"), (18 << 20) + 5: xor(WORDS, b"\xa7"), (24 << 20) + 3: xor(WORDS * 2, b"\x91\x22\xc3")}
        for at, blob in cls.places.items():
            data[at:at + len(blob)] = blob
        cls.data = bytes(data)
        cls.found = hidden_far.search(cls.data)

    def test_texts_are_found_at_their_places(self):
        rows = {(x["offset"], x["decoded"]) for x in self.found["xor"] + self.found["texts"]}
        self.assertIn(((9 << 20) + 77, URL.decode()), rows)
        self.assertIn(((16 << 20) - 20, URL.decode()), rows)
        self.assertTrue(any(abs(at - (18 << 20) - 5) < 9 and "quick brown fox" in t for at, t in rows), rows)
        self.assertTrue(any(abs(at - (24 << 20) - 3) < 200 and "control server waits" in t for at, t in rows), rows)
        self.assertEqual(len(rows), 4)

    def test_how_far_is_said(self):
        self.assertEqual((self.found["marked_to"], self.found["language_to"]), (len(self.data), len(self.data)))
        short = hidden_far.search(self.data, seconds=0)
        self.assertEqual(short["marked_to"], 8 << 20)
        self.assertEqual(len([n for n in short["notes"] if "searched up to MiB" in n]), 2)
        self.assertIsNone(hidden_far.search(b"x" * 1000))

    def test_joined_with_the_first_search(self):
        found = strings.extract(self.data[:9 << 20])
        a, b, c = hidden.decode(self.data, found), {"texts": []}, {"texts": [], "notes": ["raw keys and XOR without marker words: only the first 16 MiB"]}
        hidden_far.add(self.found, a, b, c)
        self.assertEqual(a["xor_scanned"], len(self.data))
        self.assertFalse(any("only the first 8" in n for n in a["notes"]))
        self.assertEqual(c["notes"][0], "raw keys: only the first 16 MiB")
        self.assertEqual(len(c["texts"]), 2)


class DesTests(unittest.TestCase):
    def decode(self, *texts):
        data = b"\0".join(t if isinstance(t, bytes) else t.encode() for t in (*texts, "Usage: tool [options] file", ""))
        return hidden_deep.decode(data, None, strings.extract(data))["texts"]

    def test_ways_without_whole_blocks(self):
        lock = {"CFB": ciphers.cfb_encrypt, "CFB8": ciphers.cfb8_encrypt, "OFB": ciphers.ofb, "CTR": ciphers.ctr}
        for name, key, make, size in (("DES", b"kT9wqLm2", ciphers.DES, 8), ("3DES", b"kT9wqLm2Zx7RvBn4Hc6JpDs8", ciphers.DES, 8), ("AES-128", b"kT9wqLm2Zx7RvBn4", ciphers.AES, 16)):
            for mode in ("CFB", "CFB8", "OFB", "CTR"):
                for near in (False, True):
                    with self.subTest(name=name, mode=mode, near=near):
                        iv = b"q8w7e6r5t4z3u2i1"[:size]
                        blob = base64.b64encode((b"" if near else iv) + lock[mode](make(key), iv, URL)).decode()
                        got = self.decode(key, blob, *([iv] if near else []))
                        self.assertIn((URL.decode(), f"base64, then {name}-{mode}"), [(x["decoded"], x["method"]) for x in got])
                        self.assertEqual(len(got), 1)

    def test_a_wrong_key_finds_nothing(self):
        blob = base64.b64encode(b"q8w7e6r5" + ciphers.cfb_encrypt(ciphers.DES(b"kT9wqLm2"), b"q8w7e6r5", URL)).decode()
        self.assertEqual(self.decode("another1", blob), [])


if __name__ == "__main__":
    unittest.main()
