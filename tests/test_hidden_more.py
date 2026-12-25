"""re-03 (gap G5): longer XOR keys, rolling XOR, ADD/ROL, RC4 with a key nearby, text built on the stack.
Planted by hand; compiled samples with truth.tsv: lab/hidden_more_samples.sh, lab/oracle_hidden_more.py."""
import random
import struct
import tempfile
import time
import unittest
from pathlib import Path

from forensicsre.engines.binary import hidden_more as hm, pe, strings
from tests import cases
from tests.builders import build_pe

URL = b"https://update.example-lab.test/get?id=7"
CMD = b"cmd.exe /c vssadmin delete shadows /all /quiet"
API = b"GetProcAddress"


SEP = bytes(40)                   # zero bytes around a text: what stands there must not become letters


def has(found, method, text):
    """The text is inside a hit of this method, with at most a few chance letters around it."""
    return any(m == method and text.decode() in t and len(t) <= len(text) + 6 for m, t in found)


def noise(n=3000, seed=4):
    return random.Random(seed).randbytes(n)


def around(*parts):
    n = noise()
    return n[:1000] + SEP + b"\0\0\0".join(parts) + SEP + n[1000:]


def xor(text, key, at=0):
    return bytes(c ^ key[(i + at) % len(key)] for i, c in enumerate(text))


def rol(b, n):
    return (b << n | b >> 8 - n) & 255


def rc4(key, data):
    s, j, out = list(range(256)), 0, bytearray()
    for i in range(256):
        j = j + s[i] + key[i % len(key)] & 255
        s[i], s[j] = s[j], s[i]
    i = j = 0
    for b in data:
        i = i + 1 & 255
        j = j + s[i] & 255
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[s[i] + s[j] & 255])
    return bytes(out)


def run(data, parsed=None):
    return hm.decode(data, parsed, strings.extract(data))


def got(data, parsed=None):
    return {(x["method"], x["decoded"]) for x in run(data, parsed)["texts"]}


class KeyTests(unittest.TestCase):
    def test_xor_keys_of_several_bytes(self):
        for key in (b"\x13\x9a", b"\x01\xfe\x77", b"\xde\xad\xbe\xef", b"key12", b"S3cr\x80t!", b"\x91\x22\x43\x54\x65\x76\x87\x98"):
            with self.subTest(key=key):
                r = run(around(xor(URL * 2, key), xor(CMD, key), xor(b"This program cannot be run in DOS mode", key)))["texts"]
                self.assertTrue(r)
                self.assertTrue(all(x["method"] == f"XOR with a {len(key)}-byte key" for x in r), r)
                self.assertIn("This program cannot be run in DOS mode", {x["decoded"] for x in r})
                x = next(x for x in r if x["decoded"].startswith("This"))
                self.assertEqual(x["key"], key.hex())

    def test_short_marker_allows_short_keys_only(self):
        self.assertIn(("XOR with a 4-byte key", URL.decode()), got(around(xor(URL, b"\xde\xad\xbe\xef"))))
        self.assertEqual(got(around(xor(b"https://a.test/x", random.Random(8).randbytes(12)))), set())

    def test_lists_of_plain_names_are_no_hidden_text(self):
        names = b"\0\x16\x06".join([b"VirtualAlloc", b"VirtualQuery", b"LoadLibraryExW", b"LoadLibraryA", b"CoCreateGuid",
                                     b"CreateProcessW", b"CreateToolhelp32Snapshot", b"GetProcessHeap", b"GetProcAddress"])
        self.assertEqual(got(around(names * 3)), set())

    def test_rolling_xor(self):
        up = bytes(c ^ (0x42 + i & 255) for i, c in enumerate(CMD))
        down = bytes(c ^ (0x42 - i & 255) for i, c in enumerate(URL))
        chain, last = bytearray(), 0x55
        for c in CMD:
            last ^= c
            chain.append(last)
        plainly, last = bytearray(), 0x31
        for c in URL:
            plainly.append(c ^ last)
            last = c
        self.assertIn(("XOR with a key that grows by 1", CMD.decode()), got(around(up)))
        self.assertIn(("XOR with a key that falls by 1", URL.decode()), got(around(down)))
        self.assertTrue(has(got(around(bytes(chain))), "XOR with the byte before", CMD[1:]))
        self.assertTrue(has(got(around(bytes(plainly))), "XOR with the letter before", URL))

    def test_add_and_rotate(self):
        for k in (1, 77, 255):
            self.assertTrue(has(got(around(bytes(c + k & 255 for c in CMD))), f"ADD {k}" if k < 128 else f"SUB {256 - k}", CMD))
        for n in (1, 3, 7):
            self.assertIn((f"ROL {n}", URL.decode()), got(around(bytes(rol(c, n) for c in URL))))
        both = bytes(rol(c ^ 0x5A, 3) for c in CMD)
        self.assertIn(("XOR 0x5A, then ROL 3", CMD.decode()), got(around(both)))

    def test_one_byte_xor_is_left_to_the_old_check(self):
        self.assertEqual(got(around(xor(URL, b"\x5a"), URL, CMD, API)), set())

    def test_rc4_with_the_key_nearby(self):
        for key in (b"MySecretKey", b"k3y-01"):
            data = around(b"\0" + key + b"\0", rc4(key, CMD), rc4(key, b"plain words without a marker"))
            found = run(data)["texts"]
            pairs = {(x["method"], x["decoded"]) for x in found}
            self.assertEqual(len(pairs), 2, pairs)
            self.assertTrue(has(pairs, "RC4", CMD) and has(pairs, "RC4", b"plain words without a marker"), pairs)
            self.assertEqual(found[0]["key"], key.hex())

    def test_noise_and_limits(self):
        start = time.monotonic()
        r = run(noise(3 << 20, 9))
        self.assertLessEqual(len(r["texts"]), 1)
        self.assertLess(time.monotonic() - start, 40)
        for seed in range(40):
            run(noise(500, seed))
        run(b"")
        self.assertEqual(run(bytes(50000))["texts"], [])


class StackTests(unittest.TestCase):
    def program(self, code, bits=32):
        return build_pe(bits=bits, sections=[{"name": ".text", "data": b"\x90" * 64 + code + b"\xc3" * 64, "chars": 0x60000020}])

    def stack(self, code, bits=32):
        data = self.program(code, bits)
        return [x["text"] for x in run(data, pe.parse(data))["stack"]]

    def test_letter_by_letter(self):
        code = b"".join(b"\xc6\x45" + bytes([0xD0 + i, c]) for i, c in enumerate(b"cmd.exe /c\0"))
        self.assertEqual(self.stack(code), ["cmd.exe /c"])
        code = b"".join(b"\xc6\x44\x24" + bytes([0x10 + i, c]) for i, c in enumerate(b"kernel32.dll\0"))
        self.assertEqual(self.stack(code), ["kernel32.dll"])
        code = b"".join(b"\xc6\x85" + struct.pack("<i", -300 + i) + bytes([c]) for i, c in enumerate(b"far away\0"))
        self.assertEqual(self.stack(code), ["far away"])

    def test_four_and_eight_letters_at_once(self):
        t = b"LoadLibraryA\0\0\0\0"
        code = b"".join(b"\xc7\x45" + bytes([0xC0 + i]) + t[i:i + 4] for i in range(0, 16, 4))
        self.assertEqual(self.stack(code), ["LoadLibraryA"])
        code = b"".join(b"\x48\xb8" + t[i:i + 8] + b"\x48\x89\x44\x24" + bytes([0x20 + i]) for i in (0, 8))
        self.assertEqual(self.stack(code, 64), ["LoadLibraryA"])

    def test_wide_letters(self):
        t = "cmd.exe\0".encode("utf-16-le")
        code = b"".join(b"\x66\xc7\x45" + bytes([0xC0 + i]) + t[i:i + 2] for i in range(0, len(t), 2))
        self.assertEqual(self.stack(code), ["cmd.exe"])

    def test_order_does_not_matter_and_numbers_are_no_text(self):
        rnd, t = random.Random(2), list(enumerate(b"URLDownloadToFileA\0"))
        rnd.shuffle(t)
        self.assertEqual(self.stack(b"".join(b"\xc6\x45" + bytes([0xA0 + i, c]) for i, c in t)), ["URLDownloadToFileA"])
        self.assertEqual(self.stack(b"".join(b"\xc7\x45" + bytes([0xC0 + i]) + struct.pack("<I", i) for i in range(0, 32, 4))), [])


class AddonTests(unittest.TestCase):
    def test_findings(self):
        code = b"".join(b"\xc6\x45" + bytes([0xD0 + i, c]) for i, c in enumerate(b"VirtualAlloc\0"))
        data = build_pe(sections=[{"name": ".text", "data": code + b"\xc3" * 200, "chars": 0x60000020},
                                  {"name": ".data", "data": around(xor(URL, b"\xde\xad\xbe\xef")), "chars": 0xC0000040}])
        with tempfile.TemporaryDirectory() as tmp:
            case = cases.new_case(Path(tmp))
            ev = cases.add_evidence(case, "p.exe", data)
            cases.analyze(case, ev["id"])
            found = case.findings.all()
        f = next(f for f in found if "hidden-text-key" in f.tags)
        self.assertEqual(f.title, "Hidden text decoded: 1 with longer keys or other encodings")
        for part in (URL.decode(), "deadbeef", "offset"):
            self.assertIn(part, f.detail)
        self.assertTrue(any("AES" in n for n in f.not_checked))
        s = next(f for f in found if "stack-text" in f.tags)
        self.assertEqual((s.title, s.severity), ("Text built on the stack: 1", "info"))
        self.assertIn("VirtualAlloc", s.detail)
        self.assertIn(URL.decode(), next(f for f in found if "indicators" in f.tags).detail)


if __name__ == "__main__":
    unittest.main()
