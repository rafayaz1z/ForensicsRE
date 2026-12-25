"""Stage 1a tests: entropy and strings. Uses only hand-made bytes, never runs anything."""
import os
import random
import time
import unittest

from forensicsre.engines.binary import entropy, strings


class EntropyTests(unittest.TestCase):
    def test_known_values(self):
        self.assertEqual(entropy.shannon(b""), 0.0)
        self.assertEqual(entropy.shannon(b"\x00" * 100), 0.0)
        self.assertEqual(entropy.shannon(b"ab" * 50), 1.0)
        self.assertEqual(entropy.shannon(bytes(range(256))), 8.0)
        self.assertEqual(entropy.shannon(bytes(range(16)) * 4), 4.0)

    def test_random_data_is_high(self):
        self.assertGreater(entropy.shannon(os.urandom(65536)), entropy.VERY_HIGH)

    def test_range_entropy_bounds(self):
        data = b"\x00" * 10 + bytes(range(256))
        self.assertEqual(entropy.range_entropy(data, 10, 256), 8.0)
        self.assertEqual(entropy.range_entropy(data, 0, 10), 0.0)
        # Range that starts outside the data, or is empty: "not measured", never a crash.
        self.assertIsNone(entropy.range_entropy(data, 10_000, 5))
        self.assertIsNone(entropy.range_entropy(data, 0, 0))
        self.assertIsNone(entropy.range_entropy(data, -1, 5))
        # Range that runs past the end is measured on what exists.
        self.assertEqual(entropy.range_entropy(data, 10, 99_999), 8.0)

    def test_labels(self):
        self.assertEqual(entropy.label(None), "not measured")
        self.assertIn("very high", entropy.label(7.95))
        self.assertIn("very low", entropy.label(0.0))


class ExtractTests(unittest.TestCase):
    def test_ascii_and_utf16_with_offsets(self):
        data = b"\x00\x01Hello World\x00\xff" + "Wide text".encode("utf-16-le") + b"\x00\x00"
        res = strings.extract(data)
        found = {(s["text"], s["encoding"]): s["offset"] for s in res["strings"]}
        self.assertEqual(found[("Hello World", "ascii")], 2)
        self.assertEqual(found[("Wide text", "utf-16le")], 15)
        self.assertFalse(res["truncated"])

    def test_min_len(self):
        data = b"abc\x00abcd\x00"
        self.assertEqual([s["text"] for s in strings.extract(data)["strings"]], ["abcd"])
        self.assertEqual(len(strings.extract(data, min_len=3)["strings"]), 2)

    def test_cap_sets_truncated(self):
        data = b"\x00".join(b"word%04d" % i for i in range(500))
        res = strings.extract(data, max_strings=10)
        self.assertEqual(len(res["strings"]), 10)
        self.assertTrue(res["truncated"])
        self.assertEqual(res["strings"][0]["text"], "word0000")

    def test_scan_guard(self):
        data = b"A" * 100 + b"\x00" + b"later_text"
        res = strings.extract(data, max_scan=50)
        self.assertTrue(res["truncated"])
        self.assertEqual(res["scanned_bytes"], 50)
        self.assertNotIn("later_text", [s["text"] for s in res["strings"]])

    def test_long_string_is_shortened(self):
        res = strings.extract(b"x" * 5000)
        s = res["strings"][0]
        self.assertEqual(s["length"], 5000)
        self.assertEqual(len(s["text"]), strings.MAX_TEXT)

    def test_bad_arguments(self):
        with self.assertRaises(ValueError):
            strings.extract(b"abcd", min_len=0)

    def test_empty_and_random_do_not_crash(self):
        self.assertEqual(strings.extract(b"")["strings"], [])
        rng = random.Random(1234)
        for _ in range(20):
            strings.extract(bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 4096))))

    def test_time_guard_on_hostile_text(self):
        # Long runs built to stress the patterns must still finish quickly.
        hostile = (b"a." * 3000) + b"\x00" + (b"a-" * 3000) + b"\x00" + (b"1." * 3000)
        start = time.monotonic()
        strings.extract(hostile)
        self.assertLess(time.monotonic() - start, 2.0)


class ClassifyTests(unittest.TestCase):
    def kinds(self, text):
        return strings.classify(text)

    def test_url_and_domain(self):
        k = self.kinds("download from http://evil.example.com/payload.bin now")
        self.assertEqual(k["url"], ["http://evil.example.com/payload.bin"])
        self.assertIn("evil.example.com", k["domain"])

    def test_ip(self):
        self.assertEqual(self.kinds("connect 192.168.56.10:4444")["ip"], ["192.168.56.10"])
        self.assertNotIn("ip", self.kinds("999.1.1.1"))
        self.assertNotIn("ip", self.kinds("version 6.1.7600.16385"))  # five parts
        # Found in notepad.exe's manifest: version numbers, not addresses.
        self.assertNotIn("ip", self.kinds('    version="6.0.0.0"'))
        self.assertNotIn("ip", self.kinds("FileVersion 10.0.19041.1"))
        self.assertEqual(self.kinds('server="10.0.0.5" version="1.0.0.0"')["ip"], ["10.0.0.5"])

    def test_domain_false_positives_avoided(self):
        self.assertNotIn("domain", self.kinds("kernel32.dll"))
        self.assertNotIn("domain", self.kinds("System.Net"))
        self.assertNotIn("domain", self.kinds("System.IO"))

    def test_email(self):
        self.assertEqual(self.kinds("mail admin@example.org")["email"], ["admin@example.org"])

    def test_paths(self):
        self.assertIn("path", self.kinds(r"C:\Windows\System32\drivers\etc\hosts"))
        self.assertIn("path", self.kinds(r"%APPDATA%\Microsoft\x.exe"))
        self.assertIn("path", self.kinds("/etc/passwd"))
        self.assertNotIn("path", self.kinds("and/or"))

    def test_registry(self):
        self.assertIn("registry", self.kinds(r"Software\Microsoft\Windows\CurrentVersion\Run"))
        self.assertIn("registry", self.kinds(r"HKEY_LOCAL_MACHINE\SYSTEM"))

    def test_commands(self):
        self.assertIn("command", self.kinds("vssadmin delete shadows /all /quiet"))
        self.assertIn("command", self.kinds("cmd.exe /c whoami"))
        self.assertIn("command", self.kinds("/bin/sh -c id"))
        self.assertNotIn("command", self.kinds("the network stack"))

    def test_base64(self):
        blob = "VGhpcyBpcyBhIHRlc3Qgb2YgYmFzZTY0IGRldGVjdGlvbjEyMw=="
        self.assertIn("base64", self.kinds(blob))
        self.assertNotIn("base64", self.kinds("GetProcAddressLoadLibraryA"))
        self.assertNotIn("base64", self.kinds("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))

    def test_plain_text_has_no_kinds(self):
        self.assertEqual(self.kinds("Hello World"), {})

    def test_indicators_collects_unique(self):
        data = b"http://a.example.com/x\x00http://a.example.com/x\x0010.0.0.5\x00"
        ind = strings.indicators(strings.extract(data)["strings"])
        self.assertEqual(ind["url"], ["http://a.example.com/x"])
        self.assertEqual(ind["ip"], ["10.0.0.5"])
        self.assertIn("a.example.com", ind["domain"])


if __name__ == "__main__":
    unittest.main()
