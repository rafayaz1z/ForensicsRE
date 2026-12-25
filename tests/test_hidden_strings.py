"""Hidden text: base64 and one-byte XOR (branch hidden-strings, gap G5). Hand-built files only."""
import base64
import random
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from builders import build_pe  # noqa: E402
from forensicsre.engines.binary import hidden, strings  # noqa: E402

URL = b"http://update.example-lab.test/get?id=7"
CMD = b"cmd.exe /c vssadmin delete shadows /all /quiet"


def xor(data, key):
    return bytes(b ^ key for b in data)


def file_with(*parts):
    noise = random.Random(4).randbytes(3000)
    return noise[:1000] + b"\0".join(b"\0\0" + p + b"\0\0" for p in parts) + noise[1000:]


def run(data, **kw):
    return hidden.decode(data, strings.extract(data), **kw)


class Base64Tests(unittest.TestCase):
    def test_text_inside_base64_is_decoded_and_classified(self):
        r = run(file_with(base64.b64encode(URL), base64.b64encode(CMD).decode().encode("utf-16-le")))
        got = {x["decoded"]: x for x in r["base64"]}
        self.assertEqual(set(got), {URL.decode(), CMD.decode()})
        self.assertEqual(got[URL.decode()]["kinds"]["url"], [URL.decode()])
        self.assertIn("command", got[CMD.decode()]["kinds"])
        self.assertEqual({x["encoding"] for x in r["base64"]}, {"ascii", "utf-16le"})

    def test_a_program_inside_base64_is_named(self):
        r = run(file_with(base64.b64encode(build_pe())))
        self.assertEqual([(x["content"], x["decoded"]) for x in r["base64"]], [("pe", "")])

    def test_base64_of_random_bytes_is_left_out(self):
        r = run(file_with(base64.b64encode(random.Random(1).randbytes(60))))
        self.assertEqual((r["base64"], r["base64_not_text"]), ([], 1))

    def test_long_text_is_cut(self):
        r = run(file_with(base64.b64encode(b"A long sentence of plain text. " * 300)))
        self.assertLessEqual(len(r["base64"][0]["decoded"]), hidden.MAX_SHOWN + 40)
        self.assertIn("characters left out", r["base64"][0]["decoded"])


class XorTests(unittest.TestCase):
    def test_every_key_finds_the_marked_words(self):
        for key in (1, 0x13, 0x5A, 0x7F, 0x80, 0xAA, 0xFF):
            with self.subTest(key=key):
                r = run(file_with(xor(URL, key), xor(b"GetProcAddress", key) + b"\0", xor(CMD, key)))
                got = {(x["key"], x["decoded"]) for x in r["xor"]}
                self.assertEqual(got, {(key, URL.decode()), (key, "GetProcAddress"), (key, CMD.decode())})
                self.assertIn("url", next(x for x in r["xor"] if x["decoded"] == URL.decode())["kinds"])

    def test_a_letter_equal_to_the_key_does_not_cut_the_text(self):
        r = run(file_with(xor(b"https://cdn.lab.test/x.bin", ord("/")) + b"\0\0" + xor(b"cmd.exe /c whoami", ord("w"))))
        self.assertEqual({x["decoded"] for x in r["xor"]}, {"https://cdn.lab.test/x.bin", "cmd.exe /c whoami"})

    def test_key_0x20_only_changes_upper_and_lower_case_and_is_left_out(self):
        self.assertEqual(run(file_with(b"HTTP://WWW.EXAMPLE.COM/INDEX.HTML is plain text"))["xor"], [])

    def test_plain_text_is_not_reported_as_hidden(self):
        r = run(file_with(URL, CMD, b"GetProcAddress LoadLibraryA kernel32.dll"))
        self.assertEqual((r["xor"], r["base64"]), ([], []))

    def test_short_runs_and_noise_are_left_out(self):
        self.assertEqual(run(file_with(xor(b"http", 9), random.Random(2).randbytes(5000)))["xor"], [])

    def test_limits_are_said(self):
        data = file_with(xor(URL, 5)) + bytes(3000)
        with mock.patch.object(hidden, "MAX_XOR_SCAN", 2000):
            r = run(data)
        self.assertEqual(r["xor_scanned"], 2000)
        self.assertTrue(any("first" in n for n in r["notes"]))
        with mock.patch.object(hidden, "TIME_LIMIT", 0):
            r = run(file_with(xor(URL, 5)))
        self.assertTrue(any("time" in n for n in r["notes"]))

    def test_speed_and_damaged_data(self):
        data = random.Random(3).randbytes(4 * 1024 * 1024)
        start = time.monotonic()
        run(data)
        self.assertLess(time.monotonic() - start, 30)
        for _ in range(50):
            run(random.Random(_).randbytes(2000) + b"aGVsbG8gd29ybGQhIQ==")


class AddonTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.case = cases.new_case(self.base)

    def analyze(self, data):
        ev = cases.add_evidence(self.case, f"p{len(self.case.evidence.all())}.bin", data)
        before = len(self.case.findings.all())
        cases.analyze(self.case, ev["id"])
        return self.case.findings.all()[before:]

    def test_one_finding_with_the_decoded_text(self):
        sec = [{"name": ".text", "data": b"\xc3" * 0x100, "chars": 0x60000020},
               {"name": ".data", "data": file_with(base64.b64encode(URL), xor(CMD, 0x41)), "chars": 0xC0000040}]
        found = [f for f in self.analyze(build_pe(sections=sec)) if "hidden-text" in f.tags]
        self.assertEqual(len(found), 1)
        f = found[0]
        self.assertEqual(f.title, "Hidden text decoded: 1 in base64, 1 with a one-byte XOR key")
        self.assertEqual((f.severity, f.confidence), ("low", "medium"))
        for part in (URL.decode(), CMD.decode(), "key 0x41", "offset"):
            self.assertIn(part, f.detail)
        self.assertIn("several bytes long", " ".join(f.not_checked))

    def test_decoded_addresses_become_indicators(self):
        sec = [{"name": ".data", "data": file_with(xor(URL, 0x33)), "chars": 0xC0000040}]
        found = self.analyze(build_pe(sections=sec))
        ind = next(f for f in found if "indicators" in f.tags)
        self.assertIn("url: http://update.example-lab.test/get?id=7", ind.detail)

    def test_nothing_hidden_no_finding(self):
        self.assertFalse([f for f in self.analyze(build_pe()) if "hidden-text" in f.tags])


if __name__ == "__main__":
    unittest.main()
