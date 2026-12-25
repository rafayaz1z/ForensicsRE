"""rx-24 (G9): faster big files, the same results. Each new way is checked against the old way, kept as the answer key:
strings._runs against strings._scan (the regex engine), hidden._marker_hits and _xor against the decoding of every key with the regex."""
import mmap
import os
import random
import re
import tempfile
import time
import unittest

from forensicsre.engines.binary import hidden as H
from forensicsre.engines.binary import strings as S


def old_xor(view):
    out = []
    for key in H.KEYS:
        plain, end = view.translate(H._TABLES[key]), -1
        for m in H._MARKER_RX.finditer(plain):
            if m.start() < end:
                continue
            left = m.start()
            while left > 0 and m.start() - left < H.MAX_RUN and H._goes_on(view, plain, left - 1, -1):
                left -= 1
            right = m.end()
            while right < len(plain) and right - m.end() < H.MAX_RUN and H._goes_on(view, plain, right, 1):
                right += 1
            end = right
            if right - left < H.MIN_RUN or view[left:right] == plain[left:right]:
                continue
            text = plain[left:right].decode("ascii")
            out.append({"offset": left, "key": key, "decoded": H._shown(text), "kinds": S.classify(text[:S.MAX_TEXT])})
            if len(out) >= H.MAX_HITS:
                return out, False
    return out, False


class StringRunTests(unittest.TestCase):
    def samples(self):
        rnd = random.Random(24)
        yield os.urandom(300000)
        yield bytes(200000)
        yield ("plain words and more \u00e9 " * 3000).encode("utf-16-le") + os.urandom(500) + b"a\x00b\x00c\x00d\x00"
        yield bytes(rnd.choice(b"ab\x00\x00\x01 \t~\x7f") for _ in range(100000))
        yield b"abc\x00abcd\x00a\x00b\x00c\x00d\x00e" + b"\x00" * 3 + b"x\x00y\x00z\x00w\x00"
        yield b""
        yield b"abcd"

    def test_same_as_the_regex_engine(self):
        rnd = random.Random(7)
        for data in self.samples():
            for min_len in (1, 4, 6):
                for enc in ("ascii", "utf-16le"):
                    rx = re.compile(S._PRINTABLE + b"{%d,}" % min_len) if enc == "ascii" else re.compile(b"(?:" + S._PRINTABLE + b"\x00){%d,}" % min_len)
                    for cap in (20000, 5):
                        for skip in (None, (len(data) // 3, len(data) // 2)):
                            old, keep = S._scan(rx, data, enc, cap, skip), S.PIECE
                            try:
                                S.PIECE = rnd.choice((64 << 20, 4096, 777))
                                self.assertEqual(S._runs(rx, data, enc, cap, min_len, skip), old, (enc, min_len, cap, skip))
                            finally:
                                S.PIECE = keep

    def test_through_a_memory_map(self):
        data = os.urandom(1 << 20) + "x\u00e9 https://example.org/a".encode("utf-16-le") + os.urandom(1000)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "f.bin")
            with open(path, "wb") as f:
                f.write(data)
            with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
                self.assertEqual(S.extract(m), S.extract(data))
                self.assertTrue(any("example.org" in s["text"] for s in S.extract(m)["strings"]))


class XorMarkerTests(unittest.TestCase):
    def test_same_as_decoding_every_key(self):
        rnd = random.Random(24)
        for _ in range(40):
            n = rnd.choice((300, 5000, 100000))
            data = bytearray(os.urandom(n))
            for _ in range(rnd.randrange(1, 200)):
                key = rnd.randrange(256)
                text = rnd.choice(H.MARKERS + (b"http://https://x", b"cmd.execmd.exe", b"see https://a.b/c and HKEY_X")) + bytes(rnd.choice(b"abc/.: ") for _ in range(rnd.randrange(40)))
                at = rnd.randrange(0, n - len(text))
                data[at:at + len(text)] = bytes(b ^ key for b in text)
            view = bytes(data)
            self.assertEqual(H._xor(view, time.monotonic() + 1e9), old_xor(view))

    def test_edges(self):
        for view in (b"", b"h", bytes(5000), b"http://" * 3, bytes(b ^ 0x20 for b in b"http://example.org/")):
            self.assertEqual(H._xor(view, time.monotonic() + 1e9), old_xor(view))

    def test_a_planted_text_is_found_with_its_key(self):
        view = os.urandom(4000) + bytes(b ^ 0x5A for b in b"http://late.example.com/path") + os.urandom(4000)
        got, _ = H._xor(view, time.monotonic() + 1e9)
        self.assertIn(0x5A, [g["key"] for g in got])


if __name__ == "__main__":
    unittest.main()
