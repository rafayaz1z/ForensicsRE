"""re-34 (gap G8): LZX cabinets, compiled help, the ZIP methods of 1989 to 1993, Zstandard, Swap, and the packed files of Inno Setup."""
import hashlib
import io
import lzma
import random
import struct
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from builders import build_pe  # noqa: E402
from forensicsre.engines.binary import archives, cabinet, chm, installers, lzx, oldzip, sevenzip  # noqa: E402
from forensicsre.engines.image import detect  # noqa: E402

PACKED = Path(__file__).resolve().parent / "data" / "packed"


def opened(data, kind):
    res = archives.read(data, kind)
    return {e["name"]: b if b is not None else w for e, b, w in archives.members(data, res, 1 << 24)}


CALLS = b"".join(b"\x55\x90\xe8" + struct.pack("<i", 70000 - i) + b"\xc3\x90" for i in range(0, 40000, 9))


def stream(data):
    """(LZX stream, its length unpacked) out of the sample cabinet."""
    f = cabinet.read(data)["folders"][0]
    raw, whole, p = b"", 0, f["start"]
    for _ in range(f["blocks"]):
        _, packed, full = struct.unpack_from("<IHH", data, p)
        raw, whole, p = raw + data[p + 8:p + 8 + packed], whole + full, p + 8 + packed
    return raw, whole


def number(n):
    out = [n & 127]
    while n := n >> 7:
        out.append(n & 127 | 128)
    return bytes(reversed(out))


def help_file():
    """A compiled help file: two stored files, and the content of the sample cabinet as its packed part."""
    raw, whole = stream((PACKED / "lzx.cab").read_bytes())
    frames = -(-whole // 32768)
    control = struct.pack("<I4s5I", 6, b"LZXC", 2, 64, 2, 1, 0)                # starts afresh every 2 MiB, window of 64 KiB
    table = struct.pack("<IIIIQQQ", 2, frames, 8, 40, whole, len(raw), 32768) + struct.pack(f"<{frames}Q", *([0] * frames))
    stored = {"/#SYSTEM": b"abc", "/plain.txt": b"not packed", chm.STORE + "ControlData": control, chm.RESET: table, chm.STORE + "Content": raw}
    rows, body = b"", b""
    for name, blob in stored.items():
        rows += number(len(name)) + name.encode() + number(0) + number(len(body)) + number(len(blob))
        body += blob
    rows += number(6) + b"/pages" + b"" + number(0) + number(0) + number(0)
    rows += number(6) + b"/a.txt" + number(1) + number(10) + number(200) + number(6) + b"/b.bin" + number(1) + number(whole - 1500) + number(1500)
    size = 4096
    leaf = (b"PMGL" + struct.pack("<IIii", size - 20 - len(rows), 0, -1, -1) + rows).ljust(size, b"\0")
    index = b"ITSP" + struct.pack("<IIIIIIIIII", 1, 84, 10, size, 2, 1, 0xFFFFFFFF, 0, 0, 0xFFFFFFFF) + struct.pack("<I", 1) + bytes(36)
    head = b"ITSF" + struct.pack("<IIIII", 3, 0x60, 1, 0, 0x409) + bytes(32) + bytes(16) + struct.pack("<QQ", 0x60, len(index + leaf)) + struct.pack("<Q", 0x60 + len(index + leaf))
    return head[:0x48] + struct.pack("<QQQ", 0x60, len(index + leaf), 0x60 + len(index + leaf)) + index + leaf + body


class MethodTests(unittest.TestCase):
    def test_old_zip_methods(self):
        got = opened((PACKED / "old-methods.zip").read_bytes(), "zip")
        self.assertEqual(sorted(got), sorted(["shrink.txt"] + [f"reduce{n}.txt" for n in range(1, 5)] + [f"implode{n}.txt" for n in range(4)]))
        self.assertEqual({type(b) for b in got.values()}, {bytes})
        self.assertEqual(len(set(got.values())), 1)                            # nine ways of packing, one text
        self.assertTrue(got["shrink.txt"].startswith(b"# "))

    def test_old_methods_damaged_end_with_a_reason(self):
        data, rng = (PACKED / "old-methods.zip").read_bytes(), random.Random(34)
        for _ in range(60):
            bad = bytearray(data)
            for _ in range(4):
                bad[rng.randrange(len(bad) - 700)] = rng.randrange(256)
            for value in opened(bytes(bad), "zip").values():
                self.assertIsInstance(value, (bytes, str))
        for work in (lambda: oldzip.shrink(b"", 5), lambda: oldzip.reduce(b"\0", 5, 1), lambda: oldzip.implode(b"\1\2", 5, 4)):
            self.assertRaises(ValueError, work)

    def test_swap(self):
        want = opened((PACKED / "old-methods.zip").read_bytes(), "zip")["shrink.txt"]
        for name in ("swap2.7z", "swap4.7z"):
            self.assertEqual(list(opened((PACKED / name).read_bytes(), "7z").values()), [want])

    @unittest.skipIf(archives.ZstdDecompressor is None, "needs Python 3.14")
    def test_zstandard(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_ZSTANDARD) as z:
            z.writestr("a.txt", b"hello " * 900)
        self.assertEqual(opened(out.getvalue(), "zip"), {"a.txt": b"hello " * 900})
        from compression import zstd
        self.assertEqual(sevenzip._decode("Zstandard", b"", [zstd.compress(b"x" * 99)], 99), b"x" * 99)

    def test_zstandard_without_the_library(self):
        keep, archives.ZstdDecompressor = archives.ZstdDecompressor, None
        try:
            self.assertEqual(archives._single(b"abc", "zstd", 99), (None, archives.NO_ZSTD))
        finally:
            archives.ZstdDecompressor = keep


class LzxTests(unittest.TestCase):
    def test_cabinet(self):
        got = opened((PACKED / "lzx.cab").read_bytes(), "cab")
        text = opened((PACKED / "old-methods.zip").read_bytes(), "zip")["shrink.txt"]
        self.assertEqual((got["a.txt"], got["calls.bin"], len(got["noise.bin"])), (text * 5, CALLS, 1500))

    def test_damaged(self):
        raw, whole = stream((PACKED / "lzx.cab").read_bytes())
        rng = random.Random(7)
        for _ in range(60):
            bad = bytearray(raw)
            bad[rng.randrange(len(bad))] ^= 1 << rng.randrange(8)
            try:
                self.assertEqual(len(lzx.unpack(bytes(bad), 16, whole)), whole)
            except ValueError as exc:
                self.assertIn("damaged" if "cut" not in str(exc) else "cut", str(exc))
        self.assertRaises(ValueError, lzx.unpack, raw[:50], 16, whole)
        self.assertRaises(ValueError, lzx.unpack, raw, 30, whole)


class HelpTests(unittest.TestCase):
    def test_files(self):
        data = help_file()
        self.assertEqual(detect.detect(data), "chm")
        got = opened(data, "chm")
        text = opened((PACKED / "lzx.cab").read_bytes(), "cab")
        self.assertEqual((got["#SYSTEM"], got["plain.txt"]), (b"abc", b"not packed"))
        self.assertEqual((got["a.txt"], got["b.bin"]), (text["a.txt"][10:210], text["noise.bin"]))

    def test_damaged(self):
        data, rng = help_file(), random.Random(3)
        for _ in range(80):
            bad = bytearray(data)
            for _ in range(3):
                bad[rng.randrange(4, len(bad))] = rng.randrange(256)
            opened(bytes(bad), "chm")
        self.assertFalse(archives.read(data[:60], "chm")["ok"])

    def test_analyze(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = cases.new_case(Path(tmp))
            cases.analyze(case, cases.add_evidence(case, "help.chm", help_file())["id"])
            titles = [f.title for f in case.findings.all()]
        self.assertTrue(any(t.startswith("Compiled help (CHM) archive: ") for t in titles), titles)


FILES = {"{app}\\tool.exe": b"MZ" + b"\xe8\x10\0\0\0abc" * 50, "{app}\\read me.txt": b"hello\n" * 30}


def inno(row=90, packed="lzma2", calls=False, spoil=False):
    """An installer with its packed files. row: length of one row of the place table (it differs between versions)."""
    def block(raw):
        filt = [{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16, "lc": 3, "lp": 0, "pb": 2}]
        raw = struct.pack("<BI", 93, 1 << 16) + lzma.compress(raw, lzma.FORMAT_RAW, filters=filt)
        body = b"".join(struct.pack("<I", zlib.crc32(raw[i:i + 4096])) + raw[i:i + 4096] for i in range(0, len(raw), 4096))
        front = struct.pack("<IB", len(body), 1)
        return struct.pack("<I", zlib.crc32(front)) + front + body

    def text(t):
        t = t.encode("utf-16-le")
        return struct.pack("<I", len(t)) + t
    head = b"\1\2\3"
    for n, name in enumerate(FILES):
        head += text("") + text(name) + text("") * 9 + bytes(20) + struct.pack("<i", n) + bytes(30)
    whole, rows, at = b"".join(FILES.values()), b"", 0
    raw = {"lzma2": lambda: b"\x10" + lzma.compress(whole, lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}]),
           "zlib": lambda: zlib.compress(whole), "none": lambda: whole}[packed]()
    form, check = ("<iiqqqq", hashlib.sha256) if row in (89, 90) else ("<iiIqqq", hashlib.sha256 if row > 80 else hashlib.sha1)
    for data in FILES.values():
        digest = check(installers._inno_calls(data) if calls else data).digest()
        one = struct.pack(form, 0, 0, 0, at, len(data), len(raw)) + (bytes(len(digest)) if spoil else digest)
        rows += one.ljust(row, b"\0")
        at += len(data)
    setup = b"Inno Setup Setup Data (6.1.0) (u)".ljust(64, b"\0") + block(head) + block(rows)
    exe = build_pe()
    files = b"zlb\x1a" + raw
    table = b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a" + struct.pack("<I", 1) + struct.pack("<6I", 0, 0, 0, 0, len(exe) + 44 + len(files), len(exe) + 44)
    return exe + table + struct.pack("<I", zlib.crc32(table)) + files + setup


class InnoTests(unittest.TestCase):
    WANT = [(n.replace("\\", "/"), b) for n, b in FILES.items()]

    def test_every_table_and_packing(self):
        for row in (90, 89, 87, 86, 75, 74):
            for packed in ("lzma2", "zlib", "none"):
                with self.subTest(row=row, packed=packed):
                    res = installers.inno(inno(row, packed))
                    self.assertEqual(res["members"], self.WANT, res["notes"])
                    self.assertIn("2 of 2 packed files opened, each with a fitting check value", res["about"])

    def test_changed_call_addresses_are_undone(self):
        res = installers.inno(inno(calls=True))
        self.assertEqual(res["members"][0], ("{app}/tool.exe", installers._inno_calls(FILES["{app}\\tool.exe"])))

    def test_a_wrong_check_value_is_not_passed_off_as_content(self):
        res = installers.inno(inno(spoil=True))
        self.assertEqual(res["members"], [])
        self.assertIn("check value does not fit", " ".join(res["notes"]))

    def test_damaged(self):
        data, rng = inno(), random.Random(5)
        for _ in range(80):
            bad = bytearray(data)
            for _ in range(3):
                bad[rng.randrange(len(build_pe()), len(bad))] = rng.randrange(256)
            installers.inno(bytes(bad))


if __name__ == "__main__":
    unittest.main()
