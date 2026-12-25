"""rx-07 (gaps G4, G8): encrypted ZIP, 7z and RAR with a given test password, Quantum cabinets, Inno Setup before 6 and its .bin files. Harmless content.
tests/data/locked: own archives (zip, 7z, rar) and, with "lib-" in front, test files of libarchive 3.8.11 (BSD licence)."""
import base64
import hashlib
import io
import lzma
import random
import shutil
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import quantum_builder  # noqa: E402
from builders import build_pe  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.engines.image import detect  # noqa: E402
from forensicsre.engines.binary import archives, cabinet, installers, locked, quantum, volumes  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "locked"
NOTE, BYTES = b"Meet at the old mill.\n", bytes(range(256)) * 3
LONG = "a-very-long-password-of-more-than-sixty-letters-1234567890-abcdef"
OWN = {"umlaut-old.zip": "p\u00e4ssw\u00f6rd", "umlaut-names.7z": "p\u00e4ssw\u00f6rd", "umlaut.rar": "p\u00e4ssw\u00f6rd", "long-aes.zip": LONG, "long-names.rar": LONG}
BAR, FOO = b'"data of bar.txt" \r\n', b'"data of foo.txt" \r\n'

BLOCK = "1gZpC8tH8CwqOo8sq7s8uTMBi9hYS3sBum9tUW46w2dCS+sCNkPWZlbKnnLMMAAA"     # from mixed.cab of cabextract 1.11 (GPL, a packed text of its tests)
BLOCK_WINDOW, BLOCK_SIZE, BLOCK_HASH = 18, 59, "bdcfdaf09e54d61f950b165b201d4ad5f5acfdecff1fc5641e382aa382c74b45"


def opened(data, *passwords):
    kind = detect.detect(data)
    res = archives.read(data, kind, None, locked.Secrets(list(passwords)) if passwords else None)
    return res, {e["name"]: (blob, why) for e, blob, why in archives.members(data, res, 1 << 24)} if res["ok"] else {}


class PasswordTests(unittest.TestCase):
    def test_own_archives(self):
        for name, password in OWN.items():
            with self.subTest(name):
                _res, got = opened((DATA / name).read_bytes(), "wrong", password)
                self.assertEqual({k: v[0] for k, v in got.items()}, {"note.txt": NOTE, "b.bin": BYTES})

    def test_archives_of_another_program(self):
        for name, want in (("zip_encryption_header.zip", {"bar.txt": BAR, "foo.txt": FOO}), ("zip_encryption_partially.zip", {"bar.txt": BAR, "foo.txt": FOO})):
            with self.subTest(name):
                self.assertEqual({k: v[0] for k, v in opened((DATA / f"lib-{name}").read_bytes(), "12345678")[1].items()}, want)
        for path in sorted(DATA.glob("lib-*")):
            with self.subTest(path.name):
                _res, got = opened(path.read_bytes(), "12345678", "password")
                self.assertTrue(got)
                self.assertEqual([k for k, v in got.items() if v[0] is None], [])

    def test_wrong_or_no_password_gives_no_content(self):
        for path in sorted(DATA.iterdir()):
            data = path.read_bytes()
            for given in ((), ("wrong",)):
                with self.subTest(path.name, given=given):
                    res, got = opened(data, *given)
                    unread = [v for v in got.values() if v[0] is None]
                    self.assertTrue(unread or not got or "partially" in path.name)
                    self.assertTrue(all("password" in v[1] or "encrypted" in v[1] for v in unread), unread)
                    if not res["ok"] and given:
                        self.assertIn("password", res["error"])

    def test_damaged(self):
        rng = random.Random(4)
        for path in sorted(DATA.iterdir()):
            data = path.read_bytes()
            want = {v[0] for v in opened(data, *OWN.values(), "12345678")[1].values()}
            for _ in range(1 if "rar4" in path.name else 3):
                bad = bytearray(data)
                for _ in range(2):
                    bad[rng.randrange(8, len(bad))] ^= 1 << rng.randrange(8)
                _res, got = opened(bytes(bad), OWN.get(path.name, "12345678"))
                for blob, _why in got.values():
                    self.assertTrue(blob is None or blob in want or len(blob) < 2000, path.name)

    def test_a_slow_computer_gets_a_reason_not_an_error(self):
        for path in sorted(DATA.iterdir()):
            with self.subTest(path.name), mock.patch.object(locked, "MAX_SECONDS", -1):
                res, got = opened(path.read_bytes(), "wrong", "12345678")
                for why in [w for b, w in got.values() if b is None] or ([] if res["ok"] else [res["error"]]):
                    self.assertRegex(why, "took more than|password|encrypted")

    def test_the_password_file(self):
        self.assertEqual(locked.read_passwords("\ufeffone\r\n\r\ntwo words\n"), ["one", "two words"])
        self.assertRaises(ValueError, locked.read_passwords, "a\nb\nc\nd\ne\nf\n")
        self.assertNotIn("falcon", repr(locked.Secrets(["falcon"])))


class CommandTests(unittest.TestCase):
    def test_the_password_is_never_written_down(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = cases.new_case(Path(tmp))
            shutil.copytree(cases.ROOT / "addons", Path(tmp) / "addons", ignore=shutil.ignore_patterns("__pycache__"))
            cases.add_evidence(case, "x.7z", (DATA / "umlaut-names.7z").read_bytes())
            secret = Path(tmp) / "given.7z"                              # the name only keeps it out of the search below
            secret.write_text("no\np\u00e4ssw\u00f6rd\n", encoding="utf-8")
            shown = io.StringIO()
            with mock.patch("sys.stdout", shown):
                self.assertEqual(cli.main(["--root", tmp, "analyze", "--case", "T3B", "--evidence", "E001", "--password-file", str(secret)]), 0)
            result = shown.getvalue()
            titles = [f.title for f in case.findings.all()]
            self.assertTrue(any("2 entries" in t or "2 files" in t for t in titles), titles)
            for path in Path(tmp).rglob("*"):
                if path.is_file() and path.suffix != ".7z":
                    raw = path.read_bytes()
                    for form in ("p\u00e4ssw\u00f6rd".encode(), "p\u00e4ssw\u00f6rd".encode("utf-16-le"), b"p\\u00e4ssw"):
                        self.assertNotIn(form, raw, path.name)
            self.assertNotIn("p\u00e4ssw", str(result))
            last = [e for e in case.custody.entries() if e["action"] == "analysis_finished"][-1]
            self.assertEqual(last["detail"]["passwords"], {"given": 2, "used": True})


class QuantumTests(unittest.TestCase):
    def test_round_trip(self):
        rng = random.Random(8)
        files = {"a.txt": b"one two three four " * 3000, "b.bin": rng.randbytes(3000), "c.txt": b"x", "d.bin": bytes(40000)}
        for window in (10, 15, 21):
            data = quantum_builder.cab(files, window)
            res = cabinet.read(data)
            self.assertEqual({e["name"]: blob for e, blob, _ in cabinet.members(data, res, 1 << 24)}, files)
            self.assertEqual({e["method"] for e in res["entries"]}, {"Quantum"})

    def test_a_block_of_another_program(self):
        raw = base64.b64decode(BLOCK)
        rows = quantum.Unpacker(BLOCK_WINDOW)
        rows.block(raw, BLOCK_SIZE)
        self.assertEqual(hashlib.sha256(rows.out).hexdigest(), BLOCK_HASH)

    def test_damaged(self):
        rng, raw = random.Random(2), base64.b64decode(BLOCK)
        for _ in range(200):
            bad = bytearray(raw)
            bad[rng.randrange(len(bad))] ^= 1 << rng.randrange(8)
            rows = quantum.Unpacker(BLOCK_WINDOW)
            try:
                rows.block(bytes(bad), BLOCK_SIZE)
                self.assertEqual(len(rows.out), BLOCK_SIZE)
            except ValueError as exc:
                self.assertIn("packed data are", str(exc))
        self.assertRaises(ValueError, quantum.Unpacker, 30)


FILES = {"{app}\\tool.exe": b"MZ" + b"\xe8\x10\0\0\0abc" * 50, "{app}\\read me.txt": b"hello\n" * 30}


def old_inno(version, row, kind, changed=None, pieces=0):
    """An installer of an old version: (program, its .bin files)."""
    def block(raw):
        raw = zlib.compress(raw)
        body = b"".join(struct.pack("<I", zlib.crc32(raw[i:i + 4096])) + raw[i:i + 4096] for i in range(0, len(raw), 4096))
        front = struct.pack("<II", len(raw), 999) if version < 409 else struct.pack("<IB", len(body), 1)
        return struct.pack("<I", zlib.crc32(front)) + front + body

    def text(t):
        return struct.pack("<I", len(t)) + t
    whole = b"".join(FILES.values())
    raw, rows, at = zlib.compress(whole), b"", 0
    chunk = b"zlb\x1a" + raw
    cut = [chunk[i * len(chunk) // pieces:(i + 1) * len(chunk) // pieces] for i in range(pieces)] if pieces else []
    head = b"\1\2\3"
    for n, (name, data) in enumerate(FILES.items()):
        head += text(b"") + text(name.encode()) + text(b"") * (4 if version < 400 else 7) + bytes(20) + struct.pack("<i", n) + bytes(30)
        check = {"adler": lambda d: struct.pack("<I", zlib.adler32(d)), "crc": lambda d: struct.pack("<I", zlib.crc32(d)), "md5": lambda d: hashlib.md5(d).digest()}[kind](
            changed(data) if changed else data)
        last = max(pieces - 1, 0)
        start = 12 if pieces else 0
        if row < 43:
            rows += (struct.pack("<5I", 1, last + 1, start, len(data), len(raw)) + check).ljust(row, b"\0")
        else:
            rows += (struct.pack("<iiIqqq", 0, last, start, at, len(data), len(raw)) + check).ljust(row, b"\0")
        at += len(data)
    exe = bytearray(build_pe())
    files = b"" if pieces else chunk
    setup = f"Inno Setup Setup Data ({version // 100}.{version // 10 % 10}.{version % 10})".encode().ljust(64, b"\0") + block(head) + block(rows)
    place = len(exe)
    exe[0x30:0x3C] = b"Inno" + struct.pack("<II", place, place ^ 0xFFFFFFFF)
    mark, fields = (b"02\x87eVx", 8) if version < 400 else (b"05\x87eVx", 7) if version < 410 else (b"07\x87eVx", 6)
    size = 12 + 4 * fields + (4 if mark[:2] == b"07" else 0)
    table = b"rDlPtS" + mark + struct.pack(f"<{fields}I", *[0] * (fields - 2), place + size + len(files), 0 if pieces else place + size)
    table += struct.pack("<I", zlib.crc32(table)) if len(table) < size else b""
    return bytes(exe) + table + files + setup, {i: b"idska32\x1a" + struct.pack("<I", 0) + c for i, c in enumerate(cut)}


class OldInnoTests(unittest.TestCase):
    WANT = [(n.replace("\\", "/"), b) for n, b in FILES.items()]

    def test_versions(self):
        for version, row, kind in ((405, 57, "crc"), (421, 69, "md5"), (533, 70, "md5")):
            with self.subTest(version):
                res = installers.inno(old_inno(version, row, kind)[0])
                self.assertEqual(res["members"], self.WANT, res["notes"])

    def test_older_change_of_call_addresses(self):
        for way in (installers._inno_older, lambda b: installers._inno_calls(b, False)):
            res = installers.inno(old_inno(421, 69, "md5", way)[0])
            self.assertEqual(res["members"][0][1], way(self.WANT[0][1]))

    def test_bin_files(self):
        program, bins = old_inno(533, 70, "md5", pieces=3)
        self.assertEqual(installers.inno(program, bins)["members"], self.WANT)
        for given in ({}, {0: bins[0], 2: bins[2]}):
            res = installers.inno(program, given)
            self.assertEqual(res["members"], [])
            self.assertIn(".bin files", " ".join(res["notes"]))

    def test_names_of_bin_files(self):
        self.assertEqual(volumes.slices("Setup.exe", ["setup-1.bin", "setup-3.bin", "other-1.bin", "setup-x.bin"]), {0: "setup-1.bin", 2: "setup-3.bin"})
        self.assertEqual(volumes.slices("a.exe", ["a-1a.bin", "a-1b.bin", "a-2a.bin"]), {0: "a-1a.bin", 1: "a-1b.bin", 2: "a-2a.bin"})

    def test_analyze_with_bin_files_of_the_case(self):
        program, bins = old_inno(533, 70, "md5", pieces=2)
        with tempfile.TemporaryDirectory() as tmp:
            case = cases.new_case(Path(tmp))
            cases.add_evidence(case, "setup.exe", program)
            cases.analyze(case, "E001")
            self.assertTrue(any(".bin files" in f.detail for f in case.findings.all()))
            for i, blob in bins.items():
                cases.add_evidence(case, f"setup-{i + 1}.bin", blob)
            cases.analyze(case, "E001")
            self.assertTrue(any("read together with 2 .bin files" in f.detail for f in case.findings.all()))

    def test_damaged(self):
        data, rng = old_inno(405, 57, "crc")[0], random.Random(5)
        for _ in range(150):
            bad = bytearray(data)
            for _ in range(3):
                bad[rng.randrange(0x30, len(bad))] = rng.randrange(256)
            res = installers.inno(bytes(bad))
            self.assertTrue(not res or all(blob in FILES.values() for _name, blob in res["members"]))


if __name__ == "__main__":
    unittest.main()
