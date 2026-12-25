"""Libraries built into Go and Rust programs (reva-final-11, gap G58). The programs here are small made files; real ones: lab/oracle_goparts.py."""
import json
import struct
import sys
import tempfile
import unittest
import zipfile
import zlib
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import cases  # noqa: E402

from forensicsre import vulncheck  # noqa: E402
from forensicsre.engines.scan import cvedata, insideparts, secondlists  # noqa: E402

MARK = bytes(range(16))
LIST = "path\texample.com/tool\nmod\texample.com/tool\t(devel)\t\ndep\texample.com/lib\tv1.2.0\th1:x=\ndep\texample.com/old\tv0.1.0\n=>\texample.com/fork\tv0.9.0\th1:y=\nbuild\tCGO_ENABLED=0\n"
RUST = {"packages": [{"name": "tool", "version": "0.1.0", "source": "local", "root": True}, {"name": "smallvec", "version": "1.6.0", "source": "crates.io"},
                     {"name": "cc", "version": "1.0.0", "source": "crates.io", "kind": "build"}]}


def elf(body: bytes, section: bytes = b"") -> bytes:
    """One loaded part at 0x400000, and one section .dep-v0 when it is given."""
    at = 0x1000
    data = bytearray(at) + body
    names, spot = b"\0.shstrtab\0.dep-v0\0", 0
    if section:
        s = len(data)
        data += section
        n = len(data)
        data += names
        data += bytes(-len(data) % 8)
        spot = len(data)
        data += bytes(64) + struct.pack("<IIQQQQIIQQ", 11, 1, 0, 0, s, len(section), 0, 0, 1, 0) + struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, n, len(names), 0, 0, 1, 0)
    data[:64] = b"\x7fELF\2\1\1".ljust(16, b"\0") + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x401000, 64, spot, 0, 64, 56, 1, 64, 3 if spot else 0, 2 if spot else 0)
    data[64:120] = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, len(data), len(data), 0x1000)
    return bytes(data)


def varint(n):
    out = b""
    while n > 127:
        out, n = out + bytes([n & 127 | 128]), n >> 7
    return out + bytes([n])


def go_new(version="go1.20.1", text=LIST):
    text = MARK + text.encode() + MARK
    return elf(b"\xff Go buildinf:\x08\x02".ljust(32, b"\0") + varint(len(version)) + version.encode() + varint(len(text)) + text)


def go_old(version=b"go1.17.13"):
    text, base = MARK + LIST.encode() + MARK, 0x401000
    head = b"\xff Go buildinf:\x08\x00" + struct.pack("<QQ", base + 32, base + 48)
    return elf(head + struct.pack("<QQQQ", base + 64, len(version), base + 64 + len(version), len(text)) + version + text)


def osv(path, kind, *rows):
    with zipfile.ZipFile(path, "w") as box:
        for i, (name, fixed, extra) in enumerate(rows):
            affected = [{"package": {"ecosystem": kind, "name": name}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}, *extra]
            box.writestr(f"{i}.json", json.dumps({"id": f"{kind.upper()}-{i}", "modified": "2026-12-01T", "aliases": [f"CVE-2026-{i}"], "summary": f"trouble in {name}", "affected": affected}))
    return path


class ReadTests(unittest.TestCase):
    def test_both_forms_of_go(self):
        want = [{"name": "example.com/lib", "version": "v1.2.0"}, {"name": "example.com/fork", "version": "v0.9.0", "instead_of": "example.com/old v0.1.0"}]
        for data, version in ((go_new(), "go1.20.1"), (go_old(), "go1.17.13")):
            got = insideparts.go(data)
            self.assertEqual((got["go"], got["modules"], got["main"]["name"]), (version, want, "example.com/tool"))
        self.assertIsNone(insideparts.go(elf(b"nothing")))
        self.assertIsNone(insideparts.go(elf(b"\xff Go buildinf:\x08\x02")))
        self.assertIsNone(insideparts.go(elf(b"\xff Go buildinf:\x08\x00" + b"\xff" * 16)))

    def test_rust(self):
        got = insideparts.rust(elf(b"x" * 64, zlib.compress(json.dumps(RUST).encode())))
        self.assertEqual([(p["name"], p["version"], p["kind"]) for p in got], [("tool", "0.1.0", "runtime"), ("smallvec", "1.6.0", "runtime"), ("cc", "1.0.0", "build")])
        self.assertIsNone(insideparts.rust(elf(b"x" * 64, b"broken")))
        self.assertIsNone(insideparts.rust(elf(b"x" * 64)))

    def test_version_of_the_own_library(self):
        self.assertEqual([insideparts.standard(v) for v in ("go1.24.4", "go1.21rc2", "go1.20", "go1.26.1 X:nodwarf5", "devel +abc")], ["1.24.4", "1.21.0-rc.2", "1.20.0", "1.26.1", ""])

    def test_one_weakness_under_two_numbers(self):
        rows = [{"id": "GHSA-1", "aliases": ["CVE-1", "GO-1"]}, {"id": "GO-1", "aliases": ["CVE-1"]}, {"id": "GO-2", "aliases": []}]
        self.assertEqual([r["id"] for r in insideparts.once(rows)], ["GO-1", "GO-2"])


class WhichLanguages(unittest.TestCase):
    def test_a_file_of_several_languages(self):
        entry = lambda *kinds: {"modified": "2026-12-01T00:00:00Z", "affected": [{"package": {"ecosystem": k, "name": "x"}} for k in kinds]}  # noqa: E731
        for entries, want in (([entry("Go"), entry("Go", "PyPI"), entry("Go")], ["Go"]), ([entry("Go"), entry("npm"), entry("PyPI")], ["Go", "PyPI", "npm"]), ([entry("Go"), entry("Go"), entry("Go", "npm"), entry("PyPI")], ["Go", "PyPI"])):
            with tempfile.TemporaryDirectory() as box:
                box = Path(box)
                with zipfile.ZipFile(box / "all.zip", "w") as z:
                    for i, e in enumerate(entries):
                        z.writestr(f"{i}.json", json.dumps({"id": f"X-{i}", **e}))
                cvedata.build([], box / "index.db", osv=[box / "all.zip"])
                with closing(cvedata.Index(box / "index.db")) as x:
                    self.assertEqual([k for k in ("Go", "PyPI", "crates.io", "npm") if secondlists.has_kind(x.db, k)], want)


class WholeTests(unittest.TestCase):
    def test_a_system(self):
        with tempfile.TemporaryDirectory() as box:
            box = Path(box)
            (box / "sys/usr/bin").mkdir(parents=True)
            (box / "sys/usr/bin/gotool").write_bytes(go_new().ljust(8192, b"\0"))
            (box / "sys/usr/bin/rusttool").write_bytes(elf(b"x" * 64, zlib.compress(json.dumps(RUST).encode())).ljust(8192, b"\0"))
            (box / "sys/usr/bin/script").write_bytes(b"#!/bin/sh\n" * 1000)
            stray = [{"package": {"ecosystem": "PyPI", "name": "old"}, "versions": ["3"]}]
            lists = [osv(box / "go.zip", "Go", ("example.com/lib", "1.3.0", stray), ("example.com/fork", "0.5.0", []), ("stdlib", "1.20.2", []), ("example.com/old", "9.0.0", [])), osv(box / "rust.zip", "crates.io", ("smallvec", "1.6.1", []), ("cc", "2.0.0", []))]
            cvedata.build([], box / "index.db", osv=lists)
            with closing(cvedata.Index(box / "index.db")) as x:
                self.assertEqual([secondlists.has_kind(x.db, k) for k in ("Go", "crates.io", "PyPI", "npm")], [True, True, False, False])
            (box / "sys/usr/lib/python3/dist-packages/old-3.dist-info").mkdir(parents=True)
            (box / "sys/usr/lib/python3/dist-packages/old-3.dist-info/METADATA").write_text("Metadata-Version: 2.1\nName: old\nVersion: 3\n", encoding="utf-8")
            case = cases.new_case(box / "c", "GO")
            vulncheck.packages(case, ROOT, str(box / "sys"), None, str(box / "index.db"))
            found = {f.title: f for f in case.findings.all()}
            self.assertEqual(sorted(found), ["Go packages: 2 of 3 are named in OSV's list (possible, based on the version)", "Python packages: 1 found, not compared",
                                             "Rust packages: 1 of 1 are named in OSV's list (possible, based on the version)"])
            go = found["Go packages: 2 of 3 are named in OSV's list (possible, based on the version)"]
            self.assertIn("example.com/lib v1.2.0 (/usr/bin/gotool)", go.detail)
            self.assertIn("stdlib 1.20.1", go.detail)
            self.assertNotIn("example.com/old v", go.detail)
            self.assertTrue(any("uses the weak part" in n for n in go.not_checked))


if __name__ == "__main__":
    unittest.main()
