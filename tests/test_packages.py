"""re-23 (gap G4): packages around other files. tool.gzexe and mk-gzip.run: the data that gzexe and makeself 2.5.0 packed from our own 3-line program, with wrapper lines of our own (lab/make_wrapper_samples.py).
The PyInstaller package is built here; the real ones are compared in lab/oracle_packages.py."""
import marshal
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from builders import build_pe  # noqa: E402

from forensicsre.engines.binary import packages, pe  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "packages"


def package(entries, version=312):
    body, toc = b"", b""
    for name, kind, flag, blob in entries:
        packed = zlib.compress(blob) if flag else blob
        raw = name.encode() + b"\0"
        raw += bytes(-(18 + len(raw)) % 16)
        toc += struct.pack("!IIIIBc", 18 + len(raw), len(body), len(packed), len(blob), flag, kind) + raw
        body += packed
    size = len(body) + len(toc) + 88
    return body + toc + struct.pack("!8sIIII64s", packages.PYI_MAGIC, size, len(body), len(toc), version, b"python312.dll")


def library(names):
    toc = marshal.dumps([(n, (0, 17, 5)) for n in names])
    return b"PYZ\0" + b"\x2b\x0e\r\n" + struct.pack("!I", 17) + bytes(5) + toc


ENTRIES = [("pyi_boot", b"s", 1, b"boot code"), ("hello", b"s", 1, b"main code"), ("PYZ.pyz", b"z", 0, library(["json", "helper23"])),
           ("tool.exe", b"b", 1, build_pe())]


class PackageTests(unittest.TestCase):
    def read(self, data):
        return packages.read(data, pe.parse(data))

    def test_pyinstaller(self):
        res = self.read(build_pe() + package(ENTRIES))
        self.assertEqual((res["kind"], res["opened"], res["about"], res["library"]), ("PyInstaller", True, "Python 3.12", "python312.dll"))
        self.assertEqual([m[0] for m in res["members"]], ["pyi_boot", "hello", "PYZ.pyz", "tool.exe"])
        self.assertEqual(dict(res["members"])["tool.exe"], build_pe())
        self.assertEqual(res["modules"], ["json", "helper23"])
        self.assertIn("Scripts it starts: hello.", packages.finding(res)["detail"])

    def test_damaged_pyinstaller(self):
        whole = build_pe() + package(ENTRIES)
        start = len(build_pe())
        for n in range(start, len(whole), 7):
            broken = bytearray(whole)
            broken[n] ^= 0xFF
            self.read(bytes(broken))                                      # must not raise
        self.assertIsNone(self.read(whole[:-100]))

    def test_table_of_contents_is_not_run(self):
        code = marshal.dumps([compile("1", "x", "exec")])
        blob = b"PYZ\0" + bytes(4) + struct.pack("!I", 12) + code
        self.assertEqual(packages._modules(blob), [])
        self.assertEqual(packages._modules(b"PYZ\0" + bytes(4) + struct.pack("!I", 12) + b"[\xff\xff\xff\x7f"), [])

    def test_gzexe_and_makeself(self):
        a, b = (packages.read((DATA / n).read_bytes(), None) for n in ("tool.gzexe", "mk-gzip.run"))
        self.assertEqual([(r["kind"], r["opened"]) for r in (a, b)], [("gzexe", True), ("makeself", True)])
        program = zlib.decompressobj(31).decompress(a["members"][0][1])
        self.assertEqual((program[:4], len(program)), (b"\x7fELF", 14328))
        self.assertIn(program, zlib.decompressobj(31).decompress(b["members"][0][1]))

    def test_ordinary_files(self):
        self.assertIsNone(self.read(build_pe()))
        self.assertIsNone(self.read(build_pe() + b"This program mentions NullsoftInst and Makeself." * 20))
        self.assertIsNone(packages.read(b"#!/bin/sh\necho gzip -cd\n", None))

    def test_signs_only(self):
        data = build_pe()
        data += bytes(-len(data) % 512) + struct.pack("<I", 0) + b"\xef\xbe\xad\xdeNullsoftInst" + bytes(600)
        found = packages.finding(self.read(data))
        self.assertEqual((found["title"], found["severity"]), ("A NSIS package: recognised, not opened", "info"))

    def test_autoit(self):
        raw = (DATA / "hello.a3x").read_bytes()                              # our own hello.au3, compiled with Aut2Exe 3.3.18.0 (re-38)
        res = packages.read(raw, None)
        self.assertEqual((res["kind"], res["opened"]), ("AutoIt", True))                  # on the list of our own files
        shown = packages.finding(res)
        self.assertEqual(shown["title"], "An AutoIt package: opened, 1 entry")
        self.assertNotIn("belong to AutoIt itself", shown["detail"])
        program = build_pe() + raw
        self.assertIn("belong to AutoIt itself", packages.finding(self.read(program))["detail"])
        self.assertIsNone(packages.read(raw[1:], None))

    def test_in_a_case(self):
        with tempfile.TemporaryDirectory() as box:
            case = cases.new_case(Path(box))
            for name, data in (("app.exe", build_pe() + package(ENTRIES)), ("tool.run", (DATA / "mk-gzip.run").read_bytes())):
                cases.analyze(case, cases.add_evidence(case, name, data)["id"])
            found = [(f.title, f.detail) for f in case.findings.all()]
        titles = [t for t, _ in found]
        self.assertIn("A PyInstaller package: opened, 4 entries", titles)
        self.assertIn("A makeself package: opened, 1 entry", titles)
        inside = [d for t, d in found if t.startswith("Files inside")]
        self.assertTrue(any("tool.exe" in d for d in inside), titles)
        self.assertTrue(any("./tool: " in d for d in inside), inside)


if __name__ == "__main__":
    unittest.main()
