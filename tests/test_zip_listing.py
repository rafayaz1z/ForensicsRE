"""Gap G8 (part): ZIP archives are listed (names, sizes, method, encryption) from the central directory, without
extracting anything. The test files are made with Python's zipfile (tests only; the product reader is our own)."""
import io
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from forensicsre.engines.binary import ziplist


def make(entries, comment=b"", prefix=b"", **kw):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, **kw) as z:
        for name, data in entries:
            z.writestr(name, data)
        z.comment = comment
    return prefix + buf.getvalue()


class ListingTests(unittest.TestCase):
    def test_names_and_sizes(self):
        r = ziplist.read(make([("a.txt", b"hello" * 100), ("dir/b.bin", bytes(range(256)))]))
        self.assertTrue(r["ok"])
        self.assertEqual([e["name"] for e in r["entries"]], ["a.txt", "dir/b.bin"])
        self.assertEqual([e["size"] for e in r["entries"]], [500, 256])
        self.assertEqual(r["entries"][0]["method"], "deflate")
        self.assertLess(r["entries"][0]["compressed_size"], 500)
        self.assertEqual(r["entries"][1]["crc32"], f"{zipfile.crc32(bytes(range(256))):08x}")

    def test_utf8_name_and_comment(self):
        r = ziplist.read(make([("résumé.txt", b"x")], comment=b"note"))
        self.assertEqual(r["entries"][0]["name"], "résumé.txt")
        self.assertEqual(r["comment"], "note")

    def test_programs_scripts_and_double_extension(self):
        r = ziplist.read(make([("invoice.pdf.exe", b"MZ"), ("run.ps1", b"x"), ("readme.txt", b"x")]))
        kinds = {e["name"]: e["flags"] for e in r["entries"]}
        self.assertIn("program_or_script", kinds["invoice.pdf.exe"])
        self.assertIn("double_extension", kinds["invoice.pdf.exe"])
        self.assertIn("program_or_script", kinds["run.ps1"])
        self.assertEqual(kinds["readme.txt"], [])

    def test_path_escape(self):
        r = ziplist.read(make([("../../evil.txt", b"x"), ("/abs.txt", b"x"), ("C:/x.txt", b"x")]))
        self.assertTrue(all("path_escape" in e["flags"] for e in r["entries"]))

    def test_encrypted_flag(self):
        data = bytearray(make([("secret.txt", b"x")]))
        cd = data.rfind(b"PK\x01\x02")
        data[cd + 8] |= 1                    # general purpose flag bit 0 = encrypted
        lh = data.find(b"PK\x03\x04")
        data[lh + 6] |= 1
        r = ziplist.read(bytes(data))
        self.assertTrue(r["entries"][0]["encrypted"])
        self.assertEqual(r["encrypted"], 1)

    def test_data_before_the_archive(self):
        r = ziplist.read(make([("a.txt", b"x")], prefix=b"\0" * 1000))
        self.assertTrue(r["ok"])
        self.assertEqual(r["prefix"], 1000)
        self.assertEqual(r["entries"][0]["name"], "a.txt")

    def test_zip64(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", allowZip64=True) as z:
            with z.open("big.txt", "w", force_zip64=True) as f:
                f.write(b"x" * 10)
        r = ziplist.read(buf.getvalue())
        self.assertTrue(r["ok"])
        self.assertEqual((r["entries"][0]["name"], r["entries"][0]["size"]), ("big.txt", 10))

    def test_damaged_and_not_zip(self):
        self.assertFalse(ziplist.read(b"PK\x03\x04" + b"\0" * 40)["ok"])
        self.assertFalse(ziplist.read(b"hello")["ok"])
        data = make([("a.txt", b"x")])
        cut = data[:data.rfind(b"PK\x01\x02") + 10] + data[data.rfind(b"PK\x05\x06"):]
        r = ziplist.read(cut)
        self.assertFalse(r["ok"])
        self.assertTrue(r["error"].startswith("could not parse"))

    def test_entry_cap(self):
        with unittest.mock.patch.object(ziplist, "MAX_ENTRIES", 3):
            r = ziplist.read(make([(f"f{i}.txt", b"x") for i in range(5)]))
        self.assertEqual(len(r["entries"]), 3)
        self.assertTrue(any("capped" in w for w in r["warnings"]))

    def test_looks_like_zip(self):
        self.assertTrue(ziplist.looks_like_zip(make([("a", b"x")])))
        self.assertFalse(ziplist.looks_like_zip(b"MZ\x90\x00"))


class FindingTests(unittest.TestCase):
    def test_low_when_a_program_is_inside(self):
        f = ziplist.finding(ziplist.read(make([("setup.exe", b"MZ"), ("a.txt", b"x")])))
        self.assertEqual(f["severity"], "low")
        self.assertIn("2 entries", f["title"])
        self.assertIn("1 program or script", f["title"])
        self.assertIn("setup.exe", f["detail"])
        self.assertTrue(any("not extracted" in n for n in f["not_checked"]))

    def test_info_for_plain_archive(self):
        f = ziplist.finding(ziplist.read(make([("a.txt", b"x")])))
        self.assertEqual(f["severity"], "info")
        self.assertEqual(f["title"], "ZIP archive: 1 entry")

    def test_no_verdict_words(self):
        f = ziplist.finding(ziplist.read(make([("a.exe", b"x")])))
        text = (f["title"] + f["detail"]).lower()
        for w in ("safe", "clean", "malicious", "proof"):
            self.assertNotIn(w, text)


class AddonTests(unittest.TestCase):
    def test_zip_evidence_gets_a_listing_finding(self):
        from tests import cases
        with tempfile.TemporaryDirectory() as tmp:
            case = cases.new_case(Path(tmp))
            ev = cases.add_evidence(case, "parcel.zip", make([("invoice.pdf.exe", b"MZ"), ("note.txt", b"x")]))
            cases.analyze(case, ev["id"])
            titles = [f.title for f in case.findings.all()]
        self.assertTrue(any(t.startswith("ZIP archive: 2 entries") for t in titles), titles)


import unittest.mock  # noqa: E402

if __name__ == "__main__":
    unittest.main()
