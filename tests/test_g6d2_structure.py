"""G6 checkpoint 6d-2, PE structure part: Q3 (entry point zero on .NET) and Q5 (overlay without the signature,
gap G19), each with the owner's safeguard.

Q3: a file counts as .NET only if its CLR header is valid (size 0x48, runtime 2.x, metadata inside the file
    starting with "BSJB"); a native PE with a fake CLR directory keeps the entry_point_zero note.
G21 (2026-12-12): the same validated-.NET test for tiny_import_table; (6e-1) the capability fact is_dotnet
    means a valid CLR header, has_clr_directory keeps the loose directory fact.
Q5: the signature is left out of the overlay measurement only if the certificate table is a valid signature
    structure (WIN_CERTIFICATE entries holding a DER PKCS#7 signedData, at most 7 zero bytes of padding);
    bytes in a fake or oversized table, and bytes after the table, are measured and noted. A signature above
    1 MiB gets a low note.
All files are hand-built bytes in memory; nothing is written or run.
"""
import random
import unittest
from pathlib import Path
from unittest import mock

from builders import build_pe, signature_blob
from forensicsre.engines.binary import capabilities, pe

IMPORTS = [("KERNEL32.dll", ["CreateFileW", "ReadFile", "WriteFile", "CloseHandle", "GetLastError"])]
DOTNET_IMPORTS = [("mscoree.dll", ["_CorExeMain"])]
NOISE = random.Random(3).randbytes(4096)          # high entropy, like a compressed payload
PLAIN = b"plain text payload " * 107              # 2,033 bytes of low entropy (like zlib1.dll's extra data)


def ids(res):
    return {a["id"] for a in res["anomalies"]}


def note(res, aid):
    return next(a for a in res["anomalies"] if a["id"] == aid)


class DotNetEntryPointTests(unittest.TestCase):
    def test_valid_dotnet_exe_with_entry_zero_has_no_note(self):
        res = pe.parse(build_pe(imports=DOTNET_IMPORTS, clr="valid", entry=0))
        self.assertTrue(res["clr"]["valid"], res["clr"])
        self.assertEqual(res["clr"]["runtime"], "2.5")
        self.assertNotIn("entry_point_zero", ids(res))
        self.assertIn(".NET", res["entry_point_note"])

    def test_native_exe_with_entry_zero_keeps_the_note(self):
        res = pe.parse(build_pe(imports=IMPORTS, entry=0))
        self.assertFalse(res["clr"]["present"])
        self.assertIn("entry_point_zero", ids(res))

    def test_native_exe_with_fake_clr_directory_keeps_the_note(self):
        res = pe.parse(build_pe(imports=IMPORTS, clr="fake", entry=0))
        self.assertTrue(res["clr"]["present"])
        self.assertFalse(res["clr"]["valid"])
        self.assertTrue(res["clr"]["problem"])
        self.assertIn("entry_point_zero", ids(res))

    def test_damaged_clr_headers_are_not_valid(self):
        good = build_pe(imports=DOTNET_IMPORTS, clr="valid", entry=0)
        res = pe.parse(good)
        hdr = next(s for s in res["sections"] if s["name"] == ".rdata")["raw_offset"]
        for label, offset, value in (("size field", 0, b"\x40\x00\x00\x00"), ("runtime 1.0", 4, b"\x01\x00"),
                                     ("metadata outside", 8, b"\x00\x00\x09\x00"), ("no BSJB", 0x48, b"XXXX")):
            with self.subTest(damage=label):
                bad = bytearray(good)
                bad[hdr + offset:hdr + offset + len(value)] = value
                res = pe.parse(bytes(bad))
                self.assertFalse(res["clr"]["valid"], res["clr"])
                self.assertIn("entry_point_zero", ids(res))

    def test_timed_out_parse_keeps_the_note(self):
        """If the CLR header could not be read, the note stays (the exemption could not be checked)."""
        res = pe.parse(build_pe(imports=DOTNET_IMPORTS, clr="valid", entry=0), time_limit=-1)
        self.assertIn("entry_point_zero", ids(res))
        self.assertIn("clr header", res["incomplete_steps"])

    def test_dll_still_has_no_note(self):
        res = pe.parse(build_pe(imports=IMPORTS, dll=True, entry=0))
        self.assertNotIn("entry_point_zero", ids(res))


TINY_IMPORTS = [("KERNEL32.dll", ["ExitProcess", "GetCommandLineW"])]


def _clr_step_fails(r, res):
    raise ValueError("forced failure in the test")


class DotNetTinyImportTableTests(unittest.TestCase):
    """G21 (owner decision 2026-12-12): only a VALID CLR header exempts a file from tiny_import_table."""

    def test_native_exe_with_fake_clr_directory_keeps_the_note(self):
        res = pe.parse(build_pe(imports=TINY_IMPORTS, clr="fake"))
        self.assertTrue(res["clr"]["present"])
        self.assertFalse(res["clr"]["valid"])
        self.assertIn("tiny_import_table", ids(res))
        self.assertTrue(any("tiny import table note kept" in w for w in res["warnings"]), res["warnings"])

    def test_native_exe_without_clr_keeps_the_note(self):
        self.assertIn("tiny_import_table", ids(pe.parse(build_pe(imports=TINY_IMPORTS))))

    def test_valid_dotnet_exe_has_no_note(self):
        res = pe.parse(build_pe(imports=DOTNET_IMPORTS, clr="valid"))
        self.assertTrue(res["clr"]["valid"])
        self.assertNotIn("tiny_import_table", ids(res))

    def test_damaged_clr_headers_keep_the_note(self):
        good = build_pe(imports=DOTNET_IMPORTS, clr="valid")
        hdr = next(s for s in pe.parse(good)["sections"] if s["name"] == ".rdata")["raw_offset"]
        for label, offset, value in (("size field", 0, b"\x40\x00\x00\x00"), ("runtime 1.0", 4, b"\x01\x00"),
                                     ("metadata outside", 8, b"\x00\x00\x09\x00"), ("no BSJB", 0x48, b"XXXX")):
            with self.subTest(damage=label):
                bad = bytearray(good)
                bad[hdr + offset:hdr + offset + len(value)] = value
                res = pe.parse(bytes(bad))
                self.assertFalse(res["clr"]["valid"], res["clr"])
                self.assertIn("tiny_import_table", ids(res))

    def test_clr_step_that_did_not_finish_keeps_the_note(self):
        """Imports read, CLR header not: the exemption cannot be checked, so the note stays (same as Q3)."""
        steps = tuple((lbl, _clr_step_fails if lbl == "clr header" else fn, needs) for lbl, fn, needs in pe._STEPS)
        with mock.patch.object(pe, "_STEPS", steps):
            res = pe.parse(build_pe(imports=DOTNET_IMPORTS, clr="valid"))
        self.assertEqual(res["incomplete_steps"].get("clr header"), "error")
        self.assertNotIn("imports", res["incomplete_steps"])
        self.assertIn("tiny_import_table", ids(res))

    def test_dll_still_has_no_note(self):
        self.assertNotIn("tiny_import_table", ids(pe.parse(build_pe(imports=TINY_IMPORTS, dll=True, clr="fake"))))


class DotNetFeatureTests(unittest.TestCase):
    """G21 (owner decision 2026-12-12, 6e-1): the capability fact is_dotnet means "valid CLR header";
    has_clr_directory keeps the loose fact "the .NET directory entry is filled in"."""

    def facts(self, data, **kw):
        f = capabilities.build_features(pe.parse(data, **kw))
        return f.get("is_dotnet"), f.get("has_clr_directory")

    def test_valid_dotnet(self):
        self.assertEqual(self.facts(build_pe(imports=DOTNET_IMPORTS, clr="valid")), (1, 1))

    def test_native_without_clr(self):
        self.assertEqual(self.facts(build_pe(imports=IMPORTS)), (0, 0))

    def test_native_with_fake_clr_directory(self):
        self.assertEqual(self.facts(build_pe(imports=IMPORTS, clr="fake")), (0, 1))

    def test_damaged_clr_header(self):
        good = build_pe(imports=DOTNET_IMPORTS, clr="valid")
        hdr = next(s for s in pe.parse(good)["sections"] if s["name"] == ".rdata")["raw_offset"]
        bad = bytearray(good)
        bad[hdr + 0x48:hdr + 0x4C] = b"XXXX"          # no BSJB
        self.assertEqual(self.facts(bytes(bad)), (0, 1))

    def test_clr_header_not_read(self):
        """Time-out: the header could not be checked, so it does not count as valid."""
        self.assertEqual(self.facts(build_pe(imports=DOTNET_IMPORTS, clr="valid"), time_limit=-1), (0, 1))

    def test_no_rule_uses_these_facts(self):
        """Why no result can change today: no rule in the installed or frozen packs names either fact.
        If a rule starts using one, this test fails and the change must get its own tests and guard check."""
        root = Path(__file__).resolve().parent.parent
        files = list((root / "packs" / "rule_packs").rglob("*.json")) + list((root / "lab").glob("rule_packs_*/**/*.json"))
        self.assertTrue(files)
        for f in files:
            text = f.read_text(encoding="utf-8")
            for name in ("is_dotnet", "has_clr_directory"):
                self.assertNotIn(name, text, f"{f} uses {name}")


class SignatureOverlayTests(unittest.TestCase):
    def test_valid_signature_alone_gives_no_overlay_note(self):
        res = pe.parse(build_pe(imports=IMPORTS, cert=signature_blob(padding=4)))
        self.assertTrue(res["certificate"]["structure_valid"], res["certificate"])
        self.assertIsNone(res["certificate"]["structure_problem"])
        self.assertTrue(res["overlay"]["certificate_excluded"])
        self.assertNotIn("overlay", ids(res))

    def test_g19_signature_not_counted_in_entropy(self):
        """zlib1.dll case: a little plain data plus a random-looking signature was a MEDIUM note before."""
        res = pe.parse(build_pe(imports=IMPORTS, overlay=b"", cert=None) + PLAIN)   # unsigned reference
        self.assertEqual(note(res, "overlay")["severity"], "low")
        data = build_pe(imports=IMPORTS, overlay=PLAIN, cert=signature_blob(body_size=10600))
        # the builder puts the signature first and the extra data after it; zlib1.dll has it the other way
        res = pe.parse(data)
        ov = res["overlay"]
        self.assertTrue(ov["certificate_excluded"])
        self.assertEqual(ov["size_without_certificate"], len(PLAIN))
        self.assertGreater(ov["entropy"], 7.2)                     # whole overlay, signature included
        self.assertLess(ov["entropy_without_certificate"], 5.0)
        self.assertEqual(note(res, "overlay")["severity"], "low")

    def test_payload_after_a_valid_signature_is_measured(self):
        res = pe.parse(build_pe(imports=IMPORTS, cert=signature_blob(), overlay=NOISE))
        ov = res["overlay"]
        self.assertEqual(ov["size_without_certificate"], len(NOISE))
        self.assertGreater(ov["entropy_without_certificate"], 7.2)
        self.assertEqual(note(res, "overlay")["severity"], "medium")
        self.assertIn(f"{len(NOISE)} bytes", note(res, "overlay")["text"])

    def test_fake_certificate_table_covering_a_payload_is_measured(self):
        res = pe.parse(build_pe(imports=IMPORTS, cert=NOISE))
        cert, ov = res["certificate"], res["overlay"]
        self.assertTrue(cert["present"])
        self.assertFalse(cert["structure_valid"])
        self.assertFalse(ov["certificate_excluded"])
        self.assertEqual(ov["size_without_certificate"], ov["size"])
        self.assertEqual(note(res, "overlay")["severity"], "medium")
        self.assertIn("not a valid signature", note(res, "overlay")["text"])

    def test_payload_hidden_inside_a_valid_looking_signature_entry(self):
        """Oversized table: a real-shaped signature followed by 4 KiB inside the same entry."""
        blob = signature_blob() + NOISE
        res = pe.parse(build_pe(imports=IMPORTS, cert=blob))
        self.assertFalse(res["certificate"]["structure_valid"])
        self.assertIn("after the signature", res["certificate"]["structure_problem"])
        self.assertEqual(note(res, "overlay")["severity"], "medium")

    def test_other_broken_tables(self):
        cases = {
            "zero bytes": b"\x00" * 24,
            "DER header only": b"\x30\x82" + b"\x00" * 30,
            "non-zero padding": signature_blob(padding=3, pad_byte=0x41),
            "8 bytes of padding": signature_blob(padding=8),
        }
        for label, blob in cases.items():
            with self.subTest(case=label):
                res = pe.parse(build_pe(imports=IMPORTS, cert=blob))
                self.assertFalse(res["certificate"]["structure_valid"])
                self.assertIn("overlay", ids(res))

    def test_unusually_large_signature_gets_a_low_note(self):
        res = pe.parse(build_pe(imports=IMPORTS, cert=signature_blob(body_size=(1 << 20) + 100)))
        self.assertTrue(res["certificate"]["structure_valid"])
        self.assertEqual(note(res, "certificate_large")["severity"], "low")
        self.assertNotIn("overlay", ids(res))
        res = pe.parse(build_pe(imports=IMPORTS, cert=signature_blob(body_size=900_000)))
        self.assertNotIn("certificate_large", ids(res))


if __name__ == "__main__":
    unittest.main()
