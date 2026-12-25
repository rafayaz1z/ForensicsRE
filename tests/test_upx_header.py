"""Piece 4 (first step, gap G4): the UPX pack header ("UPX!" + version, format, method, level, sizes, filter, checksum)
is found and read. Nothing is unpacked yet. Hand-built headers here; real packed files are compared with upx itself in
the VM (lab/oracle_upx.py)."""
import struct
import unittest

from forensicsre.engines.binary import upx


def header(version=13, fmt=36, method=8, level=8, u_len=267908, c_len=93084, u_file=265785, flt=0x49, cto=5,
           big=False, bad_sum=False):
    body = bytes([version, fmt, method, level]) + struct.pack(">IIIII" if big else "<IIIII", 0x11, 0x22, u_len, c_len,
                                                                 u_file) + bytes([flt, cto, 0])
    check = sum(body) % 251
    return b"UPX!" + body + bytes([(check + 1) % 251 if bad_sum else check])


class HeaderTests(unittest.TestCase):
    def test_pe64_nrv2e(self):
        r = upx.find(b"\0" * 517 + header() + b"\0" * 100)
        self.assertEqual((r["offset"], r["version"], r["format"], r["method"], r["level"]),
                         (517, 13, "win64/pe", "NRV2E", 8))
        self.assertEqual((r["original_size"], r["unpacked_size"], r["packed_size"]), (265785, 267908, 93084))
        self.assertEqual((r["filter"], r["filter_cto"]), (0x49, 5))

    def test_names(self):
        self.assertEqual(upx.find(header(fmt=9, method=14))["format"], "win32/pe")
        self.assertEqual(upx.find(header(fmt=9, method=14))["method"], "LZMA")
        self.assertEqual(upx.find(header(fmt=12, method=2))["format"], "linux/i386")
        self.assertEqual(upx.find(header(fmt=22, method=5))["method"], "NRV2D")
        self.assertEqual(upx.find(header(fmt=22))["format"], "linux/amd64")

    def test_unknown_numbers_are_shown_as_numbers(self):
        r = upx.find(header(fmt=40, method=99))
        self.assertEqual((r["format"], r["method"]), ("format 40", "method 99"))

    def test_bad_checksum_and_old_versions_are_not_taken(self):
        self.assertIsNone(upx.find(header(bad_sum=True)))
        self.assertIsNone(upx.find(header(version=0, fmt=0, method=0, level=0)))

    def test_last_valid_header_wins_over_a_chance_hit(self):
        chance = b"UPX!" + bytes(27) + b"\0"     # all zero: checksum 0 matches, version 0 is not taken
        r = upx.find(chance + b"\0" * 10 + header(fmt=22))
        self.assertEqual(r["format"], "linux/amd64")

    def test_big_endian_format(self):
        r = upx.find(header(fmt=132, big=True))
        self.assertEqual(r["original_size"], 265785)

    def test_no_header(self):
        self.assertIsNone(upx.find(b"MZ" + b"\0" * 400))

    def test_finding(self):
        f = upx.finding(upx.find(header()))
        self.assertEqual(f["severity"], "info")
        self.assertIn("UPX", f["title"])
        self.assertIn("265785", f["detail"])
        self.assertTrue(any("not unpacked" in n for n in f["not_checked"]))


class GroupedSectionFindingsTests(unittest.TestCase):
    """Item i (2026-12-19): the section signs of one UPX-packed file are one finding, not seven."""
    UPX = [{"name": "UPX0", "data": b"\0" * 0x200, "chars": 0xE0000080},
           {"name": "UPX1", "data": header() + b"\x90" * 0x1E0, "chars": 0xE0000040}]

    def findings(self, data):
        import tempfile
        from pathlib import Path
        from tests import cases
        with tempfile.TemporaryDirectory() as tmp:
            case = cases.new_case(Path(tmp))
            ev = cases.add_evidence(case, "p.exe", data)
            result = cases.analyze(case, ev["id"])
            return case.findings.all(), result

    def test_one_finding_holds_every_sign(self):
        from forensicsre.engines.binary import pe
        from tests.builders import build_pe
        data = build_pe(sections=self.UPX)
        signs = [a for a in pe.parse(data)["anomalies"] if a["severity"] in ("medium", "high")]
        packing = [a for a in signs if a["id"] in upx.SECTION_SIGNS]
        self.assertGreaterEqual(len(packing), 4)
        found, result = self.findings(data)
        grouped = [f for f in found if "upx-sections" in f.tags]
        self.assertEqual([f.title for f in grouped], [f"UPX-packed file: {len(packing)} packing signs in its sections"])
        for a in packing:
            self.assertIn(a["text"], grouped[0].detail)
            self.assertIn(a["id"], grouped[0].tags)
            self.assertNotIn(a["text"], [f.title for f in found])
        self.assertEqual((grouped[0].severity, grouped[0].confidence), ("medium", "medium"))
        self.assertIn("not proof", grouped[0].detail)
        self.assertTrue(grouped[0].not_checked)
        for a in signs:                                     # every other sign keeps its own finding
            if a not in packing:
                self.assertIn(a["text"], [f.title for f in found])
        self.assertEqual(result["attention"], "medium")

    def test_other_files_keep_separate_findings(self):
        from tests.builders import build_pe
        sections = [{"name": ".aaa", "data": b"\x90" * 0x200, "chars": 0xE0000020},
                    {"name": ".bbb", "data": b"\x90" * 0x200, "chars": 0xE0000020}]
        for data in (build_pe(sections=sections), build_pe(sections=sections) + header()):     # no UPX; header, no UPX section
            found, _ = self.findings(data)
            self.assertEqual([f for f in found if "upx-sections" in f.tags], [])
            self.assertEqual(len([f for f in found if "writable_executable_section" in f.tags]), 2)

    def test_one_sign_is_not_grouped(self):
        self.assertIsNone(upx.group([{"id": "packer_section_name", "severity": "medium",
                                      "text": "Section 'UPX0' is a name used by the UPX packer."}]))


class AddonTests(unittest.TestCase):
    def test_packed_program_gets_one_info_finding(self):
        import tempfile
        from pathlib import Path
        from tests import cases
        from tests.builders import build_pe
        data = build_pe(sections=[{"name": "UPX0", "data": b"\0" * 0x200, "chars": 0xE0000080},
                                  {"name": "UPX1", "data": header() + b"\x90" * 0x1E0, "chars": 0xE0000040}])
        with tempfile.TemporaryDirectory() as tmp:
            case = cases.new_case(Path(tmp))
            ev = cases.add_evidence(case, "p.exe", data)
            cases.analyze(case, ev["id"])
            titles = [f.title for f in case.findings.all()]
        self.assertIn("UPX packing header read: win64/pe, method NRV2E", titles)

    def test_copied_header_gives_the_same_finding_and_the_text_says_so(self):
        """An ordinary, unpacked program with a valid UPX header copied into it: reported too, so the text must not
        claim that a fake header is noticed."""
        import tempfile
        from pathlib import Path
        from tests import cases
        from tests.builders import build_pe
        with tempfile.TemporaryDirectory() as tmp:
            case = cases.new_case(Path(tmp))
            ev = cases.add_evidence(case, "p.exe", build_pe() + header())
            cases.analyze(case, ev["id"])
            hits = [f for f in case.findings.all() if "upx" in f.tags]
        self.assertEqual([f.title for f in hits], ["UPX packing header read: win64/pe, method NRV2E"])
        text = "\n".join(hits[0].not_checked)
        for part in ("label only", "a copied or fake UPX header in another program would be reported the same way",
                     "the packed contents were not checked", "the program was not unpacked"):
            self.assertIn(part, text)
        self.assertNotIn("not recognized", text)

    def test_plain_program_has_none(self):
        import tempfile
        from pathlib import Path
        from tests import cases
        from tests.builders import build_pe
        with tempfile.TemporaryDirectory() as tmp:
            case = cases.new_case(Path(tmp))
            ev = cases.add_evidence(case, "p.exe", build_pe())
            cases.analyze(case, ev["id"])
            self.assertFalse([f for f in case.findings.all() if "upx" in f.tags])


if __name__ == "__main__":
    unittest.main()
