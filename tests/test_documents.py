"""re-09 (gap G8): Office macros, PDF and scripts. The files are harmless texts; nothing is run."""
import base64
import io
import random
import struct
import sys
import tempfile
import time
import unittest
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import document_builders as make  # noqa: E402
from builders import build_pe  # noqa: E402
from forensicsre.engines.document import examine, ole, pdf, vba  # noqa: E402

OPENER = 'Sub Document_Open()\r\n  Dim x\r\n  Set x = CreateObject("WScript.Shell")\r\n  x.Run "calc.exe"\r\nEnd Sub\r\n' + "'" + "=" * 300 + "\r\n"
PLAIN = "Function Twice(a)\r\n  ' Shell is only a word in this comment\r\n  Twice = a * 2\r\nEnd Function\r\n"
WORD = make.ole({"WordDocument": b"text", **make.project({"ThisDocument": OPENER, "Helper": PLAIN}, "Macros/")})


def ids(res):
    return {s["id"] for s in res["signs"]}


class VbaTests(unittest.TestCase):
    def test_example_of_the_published_format(self):
        # MS-OVBA 3.2.2 (normal) and 3.2.3 (maximum compression)
        packed = bytes.fromhex("01 2F B0 00 23 61 61 61 62 63 64 65 82 66 00 70 61 67 68 69 6A 01 38 08 61 6B 6C 00 30 6D 6E 6F 70 06 71 02 70 04 10 72 73 74 75 76 10 77 78 79 7A 00 3C")
        self.assertEqual(vba.decompress(packed), b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa")
        self.assertEqual(vba.decompress(bytes.fromhex("01 03 B0 02 61 45 00")), b"a" * 73)

    def test_source_and_signs(self):
        res = examine.examine(WORD, "ole")
        self.assertEqual(res["what"], "Word document with macros: 2 of 2 modules hold code")
        code = {c["name"]: c["text"] for c in res["code"]}
        self.assertIn(OPENER.replace("\r\n", "\n"), code["ThisDocument"])
        self.assertEqual(ids(res), {"starts_by_itself", "runs_program", "late_objects"})
        self.assertEqual(examine.severity(res), "high")
        self.assertFalse(any("Helper" in w for s in res["signs"] for w in s["where"]))         # the word in the comment

    def test_ordinary_macro(self):
        res = examine.examine(make.ole(make.project({"Helper": PLAIN})), "ole")
        self.assertEqual((res["what"], res["signs"]), ("VBA project with macros: 1 of 1 modules hold code", []))

    def test_missing_source_is_a_sign(self):
        res = examine.examine(make.ole(make.project({"A": PLAIN}, missing=("A",))), "ole")
        self.assertIn("no_source", ids(res))

    def test_object_in_a_document_and_excel_4(self):
        inner = build_pe()
        native = struct.pack("<IH", 0, 2) + b"a.exe\0C:\\a.exe\0" + struct.pack("<II", 3, 6) + b"a.exe\0" + struct.pack("<I", len(inner)) + inner
        res = examine.examine(make.ole({"WordDocument": b"", "ObjectPool/_1/\x01Ole10Native": native}), "ole")
        self.assertEqual(res["members"], [("a.exe", inner)])
        sheet = struct.pack("<HHIBBBB", 0x85, 14, 0, 2, 1, 6, 0) + b"Macro1"
        res = examine.examine(make.ole({"Workbook": struct.pack("<HH", 0x809, 4) + bytes(4) + sheet + struct.pack("<HH", 10, 0)}), "ole")
        self.assertEqual([(s["id"], s["severity"], s["where"]) for s in res["signs"]], [("excel4", "medium", ["Macro1 (hidden)"])])


class PdfTests(unittest.TestCase):
    SCRIPT = b"app.alert\\('x'\\);"

    def test_javascript_in_every_place(self):
        want = "app.alert('x');"
        places = {"string": b"/JS (" + self.SCRIPT + b")", "hex": b"/JS <" + want.encode().hex().encode() + b">", "name code": b"/#4a#53 (" + self.SCRIPT + b")",
                  "utf-16": b"/JS <FEFF" + want.encode("utf-16-be").hex().encode() + b">"}
        for what, js in places.items():
            with self.subTest(what):
                r = pdf.read(make.pdf({1: b"<</Type/Catalog/OpenAction 2 0 R>>", 2: b"<</S/JavaScript " + js + b">>"}))
                self.assertEqual([s["code"] for s in r["scripts"]], [want])
        stream = {1: b"<</OpenAction 2 0 R>>", 2: b"<</S/JavaScript/JS 3 0 R>>", 3: (b"/Filter[/ASCIIHexDecode/FlateDecode]", zlib.compress(want.encode()).hex().encode() + b">")}
        self.assertEqual(pdf.read(make.pdf(stream))["scripts"][0]["code"], want)
        inside = {1: b"<</OpenAction 2 0 R>>", 9: make.packed({2: b"<</S/JavaScript/JS(" + self.SCRIPT + b")>>", 5: b"<</A 1>>"})}
        r = pdf.read(make.pdf(inside))
        self.assertEqual(([s["code"] for s in r["scripts"]], r["objects"]), ([want], 4))
        self.assertEqual(ids(examine.examine(make.pdf(inside), "pdf")), {"javascript", "starts_by_itself"})

    def test_launch_files_and_links(self):
        exe = build_pe()
        data = make.pdf({1: b"<</OpenAction<</S/Launch/F(calc.exe)>>>>", 2: b"<</Type/Filespec/F(a.exe)/EF<</F 3 0 R>>>>", 3: (b"/Type/EmbeddedFile/Filter/FlateDecode", zlib.compress(exe)),
                         4: b"<</S/URI/URI(https://example.org/a)>>"})
        res = examine.examine(data, "pdf")
        self.assertEqual(ids(res), {"launch", "starts_by_itself", "files"})
        self.assertEqual((res["members"], res["links"], examine.severity(res)), ([("a.exe", exe)], ["https://example.org/a"], "high"))

    def test_ordinary_and_encrypted(self):
        self.assertEqual(examine.examine(make.pdf({1: b"<</Type/Catalog/OpenAction[2 0 R/Fit]>>", 2: b"<</Type/Page>>", 3: b"<</T(the /JavaScript word)>>"}), "pdf")["signs"], [])
        r = pdf.read(make.pdf({1: b"<</S/JavaScript/JS(abc)>>"}, b"/Root 1 0 R/Encrypt 7 0 R"))
        self.assertEqual([(s["code"], s["problem"]) for s in r["scripts"]], [(None, "encrypted")])


class ScriptTests(unittest.TestCase):
    def look(self, name, text):
        return examine.examine(text.encode(), "text", name)

    def test_signs(self):
        hidden = base64.b64encode("Write-Host hello".encode("utf-16-le")).decode()
        r = self.look("a.bat", f"@echo off\r\npowershell -nop -w hidden -enc {hidden}\r\nvssadmin delete shadows /all\r\n")
        self.assertEqual(ids(r), {"encoded_command", "hidden_window", "shadow_copies"})
        self.assertEqual(r["code"][0]["text"], "Write-Host hello")
        self.assertEqual(ids(self.look("a.ps1", "$x = [Convert]::FromBase64String($y)\niex ($x)\n")), {"base64", "run_text"})
        self.assertEqual(ids(self.look("a.vbs", 'Set s = CreateObject("WScript.Shell")\n')), {"shell_object"})
        self.assertEqual(ids(self.look("a.js", "eval(String.fromCharCode(1,2,3,4,5,6,7,8,9,10))")), {"run_text", "hidden_text"})

    def test_ordinary_and_comments(self):
        self.assertEqual(self.look("a.ps1", "# iex (1)\n<# Clear-EventLog #>\nGet-ChildItem -Path C:\\\n")["signs"], [])
        self.assertIsNone(self.look("a.txt", "iex ($x)"))
        self.assertEqual(self.look("a.vbe", "#@~^AAAA==")["signs"][0]["id"], "encoded_script")


class SafetyTests(unittest.TestCase):
    def test_long_lines_do_not_slow_the_script_reader(self):
        start = time.monotonic()
        for text in ("a`" * 3 + "a" * 100000, "%a:~1,1%" * 2 + "%" * 50000, " " * 100000, "\n" * 100000, "<#" * 50000, "/*" * 50000,
                     "powershell " * 10000, "vssadmin " * 10000, "chr(1) & " * 4 + " " * 50000):
            for name in ("a.ps1", "a.js", "a.vbs", "a.bat"):
                examine.examine(text.encode(), "text", name)
        self.assertLess(time.monotonic() - start, 40)

    def test_damaged_files(self):
        r = random.Random(6)
        good = [(WORD, "ole"), (make.pdf({1: b"<</OpenAction 2 0 R>>", 2: b"<</JS(a)>>", 9: make.packed({3: b"<</EF<</F 4 0 R>>>>"}), 4: (b"/Type/EmbeddedFile", b"x")}), "pdf")]
        for data, kind in good:
            for _ in range(150):
                b = bytearray(data[:r.choice((len(data), r.randrange(600, len(data)) if len(data) > 700 else len(data)))])
                for _ in range(5):
                    b[r.randrange(8, len(b))] = r.randrange(256)
                self.assertIsNotNone(examine.examine(bytes(b), kind))

    def test_chain_in_a_circle(self):
        b = bytearray(WORD)
        fat = struct.unpack_from("<I", b, 76)[0]
        struct.pack_into("<I", b, 512 * (fat + 1) + 4 * struct.unpack_from("<I", b, 48)[0], struct.unpack_from("<I", b, 48)[0])
        with self.assertRaises(ole.NotRead):
            ole.Ole(bytes(b))


class AddonTests(unittest.TestCase):
    def run_one(self, name, data):
        with tempfile.TemporaryDirectory() as tmp:
            case = cases.new_case(Path(tmp))
            ev = cases.add_evidence(case, name, data)
            cases.analyze(case, ev["id"])
            return case.findings.all()

    def test_new_office_file(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr("[Content_Types].xml", "<Types/>")
            z.writestr("word/_rels/settings.xml.rels", '<Relationship Id="1" Type="http://x/relationships/attachedTemplate" Target="http://example.org/t.dotm" TargetMode="External"/>')
            z.writestr("word/vbaProject.bin", make.ole(make.project({"ThisDocument": OPENER})))
        f = next(f for f in self.run_one("a.docm", out.getvalue()) if "nested-file" in f.tags)
        self.assertEqual(f.severity, "high")
        self.assertIn("starts by itself when the document is opened", f.detail)
        self.assertIn("http://example.org/t.dotm", f.detail)

    def test_pdf_and_script(self):
        data = make.pdf({1: b"<</OpenAction<</S/Launch/F(a.exe)>>>>", 2: b"<</EF<</F 3 0 R>>/F(a.exe)>>", 3: (b"", build_pe())})
        found = self.run_one("a.pdf", data)
        self.assertTrue(any(f.title.startswith("PDF document, version 1.7, 3 objects: 3 signs") and f.severity == "high" for f in found), [f.title for f in found])
        self.assertTrue(any(f.title == "Files inside this document analyzed: 1 program" for f in found))
        self.assertTrue(any("PowerShell script" in f.title for f in self.run_one("a.ps1", b"Get-Date\n")))


if __name__ == "__main__":
    unittest.main()
