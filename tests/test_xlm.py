"""xlm-01: Excel 4 (XLM) macro sheets. The sample files are our own, made with lab/make_xlm_samples.ps1 (Excel, macros
forced off); their formulas name calc.exe and GetTickCount and were never run. Nothing here runs or calculates a formula."""
import random
import struct
import sys
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import document_builders as make  # noqa: E402
from forensicsre.engines.document import examine, ole, xlm  # noqa: E402

SAMPLES = Path(__file__).resolve().parent.parent / "lab" / "demo_files" / "xlm"


def sample(name):
    return (SAMPLES / name).read_bytes()


def workbook(name):
    doc = ole.Ole(sample(name))
    return doc.stream(next(e for e in doc.entries if e["path"].lower() == "workbook"))


def ids(res):
    return {s["id"] for s in res["signs"]}


def text(rgce, extra=b""):
    return xlm.formula(rgce, extra, xlm.Book())


class FormulaTokens(unittest.TestCase):
    def test_numbers_text_and_operators(self):
        f = struct.pack("<BH", 0x1E, 2) + struct.pack("<Bd", 0x1F, 2.5) + b"\x03" + b"\x17\x02\x00ab" + b"\x08"
        self.assertEqual(text(f), ('=2+2.5&"ab"', [], None))

    def test_function_and_command_by_number(self):
        char = struct.pack("<BH", 0x1E, 72) + struct.pack("<BH", 0x41, 111)                     # CHAR(72), fixed 1
        self.assertEqual(text(char), ("=CHAR(72)", [("function", 111, 1)], None))
        exec_ = b"\x17\x08\x00calc.exe" + struct.pack("<BBH", 0x42, 1, 110)                     # EXEC, varying
        self.assertEqual(text(exec_)[0], '=EXEC("calc.exe")')
        alert = b"\x17\x01\x00x" + struct.pack("<BBH", 0x42, 1, 0x8000 | 118)                   # a command: ALERT
        self.assertEqual(text(alert), ('=ALERT("x")', [("command", 118, 1)], None))

    def test_cell_references(self):
        self.assertEqual(text(struct.pack("<BHH", 0x44, 9, 0xC000))[0], "=A10")             # relative row and column
        self.assertEqual(text(struct.pack("<BHH", 0x44, 9, 0))[0], "=$A$10")

    def test_bad_tokens_are_reported_not_guessed(self):
        for rgce in (b"\xff", b"\x03", struct.pack("<BH", 0x1E, 1)[:2], b"\x17\x09\x00abc", struct.pack("<BH", 0x41, 9999)):
            shown, _calls, problem = text(rgce)
            self.assertIsNotNone(problem, rgce)
        self.assertIsNotNone(text(b"\x16" * 5000)[2])                                          # too many tokens

    def test_random_bytes_never_raise(self):
        rnd = random.Random(7)
        for _ in range(3000):
            text(bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 40))))


class OldExcelFiles(unittest.TestCase):
    def test_formulas_of_the_basic_sample(self):
        r = xlm.read(workbook("xlm-basic.xls"))
        (sheet,) = [s for s in r["sheets"] if s["kind"] == "macro sheet"]
        cells = {c["cell"]: c.get("formula") for c in sheet["cells"]}
        self.assertEqual(sum(1 for c in sheet["cells"] if "formula" in c), 20)
        self.assertEqual(cells["A1"], '=ALERT("Hello from a test macro")')
        self.assertEqual(cells["A2"], '=CHAR(72)&CHAR(105)&"!"')
        self.assertEqual(cells["A5"], "=IF(B1>40,GOTO(A8),HALT())")
        self.assertEqual(cells["A6"], "=SUM(1,2.5,-3)*2^3/4%")
        self.assertEqual(cells["A7"], '=CONCATENATE("a","b""c",TRUE,FALSE)')
        self.assertEqual(cells["A8"], '=EXEC("calc.exe")')
        self.assertEqual(cells["A10"], '=REGISTER("Kernel32","GetTickCount","J","Ticks",,1,9)')
        self.assertEqual(cells["A12"], "=ROUND(AVERAGE(Sheet1!A1:B3),2)")
        self.assertEqual(cells["A20"], "=RETURN()")
        self.assertEqual(sheet["problems"], 0)
        self.assertEqual([(n["name"], n["points_to"]) for n in r["names"]], [("Auto_Open", "Macro1!$A$1")])

    def test_examine_basic(self):
        res = examine.examine(sample("xlm-basic.xls"), "ole")
        self.assertTrue({"excel4", "starts_by_itself", "xlm_runs_program", "xlm_calls_library", "xlm_writes_files",
                         "xlm_builds_code", "xlm_builds_text"} <= ids(res), ids(res))
        self.assertEqual(examine.severity(res), "high")
        (code,) = [c for c in res["code"] if c["name"].startswith("Excel 4")]
        self.assertIn('A8      =EXEC("calc.exe")', code["text"])
        self.assertNotIn("not read", next(s for s in res["signs"] if s["id"] == "excel4")["title"])
        self.assertIn("Excel 4", " ".join(examine.finding(res)["not_checked"]))

    def test_hidden_and_very_hidden(self):
        res = examine.examine(sample("xlm-hidden.xls"), "ole")
        sign = next(s for s in res["signs"] if s["id"] == "excel4")
        self.assertEqual((sign["severity"], sign["where"]), ("medium", ["Macro1 (hidden)"]))
        self.assertNotIn("very_hidden", ids(res))
        res = examine.examine(sample("xlm-veryhidden.xls"), "ole")
        self.assertEqual(next(s for s in res["signs"] if s["id"] == "very_hidden")["where"], ["Data"])

    def test_no_auto_open_and_no_macro_sheet(self):
        res = examine.examine(sample("xlm-noauto.xls"), "ole")
        self.assertIn("excel4", ids(res))
        self.assertNotIn("starts_by_itself", ids(res))
        self.assertNotIn("xlm_runs_program", ids(res))                                          # EXEC is row 8, not written here
        self.assertEqual(ids(examine.examine(sample("xlm-plain.xls"), "ole")), set())

    def test_damaged_workbook_never_raises(self):
        data = sample("xlm-basic.xls")
        stream = workbook("xlm-basic.xls")
        for cut in range(4, len(stream), 97):
            try:
                xlm.read(stream[:cut])
            except xlm.NotRead:
                pass
        rnd = random.Random(3)
        for _ in range(200):
            b = bytearray(stream)
            for _ in range(20):
                b[rnd.randrange(len(b))] = rnd.randrange(256)
            try:
                xlm.read(bytes(b))
            except xlm.NotRead:
                pass
            examine.examine(make.ole({"Workbook": bytes(b)}), "ole")
        self.assertIsNotNone(examine.examine(data[:5000], "ole"))

    def test_encrypted_and_old_versions_are_said(self):
        bof = struct.pack("<HHHH", 0x809, 8, 0x600, 0x5) + bytes(4)
        r = xlm.read(bof + struct.pack("<HH", 0x2F, 6) + bytes(6))
        self.assertTrue(r["encrypted"])
        r = xlm.read(struct.pack("<HHHH", 0x809, 8, 0x500, 0x5) + bytes(4))
        self.assertEqual((r["biff"], r["notes"]), (5, []))                 # rx-28: Excel 5/95 is read (tests/test_rx28_xlm5.py)
        r = xlm.read(struct.pack("<HHHH", 0x809, 8, 0x400, 0x5) + bytes(4))
        self.assertIn("not read", " ".join(r["notes"]))
        with self.assertRaises(xlm.NotRead):
            xlm.read(b"not a workbook")


class NewExcelFiles(unittest.TestCase):
    def parts(self, name):
        z = zipfile.ZipFile(SAMPLES / name)
        return {n: examine.office_part(n, z.read(n)) for n in z.namelist()}

    def test_xlsm_formulas_are_read(self):
        found = self.parts("xlm-basic.xlsm")
        sheet = found["xl/macrosheets/sheet1.xml"]
        self.assertTrue({"excel4", "xlm_runs_program", "xlm_calls_library"} <= ids(sheet), ids(sheet))
        self.assertIn('A8      =EXEC("calc.exe")', sheet["code"][0]["text"])
        self.assertIn("starts_by_itself", ids(found["xl/workbook.xml"]))

    def test_xlsm_very_hidden_sheet(self):
        book = self.parts("xlm-veryhidden.xlsm")["xl/workbook.xml"]
        self.assertEqual(next(s for s in book["signs"] if s["id"] == "very_hidden_sheet")["where"], ["Data"])
        self.assertIsNone(self.parts("xlm-basic.xlsm")["xl/worksheets/sheet1.xml"])

    def test_xlsb_formulas_are_read(self):
        found = self.parts("xlm-basic.xlsb")
        sheet = found["xl/macrosheets/sheet1.bin"]
        self.assertTrue({"excel4", "xlm_runs_program", "xlm_calls_library", "xlm_builds_text"} <= ids(sheet), ids(sheet))
        self.assertNotIn("not read", next(s for s in sheet["signs"] if s["id"] == "excel4")["title"])
        self.assertIn('A8      =EXEC("calc.exe")', sheet["code"][0]["text"])
        self.assertIsNone(found["xl/macrosheets/binaryIndex1.bin"])                                # an index part, not a sheet
        book = found["xl/workbook.bin"]
        self.assertEqual(next(s for s in book["signs"] if s["id"] == "starts_by_itself")["where"], ["Auto_Open -> Macro1!$A$1"])

    def test_xlsb_formulas_equal_the_xls_formulas(self):
        old = {c["cell"]: c["formula"] for s in xlm.read(workbook("xlm-basic.xls"))["sheets"] if s["kind"] == "macro sheet"
               for c in s["cells"] if "formula" in c}
        new = {c["cell"]: c["formula"] for c in xlm.bin_sheet(zipfile.ZipFile(SAMPLES / "xlm-basic.xlsb").read("xl/macrosheets/sheet1.bin"))
               if "formula" in c}
        self.assertEqual(set(old), set(new))
        for cell in old:
            if "!" in old[cell]:                         # a part alone does not hold the sheet names: they are shown by number
                self.assertEqual(new[cell], old[cell].replace("Sheet1!", "[sheet ref 0]!"), cell)
            else:
                self.assertEqual(new[cell], old[cell], cell)

    def test_xlsb_very_hidden_and_names(self):
        def rec(kind, body):
            return bytes([kind & 0x7F | 0x80, kind >> 7]) + bytes([len(body)]) if kind > 0x7F else bytes([kind, len(body)])
        def wide(s):
            return struct.pack("<I", len(s)) + s.encode("utf-16-le")
        def r(kind, body):
            return rec(kind, body) + body
        blob = (r(156, struct.pack("<II", 0, 1) + wide("rId1") + wide("Macro1")) + r(156, struct.pack("<II", 2, 2) + wide("rId2") + wide("Data"))
                + r(357, b"") + r(362, struct.pack("<IIii", 1, 0, 1, 1))
                + r(39, struct.pack("<IBI", 0, 0, 0xFFFFFFFF) + wide("Auto_Open") + struct.pack("<I", 9) + b"\x3a\x00\x00" + bytes(6) + bytes(4)))
        sheets, names = xlm.bin_workbook(blob)
        self.assertEqual([(s["name"], s["state"]) for s in sheets], [("Macro1", "visible"), ("Data", "very hidden")])
        self.assertEqual([(n["name"], n["points_to"]) for n in names], [("Auto_Open", "Data!$A$1")])
        part = examine.office_part("xl/workbook.bin", blob)
        self.assertEqual(next(s for s in part["signs"] if s["id"] == "very_hidden_sheet")["where"], ["Data"])

    def test_xlsb_damaged_never_raises(self):
        z = zipfile.ZipFile(SAMPLES / "xlm-basic.xlsb")
        rnd = random.Random(11)
        for name in ("xl/macrosheets/sheet1.bin", "xl/workbook.bin"):
            blob = z.read(name)
            for cut in range(0, len(blob), 13):
                examine.office_part(name, blob[:cut])
            for _ in range(300):
                b = bytearray(blob)
                for _ in range(10):
                    b[rnd.randrange(len(b))] = rnd.randrange(256)
                examine.office_part(name, bytes(b))

    def test_xlsb_tokens(self):
        ref = b"\x24" + struct.pack("<IH", 9, 0xC002)                                             # C10, both relative
        string = b"\x17" + struct.pack("<H", 2) + "hi".encode("utf-16-le")
        self.assertEqual(xlm.formula(ref + string + b"\x08", b"", xlm.Book(), b12=True)[0], '=C10&"hi"')
        area = b"\x25" + struct.pack("<IIHH", 0, 2, 0, 1)                                         # $A$1:$B$3
        self.assertEqual(xlm.formula(area, b"", xlm.Book(), b12=True)[0], "=$A$1:$B$3")
        self.assertIsNotNone(xlm.formula(b"\x20" + bytes(14), b"", xlm.Book(), b12=True)[2])       # an array constant: said, not guessed

    def test_plain_workbook_xml_has_no_signs(self):
        self.assertIsNone(examine.office_part("xl/workbook.xml", b'<workbook><sheets><sheet name="A" sheetId="1" r:id="rId1"/></sheets></workbook>'))


if __name__ == "__main__":
    unittest.main()
