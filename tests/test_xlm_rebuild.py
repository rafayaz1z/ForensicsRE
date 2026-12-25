"""xlm-03 (G71): Excel 4 text rebuilt from its pieces without running anything; .xlsb sheet names, array constants and shared
formulas; .xls shared formulas; .xlsm shared strings and shared formulas; the whole workbook read together; the formula
listing in the finding. Our own harmless files in lab/demo_files/xlm, made by lab/make_xlm_chain.ps1 (macros forced off);
answer keys in docs/oracle/xlm-rebuild-2026-12-22.txt (Excel's own reading, XLMMacroDeobfuscator 0.2.7, Excel's Evaluate)."""
import random
import sys
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.binary import archives, nested  # noqa: E402
from forensicsre.engines.document import examine, ole, xlm, xlm_rebuild as rb  # noqa: E402

SAMPLES = ROOT / "lab" / "demo_files" / "xlm"


def sheet(*formulas, values=None, name="Macro1"):
    cells = [{"cell": f"A{i + 1}", "formula": f} for i, f in enumerate(formulas)]
    cells += [{"cell": c, "value": v} for c, v in (values or {}).items()]
    return {"name": name, "kind": "macro sheet", "state": "visible", "cells": cells, "problems": 0}


def book(ext):
    path = SAMPLES / f"xlm-chain.{ext}"
    if ext == "xls":
        doc = ole.Ole(path.read_bytes())
        got = xlm.read(doc.stream(next(e for e in doc.entries if e["path"].lower() == "workbook")))
    else:
        z = zipfile.ZipFile(path)
        got = xlm.ooxml_book({n: z.read(n) for n in z.namelist() if examine.WORKBOOK_PARTS.match(n.lower())})
    return [s for s in got["sheets"] if s["kind"] == "macro sheet"], got["names"]


class RebuildTests(unittest.TestCase):
    def test_char_chain_and_joins(self):
        s = sheet('=CHAR(104)&CHAR(105)&"!"', '=ALERT(CONCATENATE("a",MID("xbcx",2,2),UPPER("d")))')
        out = rb.rebuild(s)
        self.assertEqual([(e["cell"], e["text"]) for e in out], [("A1", '"hi!"'), ("A2", '=ALERT("abcD")')])

    def test_set_value_and_formula_chains(self):
        s = sheet('=SET.VALUE(B1,"cal"&"c.exe")', '=FORMULA("=EX"&"EC("""&B1&""")",A9)', "=RETURN()")
        out = rb.rebuild(s)
        self.assertEqual(rb.lines(out), ['  A1      SET.VALUE puts into B1: "calc.exe"',
                                         '  A2      FORMULA puts into A9: =EXEC("calc.exe")',
                                         '  A9      (put there by FORMULA) =EXEC("calc.exe")'])
        found = {x["id"]: x["where"] for x in xlm.signs([{**s, "rebuilt": out}], [])}
        self.assertIn(f"Macro1!A9 ({rb.LABEL}): EXEC", found["xlm_runs_program"])     # the hidden command is a sign
        self.assertIn("xlm_rebuilt", found)

    def test_r1c1_target_and_relative(self):
        out = rb.rebuild(sheet('=FORMULA("=1+2",R10C1)', '=SET.VALUE(R[1]C[1],"x")'))
        self.assertEqual([e.get("target") for e in out if e["what"] == "puts"], ["A10", "B3"])

    def test_cell_names_and_conditions_are_not_replaced(self):
        out = rb.rebuild(sheet('=GOTO(B1)', '=IF(B1="go",SET.VALUE(B2,"x"),HALT())', '=RUN(B1)', values={"B1": "go"}))
        self.assertEqual(out, [])                                   # B1 names a cell to jump to; IF is not followed
        out = rb.rebuild(sheet('=ALERT(B1)', values={"B1": "plain"}))
        self.assertEqual(out[0]["text"], '=ALERT("plain")')

    def test_unknown_stays_as_written(self):
        self.assertEqual(rb.rebuild(sheet('=ALERT(GET.WORKSPACE(1)&"x")', '=CHAR(NOW())', '=ALERT(Z99&"a")')), [])

    def test_numbers_stay_numbers(self):
        out = rb.rebuild(sheet('=CHAR(B1+1)&CHAR(B2)', "=B1+B2", values={"B1": "103", "B2": "105"}))
        self.assertEqual([e["text"] for e in out], ['"hi"'])

    def test_other_sheet_constants(self):
        others = {"data": {"B3": "from the other sheet"}}
        self.assertEqual(rb.rebuild(sheet("=ALERT(Data!B3)"), others)[0]["text"], '=ALERT("from the other sheet")')
        self.assertEqual(rb.rebuild(sheet("=ALERT('Data'!B3)"), others)[0]["text"], '=ALERT("from the other sheet")')

    def test_long_chain_and_limits(self):
        text = "=" + "&".join(f"CHAR({65 + i % 26})" for i in range(5000))
        out = rb.rebuild(sheet(text))
        self.assertEqual(len(out[0]["text"]), 5002)
        self.assertEqual(rb.rebuild(sheet('=REPT("x",100000)')), [])                      # longer than MAX_TEXT: not followed

    def test_planted_loop_ends(self):
        out = rb.rebuild(sheet('=FORMULA("=FORMULA(""=1"",A1)",A1)'))
        self.assertLessEqual(len(out), 2 * rb.MAX_PLANTED + 2)

    def test_garbage_never_raises(self):
        r = random.Random(7)
        pieces = ['"', "(", ")", "&", "CHAR(", "A1", ",", "{", "}", "!", "'", "R[", "]", "=", "1", "#N/A", " ", "%", "-"]
        for _ in range(2000):
            rb.rebuild(sheet("=" + "".join(r.choice(pieces) for _ in range(r.randrange(1, 30)))))

    def test_shift_refs(self):
        self.assertEqual(rb.shift_refs('CHAR(D1)&$A$1&Sheet1!B2&"D1"&LOG10(A1)', 1, 1), 'CHAR(E2)&$A$1&Sheet1!C3&"D1"&LOG10(B2)')
        self.assertEqual(rb.shift_refs("A$1+$A1", 2, 3), "D$1+$A3")
        self.assertIsNone(rb.shift_refs("A1", -1, 0))


class WorkbookTests(unittest.TestCase):
    def test_three_formats_give_the_same_formulas_and_rebuilt_text(self):
        got = {ext: book(ext) for ext in ("xls", "xlsm", "xlsb")}
        formulas = {ext: {c["cell"]: c["formula"] for c in s[0]["cells"] if "formula" in c} for ext, (s, _n) in got.items()}
        self.assertEqual(len(formulas["xls"]), 27)
        self.assertEqual(formulas["xls"], formulas["xlsm"])
        self.assertEqual(formulas["xls"], formulas["xlsb"])
        rebuilt = {ext: rb.lines(s[0]["rebuilt"]) for ext, (s, _n) in got.items()}
        self.assertEqual(rebuilt["xls"], rebuilt["xlsm"])
        self.assertEqual(rebuilt["xls"], rebuilt["xlsb"])
        for line in ['  A1      "hello"', '  A2      SET.VALUE puts into B1: "note.txt"', '  A3      FORMULA puts into A20: =ALERT("hello note.txt")',
                     '  A6      =ALERT("secretabc")', '  A9      =ALERT("work")', '  A10     =ALERT("plain cell")',
                     '  A11     =ALERT("shared text one test")', '  A14     =ALERT("wxox225")', '  A21     (put there by FORMULA) =GET.WORKSPACE(1)']:
            self.assertIn(line, rebuilt["xlsb"])

    def test_xlsb_arrays_shared_formulas_names(self):
        sheets, names = book("xlsb")
        f = {c["cell"]: c["formula"] for c in sheets[0]["cells"] if "formula" in c}
        self.assertEqual(f["A7"], "=SUM({1,2;3,4})")
        self.assertEqual(f["A8"], '=INDEX({"a","b","c"},2)')
        self.assertEqual(f["A12"], '=INDEX({TRUE,#N/A,1.5,"x"},1,4)')
        self.assertEqual(f["A13"], "=SUM({-1,2.5})")
        self.assertEqual(f["A10"], "=ALERT(Sheet1!B3)")                            # the sheet name, not [sheet ref 0]
        self.assertEqual((f["G3"], f["H4"]), ('=CHAR(D3)&"x"', "=D4+$D$2"))        # shared formulas (AutoFill, copy)
        self.assertEqual((sheets[0]["name"], sheets[0]["state"]), ("Macro1", "visible"))
        self.assertEqual(names[0]["points_to"], "Macro1!$A$1")
        self.assertFalse([c for c in sheets[0]["cells"] if c.get("problem")])

    def test_xlsm_shared_strings_and_shared_formulas(self):
        sheets, _names = book("xlsm")
        cells = {c["cell"]: c for c in sheets[0]["cells"]}
        self.assertEqual(cells["F1"]["value"], "shared text one")
        self.assertEqual(cells["E3"]["formula"], "=CHAR(D3)")
        self.assertEqual(cells["G4"]["formula"], '=CHAR(D4)&"x"')

    def test_xls_shared_formulas(self):
        sheets, _names = book("xls")
        cells = {c["cell"]: c for c in sheets[0]["cells"]}
        self.assertEqual((cells["G2"]["formula"], cells["H3"]["formula"]), ('=CHAR(D2)&"x"', "=D3+$D$2"))
        self.assertEqual(sheets[0]["problems"], 0)

    def test_listing_says_rebuilt_not_run(self):
        sheets, names = book("xls")
        text = xlm.listing(sheets, names)
        self.assertIn("Rebuilt text, not run (the pieces joined as written; conditions, jumps and loops not followed):", text)
        self.assertLess(text.index("Rebuilt text"), text.index("Formulas as written:"))

    def test_damaged_parts_never_raise(self):
        z = zipfile.ZipFile(SAMPLES / "xlm-chain.xlsb")
        parts = {n: z.read(n) for n in z.namelist() if examine.WORKBOOK_PARTS.match(n.lower())}
        r = random.Random(3)
        for _ in range(150):
            broken = dict(parts)
            name = r.choice(sorted(parts))
            data = bytearray(parts[name])
            for _ in range(20):
                data[r.randrange(len(data))] = r.randrange(256)
            broken[name] = bytes(data[:r.randrange(1, len(data) + 1)])
            xlm.ooxml_book(broken)
        z = zipfile.ZipFile(SAMPLES / "xlm-chain.xlsm")
        parts = {n: z.read(n) for n in z.namelist() if examine.WORKBOOK_PARTS.match(n.lower())}
        for _ in range(150):
            broken = dict(parts)
            name = r.choice(sorted(parts))
            data = bytearray(parts[name])
            for _ in range(20):
                data[r.randrange(len(data))] = r.randrange(256)
            broken[name] = bytes(data)
            xlm.ooxml_book(broken)

    def test_finding_shows_the_formulas(self):
        for ext in ("xlsm", "xlsb"):
            data = (SAMPLES / f"xlm-chain.{ext}").read_bytes()
            res = nested.examine_archive(data, archives.read(data, "zip"), None)
            text = nested.finding(res, "this archive")["detail"]
            self.assertIn("Excel 4 macro sheets (first lines):", text)
            self.assertIn('FORMULA puts into A20: =ALERT("hello note.txt")', text)
            self.assertIn("read with its workbook part", text)
            self.assertNotIn("binaryIndex", text)
            self.assertNotIn("- xl/macrosheets/", text)                  # the sheet part is not looked at a second time alone


if __name__ == "__main__":
    unittest.main()
