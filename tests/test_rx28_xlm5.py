"""rx-28 (G71): Excel 4 macro sheets in Excel 5.0/95 workbooks (BIFF5, the "Book" stream). The answer key is Excel itself: the books in
tests/data/rx28 were typed into Excel 16 through COM by lab/xlm5_samples.ps1 and saved as "Excel 5.0/95"; NAME.formulas.txt holds the
formula text Excel gave back for every cell. Nothing is calculated or run, neither there nor here."""
import unittest
from pathlib import Path

from forensicsre.engines.document import examine, ole, xlm

DATA = Path(__file__).resolve().parent / "data" / "rx28"


def book(name):
    doc = ole.Ole((DATA / name).read_bytes())
    entry, = [e for e in doc.entries if e["path"] == "Book"]
    return xlm.read(doc.stream(entry))


def key(name):
    rows = (DATA / (name + ".formulas.txt")).read_text(encoding="utf-8-sig").splitlines()
    return dict(r.split("\t", 1) for r in rows if r)


def formulas(b, by_sheet):
    return {(s["name"] + "!" if by_sheet else "") + c["cell"]: c["formula"] for s in b["sheets"] for c in s["cells"] if c.get("formula")}


class Biff5Formulas(unittest.TestCase):
    def test_every_formula_as_excel_writes_it(self):
        b = book("xlm-biff5.xls")
        self.assertEqual(b["biff"], 5)
        self.assertEqual(formulas(b, False), key("xlm-biff5.xls"))           # 22 formulas: texts, references, areas, arrays, names
        self.assertEqual([(n["name"], n["points_to"]) for n in b["names"]], [("Auto_Open", "Macro1!$A$1")])
        self.assertFalse(any(s["problems"] for s in b["sheets"]))

    def test_hidden_sheets_names_and_shared_formulas(self):
        b = book("xlm-hidden-biff5.xls")
        self.assertEqual(formulas(b, True), key("xlm-hidden-biff5.xls"))     # Données!B1 unquoted, Target, C1:C6 filled
        states = {s["name"]: (s["kind"], s["state"]) for s in b["sheets"]}
        self.assertEqual(states["Mac Hidden"], ("macro sheet", "hidden"))
        self.assertEqual(states["Deep"], ("macro sheet", "very hidden"))
        self.assertEqual(states["Données"], ("worksheet", "visible"))
        self.assertEqual({n["name"]: n["points_to"] for n in b["names"]}, {"Auto_Open": "'Mac Hidden'!$A$1", "Target": "Données!$A$1"})
        cells = {c["cell"]: c.get("value") for s in b["sheets"] if s["name"] == "Mac Hidden" for c in s["cells"]}
        self.assertEqual((cells["B1"], cells["B2"]), ("plain text", "3.25"))

    def test_signs_as_for_excel_97(self):
        b = book("xlm-hidden-biff5.xls")
        ids = {s["id"] for s in xlm.signs(b["sheets"], b["names"])}
        for want in ("starts_by_itself", "very_hidden", "xlm_runs_program", "xlm_calls_library", "xlm_writes_files", "xlm_runs_macro",
                     "xlm_starts_later"):
            self.assertIn(want, ids)

    def test_whole_file_shows_the_formulas(self):
        res = examine.examine((DATA / "xlm-hidden-biff5.xls").read_bytes(), "ole")
        code = "\n".join(c["text"] for c in res["code"])
        self.assertIn("=EXEC(Target)", code)
        self.assertIn('=CALL("Kernel32","GetTickCount","J")', code)
        self.assertNotIn("their formulas were not read", " ".join(s["title"] for s in res["signs"]))
        self.assertFalse(any("BIFF5" in n and "not read" in n for n in res["notes"]))


class Biff5Damage(unittest.TestCase):
    def test_cut_short_never_raises(self):
        doc = ole.Ole((DATA / "xlm-hidden-biff5.xls").read_bytes())
        entry, = [e for e in doc.entries if e["path"] == "Book"]
        stream = doc.stream(entry)
        for end in range(0, len(stream), 97):
            try:
                xlm.read(stream[:end])
            except xlm.NotRead:
                pass


if __name__ == "__main__":
    unittest.main()
