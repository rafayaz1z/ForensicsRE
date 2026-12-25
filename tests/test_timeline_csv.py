"""The timeline CSV has the same protection against formulas as the findings CSV (item g, gap G61 point 6, 2026-12-19)."""
import csv
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import image_builders as I  # noqa: E402
import ntfs_builders as N  # noqa: E402
from forensicsre.core import addons, timeline  # noqa: E402
from forensicsre.core.codes import formula_safe  # noqa: E402
from forensicsre.report import csv_export  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
BAD = ["=1+1", "+1", "-1", "@SUM(A1)", "|x", "%x", "  =1", "\uff1d1", "\t=1", "\tx", "\rx", "\n-1"]


class RuleTests(unittest.TestCase):
    def test_risky_beginnings_get_an_apostrophe(self):
        for b in BAD:
            with self.subTest(text=b):
                self.assertEqual(formula_safe(b), "'" + b)

    def test_ordinary_text_is_unchanged(self):
        for t in ("", " ", "a=b", "/x/-y", "2026-12-18 10:00:00", "'x"):
            self.assertEqual(formula_safe(t), t)

    def test_both_files_use_the_same_rule(self):
        self.assertIs(csv_export.formula_safe, formula_safe)
        self.assertIs(timeline.formula_safe, formula_safe)


class TimelineTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        shutil.copytree(ROOT / "addons", self.base / "addons")
        self.case = cases.new_case(self.base)
        b = N.NtfsImage()
        b.add(".", is_dir=True, number=5, parent=5)
        t = N.T(2024, 3, 1, 10, 0, 0)
        for i, name in enumerate(("=cmd.txt", "plain.txt"), 6):
            b.add(name, data=b"k", si=t, fn=t, number=i)
        ev = cases.add_evidence(self.case, "n.img", b.build())
        module, manifest = addons.load_entry(ROOT, "disk")
        module.run(self.case, ev["id"], root=ROOT, manifest=manifest)

    def rows(self, events):
        """The CSV rows of a timeline whose events were given by hand."""
        return list(csv.DictReader(io.StringIO(timeline.csv_text(events)[0], newline="")))

    def test_no_cell_begins_like_a_formula(self):
        base = dict.fromkeys(timeline.COLUMNS, "")
        text, changed = timeline.csv_text([{**base, "item": b, "volume": b} for b in BAD])
        self.assertEqual(changed, 2 * (len(BAD) - 1))        # "\rx" is already shown as the code [U+000D]x
        for row in csv.DictReader(io.StringIO(text, newline="")):
            for v in row.values():
                self.assertNotIn(v.lstrip()[:1] or "a", set("=+-@|%\uff1d"))

    def test_hidden_characters_are_shown_as_codes(self):
        base = dict.fromkeys(timeline.COLUMNS, "")
        self.assertEqual(self.rows([{**base, "item": "a\u202eb"}])[0]["item"], "a[U+202E]b")

    def test_ordinary_rows_are_unchanged_and_nothing_is_counted(self):
        r = timeline.build(self.case)
        meta = json.loads(Path(r["csv"]).with_suffix(".json").read_text(encoding="utf-8"))
        with open(r["csv"], encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        self.assertTrue([x for x in rows if x["item"].endswith("plain.txt")])
        self.assertEqual(len(rows), meta["events"])
        self.assertEqual(meta["cells_as_text"], 0)          # an NTFS path begins with "/", so "=cmd.txt" is no formula


if __name__ == "__main__":
    unittest.main()
