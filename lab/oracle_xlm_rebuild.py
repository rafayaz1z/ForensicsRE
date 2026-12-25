"""LAB ONLY (xlm-03): our Excel 4 reader and rebuilt text against two answer keys, cell by cell.

1. Formulas: Excel's own reading of every formula cell (lab/dump_xlm_formulas.ps1), for .xls, .xlsm and .xlsb, shared
   formulas and array constants included.
2. Rebuilt text: XLMMacroDeobfuscator 0.2.7 (emulation, run in the Ubuntu VM, output saved as text) on the same books
   without array constants (lab/make_xlm_chain.ps1 makes them: 0.2.7 stops at array constants).
    py -3.14 lab/oracle_xlm_rebuild.py FOLDER     (FOLDER: the books, excel-<ext>.txt and xlmd-plain-<ext>.txt)
"""
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.document import examine, ole, xlm  # noqa: E402


def macro_sheets(path: Path) -> list:
    if path.suffix in (".xlsm", ".xlsb"):
        z = zipfile.ZipFile(path)
        book = xlm.ooxml_book({n: z.read(n) for n in z.namelist() if examine.WORKBOOK_PARTS.match(n.lower())})
    else:
        doc = ole.Ole(path.read_bytes())
        book = xlm.read(doc.stream(next(e for e in doc.entries if e["path"].lower() == "workbook")))
    return [s for s in book["sheets"] if s["kind"] == "macro sheet"]


def shown(sheet: dict) -> dict:
    """What we show for each cell: the rebuilt text where there is one, else the formula as written; no leading =."""
    out = {c["cell"]: (c.get("rebuilt") or c["formula"]).lstrip("=") for c in sheet["cells"] if "formula" in c}
    for e in sheet.get("rebuilt", []):
        if e.get("planted"):
            out[e["cell"]] = e["text"].lstrip("=")
        elif e["what"] == "value":
            out[e["cell"]] = e["text"]
    return out


def main() -> None:
    folder = Path(sys.argv[1])
    for ext in ("xls", "xlsm", "xlsb"):
        sheet = macro_sheets(folder / f"xlm-chain.{ext}")[0]
        excel = dict(line.split("\t")[1:] for line in (folder / f"excel-{ext}.txt").read_text(encoding="utf-8").splitlines() if line)
        ours = {c["cell"]: c["formula"] for c in sheet["cells"] if "formula" in c}
        same = [c for c in excel if ours.get(c) == excel[c]]
        print(f"xlm-chain.{ext}: formulas equal to Excel's own reading {len(same)}/{len(excel)}; ours has {len(ours)}"
              + "".join(f"\n   {c}: Excel {excel[c]!r}, ours {ours.get(c)!r}" for c in excel if c not in same))
        key = folder / f"xlmd-plain-{ext}.txt"
        text = key.read_text(encoding="utf-8", errors="replace").replace("\r", "")
        got = {m[1]: m[2] for m in re.finditer(r"^([A-Z]+\d+)\s+, (.*)$", text.split("[Starting Deobfuscation]", 1)[-1], re.M)}
        mine = shown(macro_sheets(folder / f"xlm-chain-plain.{ext}")[0])
        numbers = [c for c in got if re.fullmatch(r"-?\d+(\.\d+)?", got[c])]
        compared = [c for c in got if c not in numbers]
        equal = [c for c in compared if got[c].lstrip("=") == mine.get(c)]
        print(f"xlm-chain-plain.{ext}: rebuilt text equal to XLMMacroDeobfuscator {len(equal)}/{len(compared)} "
              f"({len(numbers)} number results not compared: we keep those formulas as written)"
              + "".join(f"\n   {c}: it says {got[c]!r}, ours {mine.get(c)!r}" for c in compared if c not in equal))


if __name__ == "__main__":
    main()
