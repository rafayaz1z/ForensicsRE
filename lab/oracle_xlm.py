"""LAB ONLY (xlm-01): our Excel 4 reader against two answer keys, cell by cell.

1. The formulas typed into Excel by lab/make_xlm_samples.ps1 (the planted truth; Excel writes R10C1 as $A$10).
2. olevba's XLM listing (oletools, run in the Ubuntu VM and saved as text): give its output files as name=path.
    py -3.14 lab/oracle_xlm.py [xlm-basic.xls=olevba-basic.txt ...]
"""
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.document import examine, ole, xlm  # noqa: E402

SAMPLES = ROOT / "lab" / "demo_files" / "xlm"
typed = re.findall(r"^  '(=.*)',?$", (ROOT / "lab" / "make_xlm_samples.ps1").read_text(encoding="utf-8"), re.M)
TRUTH = [t.replace("R10C1", "$A$10") for t in typed]
ROWS = {"xlm-basic.xls": 20, "xlm-hidden.xls": 20, "xlm-veryhidden.xls": 20, "xlm-noauto.xls": 6,
        "xlm-basic.xlsm": 20, "xlm-veryhidden.xlsm": 20, "xlm-basic.xlsb": 20}


def ours(name):
    if name.endswith((".xlsb", ".xlsm")):                                  # xlm-03: the whole workbook (sheet names joined in)
        z = zipfile.ZipFile(SAMPLES / name)
        book = xlm.ooxml_book({n: z.read(n) for n in z.namelist() if examine.WORKBOOK_PARTS.match(n.lower())})
        return {c["cell"]: c["formula"] for s in book["sheets"] for c in s["cells"] if "formula" in c}
    doc = ole.Ole((SAMPLES / name).read_bytes())
    r = xlm.read(doc.stream(next(e for e in doc.entries if e["path"].lower() == "workbook")))
    return {c["cell"]: c["formula"] for s in r["sheets"] if s["kind"] == "macro sheet" for c in s["cells"] if "formula" in c}


def olevba(path):
    out = {}
    for m in re.finditer(r"^'\s+\x00?[^,]*,(A\d+),(.*),\"?[^,]*\"?$", Path(path).read_text(encoding="utf-8-sig", errors="replace").replace("\r", ""), re.M):
        v = m[2]
        out.setdefault(m[1], "=" + (v[1:-1] if v.startswith('"') and v.endswith('"') else v))
    return out


def xlmd(path):
    """XLMMacroDeobfuscator 0.2.7, extract only (-x): lines CELL:A1, =FORMULA, value."""
    t = Path(path).read_text(encoding="utf-8-sig", errors="replace").replace("\r", "")
    return {m[1]: m[2] for m in re.finditer(r"^CELL:(A\d+), (=.*), [^,]*$", t, re.M)}


def norm(f):
    """Spaces after commas outside quotes, quoted plain sheet names and 3.0 are only spelling."""
    if f is None:
        return None
    parts = f.split('"')
    for i in range(0, len(parts), 2):
        parts[i] = re.sub(r"(\d)\.0\b", r"\1", re.sub(r"'(\w+)'!", r"\1!", parts[i].replace(", ", ",")))
    return '"'.join(parts)


def main():
    keys = dict(a.split("=", 1) for a in sys.argv[1:])
    total = same = 0
    for name, n in ROWS.items():
        got = ours(name)
        diff = [(f"A{i + 1}", TRUTH[i], got.get(f"A{i + 1}")) for i in range(n) if got.get(f"A{i + 1}") != TRUTH[i]]
        total, same = total + n, same + n - len(diff)
        print(f"{name}: ours equal to the typed formulas {n - len(diff)}/{n}")
        for d in diff:
            print("   differs", *d)
        if name in keys:
            o = olevba(keys[name])
            eq = [c for c in got if o.get(c) == got[c]]
            print(f"   olevba equal to ours {len(eq)}/{len(got)}; differs: " + "; ".join(f"{c} olevba {o.get(c)!r}" for c in got if c not in eq))
        if name + ".xlmd" in keys:
            o = xlmd(keys[name + ".xlmd"])
            eq = [c for c in got if norm(o.get(c)) == norm(got[c])]
            print(f"   XLMMacroDeobfuscator equal to ours {len(eq)}/{len(got)}" + "".join(f"; {c} it says {o.get(c)!r}" for c in got if c not in eq))
    print(f"all: {same}/{total}")


if __name__ == "__main__":
    main()
