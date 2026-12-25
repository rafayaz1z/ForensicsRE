"""LAB ONLY (xlm-01): forensicsre/data/xlm_functions.json from the .xls files lab/make_xlm_table.ps1 made with the Excel of this PC.

Each row of the macro sheet "Table" holds a formula =NAME(args) in column A and the label "NAME n" in column B (n arguments).
The last token of the formula tells how Excel stores NAME: ptgFunc (a fixed number of arguments: n) or ptgFuncVar
(a varying number), with bit 0x8000 for a macro command. Our own record reader is used; nothing is calculated.
    py -3.14 lab/make_xlm_table.py OUT.json lab/out/xlm-table lab/out/xlm-table-p5 lab/out/xlm-table-ref
"""
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.document import xlm                       # noqa: E402
from forensicsre.engines.document import ole                       # noqa: E402


def last_function(rgce: bytes):
    """(kind, number, varying) of the last function token, or None. Only the tokens the table formulas use."""
    p, last = 0, None
    sizes = {0x1E: 2, 0x1D: 1, 0x1C: 1, 0x15: 0, 0x16: 0, 0x12: 0, 0x13: 0}
    while p < len(rgce):
        t = rgce[p]
        p += 1
        base = t & 0x1F if t >= 0x20 else t
        if t < 0x20 and t in sizes:
            p += sizes[t]
        elif t == 0x17:
            n, flags = rgce[p], rgce[p + 1]
            p += 2 + (n * 2 if flags & 1 else n)
        elif t == 0x19:
            if rgce[p] & 0x10:                                            # tAttrSum: SUM with one argument
                last = ("function", 4, True)
            p += 3 + (2 * (struct.unpack_from("<H", rgce, p + 1)[0] + 1) if rgce[p] & 0x04 else 0)
        elif t == 0x1F:
            p += 8
        elif t >= 0x20 and base == 0x01:
            last = ("function", struct.unpack_from("<H", rgce, p)[0], False)
            p += 2
        elif t >= 0x20 and base == 0x02:
            n = struct.unpack_from("<H", rgce, p + 1)[0]
            last = ("command" if n & 0x8000 else "function", n & 0x7FFF, True)
            p += 3
        elif t >= 0x20 and base in (0x04, 0x0C):
            p += 4
        elif t >= 0x20 and base in (0x03,):
            p += 4
        else:
            return None
    return last


def rows(path: Path):
    doc = ole.Ole(path.read_bytes())
    stream = doc.stream(next(e for e in doc.entries if e["path"].lower() == "workbook"))
    sst, formulas, labels, macro = [], {}, {}, False
    for _at, kind, body, more in xlm.records(stream):
        if kind == 0x0809:
            macro = struct.unpack_from("<H", body, 2)[0] == 0x40
        elif kind == 0xFC:
            sst = xlm._sst(body, more)
        elif macro and kind == 0x06:
            row, col = struct.unpack_from("<HH", body)
            cce, = struct.unpack_from("<H", body, 20)
            if col == 0:
                formulas[row] = body[22:22 + cce]
        elif macro and kind == 0xFD:
            row, col, _xf, i = struct.unpack_from("<HHHI", body)
            if col == 1:
                labels[row] = sst[i]
    return [(labels[r], formulas.get(r)) for r in sorted(labels)]


def main():
    out, notes = {"functions": {}, "commands": {}}, []
    for folder in sys.argv[2:]:
        for f in sorted(Path(folder).glob("table-*.xls")):
            for label, rgce in rows(f):
                name, n = label.rsplit(" ", 1)
                found = last_function(rgce or b"")
                if not found or (found[0] == "function" and found[1] == 255):
                    notes.append(f"{name}: not stored as a built-in function ({f.name})")
                    continue
                kind, number, varying = found
                if kind == "command":
                    out["commands"][str(number)] = name
                else:
                    out["functions"][str(number)] = [name, None if varying else int(n)]
    out["functions"] = dict(sorted(out["functions"].items(), key=lambda kv: int(kv[0])))
    out["commands"] = dict(sorted(out["commands"].items(), key=lambda kv: int(kv[0])))
    out["source"] = "measured from the Excel of the lab PC with lab/make_xlm_table.ps1 and lab/make_xlm_table.py, 2026-12-21"
    Path(sys.argv[1]).write_text(json.dumps(out, separators=(",", ":"), sort_keys=False) + "\n", encoding="utf-8", newline="\n")
    print(len(out["functions"]), "functions,", len(out["commands"]), "commands")
    for n in notes:
        print(n)


if __name__ == "__main__":
    main()
