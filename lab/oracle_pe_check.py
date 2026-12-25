"""LAB ONLY: compare our PE parser with pefile (the oracle) on real files.

Not part of the product. Run it with the lab environment's Python, which
has pefile installed:

    D:\\ForensicsRE\\.venv-lab\\Scripts\\python.exe lab\\oracle_pe_check.py FILE [FILE ...]

    D:\\ForensicsRE\\.venv-lab\\Scripts\\python.exe lab\\oracle_pe_check.py --list lab\\g15_files.txt

Both tools only READ the files. Nothing is run.
Prints PASS/FAIL per field with both values, and exits 1 if anything differs. A field that comes from a step
our parser did not finish (time limit, G18) is printed as NOT EVALUATED and is not counted.

Options (put them before the files):

    --max-import-symbols N   raise pefile's own cap on imported functions per file (default 8,192,
                             pefile.MAX_IMPORT_SYMBOLS). Needed for files such as EXCEL.EXE (6e-1).
    --per-library            also print one row per import and delay-import library: function counts,
                             entries that differ, and how many of those are G2 (an ordinal-only import
                             that pefile names from its own table).
"""
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pefile  # noqa: E402  (lab oracle, never imported by the product)

from forensicsre.engines.binary import pe  # noqa: E402


def _s(value):
    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value


def oracle_view(path: str) -> dict:
    p = pefile.PE(path, fast_load=False)
    oh, fh = p.OPTIONAL_HEADER, p.FILE_HEADER
    v = {
        "machine": fh.Machine, "number_of_sections": fh.NumberOfSections, "timestamp": fh.TimeDateStamp,
        "characteristics": fh.Characteristics, "magic": oh.Magic, "entry_point": oh.AddressOfEntryPoint,
        "image_base": oh.ImageBase, "subsystem": oh.Subsystem, "dll_characteristics": oh.DllCharacteristics,
        "size_of_image": oh.SizeOfImage, "size_of_headers": oh.SizeOfHeaders, "checksum_field": oh.CheckSum,
        "data_directories": [(d.VirtualAddress, d.Size) for d in oh.DATA_DIRECTORY],
        "sections": [(_s(s.Name).rstrip("\x00"), s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData,
                      s.PointerToRawData, s.Characteristics) for s in p.sections],
        "section_entropy": [round(s.get_entropy(), 4) for s in p.sections],
        "imports": [(_s(e.dll), [(_s(i.name), None if i.name else i.ordinal) for i in e.imports])
                    for e in getattr(p, "DIRECTORY_ENTRY_IMPORT", [])],
        "delay_imports": [(_s(e.dll), [(_s(i.name), None if i.name else i.ordinal) for i in e.imports])
                          for e in getattr(p, "DIRECTORY_ENTRY_DELAY_IMPORT", [])],
        "imphash": p.get_imphash() or None,
        "exports": sorted((s.ordinal, _s(s.name), s.address, _s(s.forwarder))
                          for s in (p.DIRECTORY_ENTRY_EXPORT.symbols if hasattr(p, "DIRECTORY_ENTRY_EXPORT") else [])),
        "certificate_present": oh.DATA_DIRECTORY[4].Size > 0,
        "overlay_offset": p.get_overlay_data_start_offset(),
        "is_dotnet": oh.DATA_DIRECTORY[14].Size > 0,
    }
    resources = []
    for t in getattr(getattr(p, "DIRECTORY_ENTRY_RESOURCE", None), "entries", []):
        for n in getattr(getattr(t, "directory", None), "entries", []):
            for lang in getattr(getattr(n, "directory", None), "entries", []):
                if hasattr(lang, "data"):
                    resources.append((lang.data.struct.OffsetToData, lang.data.struct.Size))
    v["resources"] = sorted(resources)
    pdb = None
    for d in getattr(p, "DIRECTORY_ENTRY_DEBUG", []):
        if d.struct.Type == 2 and d.entry is not None and hasattr(d.entry, "PdbFileName"):
            pdb = _s(d.entry.PdbFileName).rstrip("\x00")
    v["pdb_path"] = pdb
    v["_pefile_warnings"] = [w for w in p.get_warnings() if "import" in w.lower()][:5]
    p.close()
    return v


def our_view(path: str) -> dict:
    r = pe.parse_file(path)
    if not r["ok"]:
        raise SystemExit(f"our parser could not parse {path}: {r['error']}")
    o, c = r["optional"], r["coff"]
    dirs = {d["index"]: (d["rva"], d["size"]) for d in r["data_directories"]}
    exports = r["exports"]["functions"] if r.get("exports") else []
    return {
        "machine": c["machine"], "number_of_sections": c["number_of_sections"], "timestamp": c["timestamp"],
        "characteristics": c["characteristics"], "magic": o["magic"], "entry_point": o["entry_point"],
        "image_base": o["image_base"], "subsystem": o["subsystem"], "dll_characteristics": o["dll_characteristics"],
        "size_of_image": o["size_of_image"], "size_of_headers": o["size_of_headers"], "checksum_field": o["checksum"],
        "data_directories": [dirs.get(i, (0, 0)) for i in range(len(dirs))],
        "sections": [(s["name"], s["virtual_address"], s["virtual_size"], s["raw_size"], s["raw_offset"],
                      s["characteristics"]) for s in r["sections"]],
        "section_entropy": [s["entropy"] if s["entropy"] is not None else 0.0 for s in r["sections"]],
        "imports": [(d["dll"], [(f["name"], f["ordinal"]) for f in d["functions"]]) for d in r["imports"]],
        "delay_imports": [(d["dll"], [(f["name"], f["ordinal"]) for f in d["functions"]]) for d in r["delay_imports"]],
        "imphash": r["imphash"],
        "exports": sorted((f["ordinal"], f["name"], f["rva"], f["forwarder"]) for f in exports),
        "certificate_present": (r.get("certificate") or {}).get("present"),
        "overlay_offset": r["overlay"]["offset"] if r["overlay"] else None,
        "is_dotnet": r["is_dotnet"],
        "resources": sorted((x["rva"], x["size"]) for x in r.get("resources", [])),
        "pdb_path": (r.get("debug") or {}).get("pdb_path"),
        "_warnings": r["warnings"],
        "_incomplete": r.get("incomplete_steps", {}),
    }


# G18 (6d-2 Part B): a field that comes from a parser step that did not finish is NOT EVALUATED, not a mismatch.
STEP_FIELDS = {
    "sections": ("sections", "section_entropy"),
    "imports": ("imports", "imphash"),
    "delay imports": ("delay_imports",),
    "exports": ("exports",),
    "resources": ("resources",),
    "certificate": ("certificate_present",),
    "debug directory": ("pdb_path",),
    "overlay": ("overlay_offset",),
}


def not_evaluated(incomplete: dict) -> dict:
    """field -> why it was not evaluated (the parser step and how it ended)."""
    out = {}
    for step, how in incomplete.items():
        for field in STEP_FIELDS.get(step, ()):
            out[field] = f"step '{step}': {how}"
    return out


def short(value, limit=90):
    text = repr(value)
    return text if len(text) <= limit else text[:limit] + "..."


def per_library(field: str, a: list, b: list) -> None:
    """One row per library. A G2 entry: ours has (None, ordinal), pefile has a name for the same position."""
    print(f"\n#### {field}: per library\n")
    print("| # | Library (ours) | Library (pefile) | Ours | pefile | Differing entries | of which G2 |")
    print("|---|---|---|---|---|---|---|")
    total_diff = total_g2 = 0
    for i in range(max(len(a), len(b))):
        da, fa = a[i] if i < len(a) else ("(none)", [])
        db, fb = b[i] if i < len(b) else ("(none)", [])
        diff = g2 = 0
        for j in range(max(len(fa), len(fb))):
            x = fa[j] if j < len(fa) else None
            y = fb[j] if j < len(fb) else None
            if x != y:
                diff += 1
                if x is not None and y is not None and x[0] is None and y[0] is not None:
                    g2 += 1
        total_diff += diff
        total_g2 += g2
        print(f"| {i + 1} | {da} | {db} | {len(fa)} | {len(fb)} | {diff} | {g2} |")
    print(f"\nLibraries: ours {len(a)}, pefile {len(b)}. Functions: ours {sum(len(f) for _, f in a)}, "
          f"pefile {sum(len(f) for _, f in b)}. Differing entries: {total_diff}, of which G2: {total_g2}.")


def compare(path: str, detail: bool = False) -> int:
    data = Path(path).read_bytes()
    print(f"\n### {path}\n")
    print(f"SHA-256 `{hashlib.sha256(data).hexdigest()}`, {len(data)} bytes\n")
    ours, theirs = our_view(path), oracle_view(path)
    print("| Field | Result | Ours | pefile |")
    print("|---|---|---|---|")
    failures = 0
    skipped = not_evaluated(ours["_incomplete"])
    fields = [k for k in theirs if not k.startswith("_")]
    for key in fields:
        a, b = ours[key], theirs[key]
        if key in skipped:
            print(f"| {key} | NOT EVALUATED ({skipped[key]}) | {short(a) if not isinstance(a, list) else f'{len(a)} items'}"
                  f" | {short(b) if not isinstance(b, list) else f'{len(b)} items'} |")
            continue
        if key == "section_entropy":
            ok = len(a) == len(b) and all(abs(x - y) <= 0.0001 for x, y in zip(a, b))
        else:
            ok = a == b
        if not ok:
            failures += 1
            if isinstance(a, list) and isinstance(b, list):
                diff = [(i, x, y) for i, (x, y) in enumerate(zip(a, b)) if x != y][:3]
                print(f"| {key} | **FAIL** | {len(a)} items | {len(b)} items; first differences: {diff} |")
                continue
        shown_a = f"{len(a)} items" if isinstance(a, list) else short(a)
        shown_b = f"{len(b)} items" if isinstance(b, list) else short(b)
        print(f"| {key} | {'PASS' if ok else '**FAIL**'} | {shown_a} | {shown_b} |")
    if ours["_warnings"]:
        print(f"\nOur parser warnings: {ours['_warnings']}")
    if ours["_incomplete"]:
        print(f"\nOur parser steps that did not finish: {ours['_incomplete']}")
    if theirs.get("_pefile_warnings"):
        print(f"\npefile warnings about imports: {theirs['_pefile_warnings']}")
    if detail:
        for field in ("imports", "delay_imports"):
            if field not in skipped:
                per_library(field, ours[field], theirs[field])
    evaluated = len(fields) - len(skipped)
    print(f"\nResult: {evaluated - failures}/{evaluated} fields match"
          + (f"; {len(skipped)} not evaluated (parser step did not finish)." if skipped else "."))
    return failures


def read_list(path: str) -> list:
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]


def main(argv):
    detail = False
    while argv[:1] in (["--max-import-symbols"], ["--per-library"]):
        if argv[0] == "--per-library":
            detail, argv = True, argv[1:]
        elif len(argv) >= 2:
            pefile.MAX_IMPORT_SYMBOLS, argv = int(argv[1]), argv[2:]
        else:
            argv = []
    if argv[:1] == ["--list"] and len(argv) >= 2:
        argv = read_list(argv[1]) + argv[2:]
    if not argv:
        print(__doc__)
        return 2
    print(f"Oracle: pefile {pefile.__version__}, MAX_IMPORT_SYMBOLS {pefile.MAX_IMPORT_SYMBOLS}")
    total = sum(compare(p, detail) for p in argv)
    print(f"\nTOTAL MISMATCHES: {total}")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
