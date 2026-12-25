"""LAB ONLY: compare our ELF parser with readelf (the oracle) on real files. Run on Linux.

Not part of the product. Needs binutils (readelf). On Debian or Ubuntu:

    sudo apt install binutils
    python3 lab/oracle_elf_check.py /bin/ls /usr/bin/ssh /lib/x86_64-linux-gnu/libc.so.6

Both tools only READ the files. Nothing is run except readelf itself.
Prints PASS/FAIL per field with both values, and exits 1 if anything differs.

STATUS: first run 2026-12-10 on Ubuntu 26.04.1 with readelf 2.46: 63/63 fields
matched on /bin/ls, /usr/bin/ssh and libc.so.6 (docs/oracle/elf-ubuntu-2026-12-10.txt).
The readelf output parsing is proven only on those three stripped x86-64 files.
"""
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from forensicsre.engines.binary import elf  # noqa: E402

TYPES = {"NONE": 0, "REL": 1, "EXEC": 2, "DYN": 3, "CORE": 4}
SECTION_TYPE_ALIASES = {"GNU_VERSYM": "VERSYM", "GNU_VERNEED": "VERNEED", "GNU_VERDEF": "VERDEF"}
RE_SEGMENT = re.compile(r"^\s+(\S+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+"
                        r"0x([0-9a-f]+)\s+([RWE ]+?)\s+0x([0-9a-f]+)\s*$")
RE_SECTION = re.compile(r"^\s+\[\s*(\d+)\]\s+(\S*)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+"
                        r"([0-9a-f]+)\s+(\S*)\s+(\d+)\s+(\d+)\s+(\d+)\s*$")
RE_SYMBOL = re.compile(r"^\s*(\d+):\s+([0-9a-f]+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(.*))?$")


def readelf(*args) -> str:
    env = dict(os.environ, LC_ALL="C")
    return subprocess.run(["readelf", "-W", *args], capture_output=True, text=True, check=True, env=env).stdout


def flags_set(text: str) -> str:
    return "".join(sorted(set(text.replace(" ", "").replace("-", "").replace("E", "X"))))


def oracle_view(path: str) -> dict:
    v = {}
    header = dict(line.strip().split(":", 1) for line in readelf("-h", path).splitlines() if ":" in line)
    header = {k.strip(): val.strip() for k, val in header.items()}
    v["class"] = header["Class"]
    v["endian"] = "little" if "little" in header["Data"] else "big"
    v["type"] = TYPES.get(header["Type"].split()[0], -1)
    v["entry_point"] = int(header["Entry point address"], 16)
    v["phnum"] = int(header["Number of program headers"])
    v["shnum"] = int(header["Number of section headers"].split()[0])

    segs, interp = [], None
    for line in readelf("-l", path).splitlines():
        m = RE_SEGMENT.match(line)
        if m:
            segs.append((m.group(1), int(m.group(2), 16), int(m.group(3), 16), int(m.group(5), 16),
                         int(m.group(6), 16), flags_set(m.group(7))))
        if "Requesting program interpreter:" in line:
            interp = line.split(":", 1)[1].strip().rstrip("]")
    v["segments"], v["interpreter"] = segs, interp

    secs = []
    for line in readelf("-S", path).splitlines():
        m = RE_SECTION.match(line)
        if m:
            stype = SECTION_TYPE_ALIASES.get(m.group(3).upper(), m.group(3).upper())
            secs.append((m.group(2), stype, int(m.group(4), 16), int(m.group(5), 16), int(m.group(6), 16)))
    v["sections"] = secs

    needed, rpath, runpath, bind_now, pie_flag = [], None, None, False, False
    for line in readelf("-d", path).splitlines():
        if "(NEEDED)" in line:
            needed.append(line.split("[", 1)[1].rstrip("]"))
        elif "(RPATH)" in line:
            rpath = line.split("[", 1)[1].rstrip("]")
        elif "(RUNPATH)" in line:
            runpath = line.split("[", 1)[1].rstrip("]")
        elif "(BIND_NOW)" in line or ("(FLAGS)" in line and "BIND_NOW" in line):
            bind_now = True
        elif "(FLAGS_1)" in line:
            words = line.split("Flags:", 1)[-1].split()
            bind_now = bind_now or "NOW" in words
            pie_flag = "PIE" in words
    v["needed"], v["rpath"], v["runpath"] = needed, rpath, runpath

    dyn_count, imports, names, has_symtab, table = 0, [], set(), False, None
    for line in readelf("-s", path).splitlines():
        if line.startswith("Symbol table"):
            table = line.split("'")[1]
            has_symtab = has_symtab or table == ".symtab"
            if table == ".dynsym":
                dyn_count = int(re.search(r"contains (\d+) entr", line).group(1))
            continue
        m = RE_SYMBOL.match(re.sub(r"\[<localentry>: \d+\]\s+", "", line))      # extra column on PowerPC64
        if not m:
            continue
        name = (m.group(8) or "").split("@")[0].strip()
        if name:
            names.add(name)
        if table == ".dynsym" and m.group(7) == "UND" and name and m.group(5) in ("GLOBAL", "WEAK"):
            imports.append(name)
    v["dynamic_symbols"] = dyn_count
    v["imports"] = imports
    v["stripped"] = not has_symtab

    build_id = None
    for line in readelf("-n", path).splitlines():
        if "Build ID:" in line:
            build_id = line.split("Build ID:", 1)[1].strip()
    v["build_id"] = build_id

    # Hardening, computed from readelf's facts with the usual checksec meanings.
    types = [s[0] for s in segs]
    stack = next((s for s in segs if s[0] == "GNU_STACK"), None)
    v["nx"] = "no" if stack is None or "X" in stack[5] else "yes"
    if v["type"] == 2:
        v["pie"] = "no"
    else:
        v["pie"] = "yes" if (pie_flag or interp) else "dso"
    v["relro"] = ("full" if bind_now else "partial") if "GNU_RELRO" in types else "none"
    if names:
        v["canary"] = "yes" if "__stack_chk_fail" in names or "__stack_chk_guard" in names else "no"
        v["fortify"] = "yes" if any(n.startswith("__") and n.endswith("_chk") for n in names) else "no"
    else:
        v["canary"] = v["fortify"] = "unknown"
    return v


def our_view(path: str) -> dict:
    r = elf.parse_file(path)
    if not r["ok"]:
        raise SystemExit(f"our parser could not parse {path}: {r['error']}")
    h, hard = r["header"], r["hardening"]
    dyn = r["dynamic"] or {}
    return {
        "class": h["class"], "endian": h["endian"], "type": h["type"], "entry_point": h["entry_point"],
        "phnum": h["phnum"], "shnum": h["shnum"],
        "segments": [(s["type_name"], s["offset"], s["vaddr"], s["filesz"], s["memsz"], flags_set(s["flags"]))
                     for s in r["segments"]],
        "interpreter": r["interpreter"],
        "sections": [(s["name"], s["type_name"], s["addr"], s["offset"], s["size"]) for s in r["sections"]],
        "needed": dyn.get("needed", []), "rpath": dyn.get("rpath"), "runpath": dyn.get("runpath"),
        "dynamic_symbols": r["symbols"]["dynamic_count"],
        "imports": [i["name"] for i in r["imports"]],
        "stripped": r["symbols"]["stripped"],
        "build_id": r["build_id"],
        "nx": hard.get("nx"), "pie": hard.get("pie"), "relro": hard.get("relro"),
        "canary": hard.get("canary"), "fortify": hard.get("fortify"),
        "_warnings": r["warnings"],
    }


def short(value, limit=90):
    text = repr(value)
    return text if len(text) <= limit else text[:limit] + "..."


def compare(path: str) -> int:
    data = Path(path).read_bytes()
    print(f"\n### {path}\n")
    print(f"SHA-256 `{hashlib.sha256(data).hexdigest()}`, {len(data)} bytes\n")
    ours, theirs = our_view(path), oracle_view(path)
    print("| Field | Result | Ours | readelf |")
    print("|---|---|---|---|")
    failures = 0
    for key in theirs:
        a, b = ours[key], theirs[key]
        ok = a == b
        if not ok:
            failures += 1
        if isinstance(a, list) and isinstance(b, list):
            detail_a, detail_b = f"{len(a)} items", f"{len(b)} items"
            if not ok:
                diff = [(i, x, y) for i, (x, y) in enumerate(zip(a, b)) if x != y][:3]
                detail_b += f"; first differences: {diff}"
        else:
            detail_a, detail_b = short(a), short(b)
        print(f"| {key} | {'PASS' if ok else '**FAIL**'} | {detail_a} | {detail_b} |")
    if ours["_warnings"]:
        print(f"\nOur parser warnings: {ours['_warnings']}")
    print(f"\nResult: {len(theirs) - failures}/{len(theirs)} fields match.")
    return failures


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    print("Oracle: " + subprocess.run(["readelf", "--version"], capture_output=True, text=True).stdout.splitlines()[0])
    total = sum(compare(p) for p in argv)
    print(f"\nTOTAL MISMATCHES: {total}")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
