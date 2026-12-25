"""Lab oracle for gap G2 (run with the lab Python that has pefile: .venv-lab\\Scripts\\python.exe).

Picks Windows programs that import from ws2_32, wsock32 or oleaut32 BY NUMBER (found with our own reader), then compares
with pefile: (1) the import hash, (2) every name our table gave against pefile's own ordinal table (ordlookup).
Read only.   .venv-lab/Scripts/python.exe lab/oracle_ordinals.py OUT.txt [--limit N] [--seed S]
"""
import argparse
import os
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import pefile  # noqa: E402
from pefile import ordlookup  # noqa: E402
from forensicsre.engines.binary import pe  # noqa: E402

DIRS = [r"C:\Windows\System32", r"C:\Windows\SysWOW64", r"C:\Program Files", r"C:\Program Files (x86)"]


def candidates():
    for d in DIRS:
        for root, _dirs, files in os.walk(d):
            for f in files:
                if f.lower().endswith((".exe", ".dll", ".ocx", ".sys", ".cpl")):
                    yield os.path.join(root, f)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--limit", type=int, default=6000)
    ap.add_argument("--seed", type=int, default=3)
    a = ap.parse_args()
    files = sorted(candidates())
    random.Random(a.seed).shuffle(files)
    files = files[:a.limit]
    checked = with_ord = hash_equal = names_equal = names_total = 0
    hash_diff, name_diff, still_numbers = [], [], 0
    for path in files:
        try:
            if os.path.getsize(path) > 64 * 2 ** 20:
                continue
            ours = pe.parse(Path(path).read_bytes())
        except Exception:  # noqa: BLE001 - lab script: unreadable files are skipped
            continue
        if not ours.get("ok"):
            continue
        checked += 1
        named = [(e["dll"], f) for e in ours["imports"] + ours["delay_imports"] for f in e["functions"]
                 if f.get("ordinal") is not None and e["dll"].lower() in pe.ORDINAL_TABLE_DLLS]
        if not named:
            continue
        with_ord += 1
        try:
            theirs = pefile.PE(path, fast_load=True)
            theirs.parse_data_directories(directories=[1, 13])
            their_hash = theirs.get_imphash()
        except Exception as exc:  # noqa: BLE001
            hash_diff.append((path, "pefile failed", str(exc)[:60]))
            continue
        if their_hash == ours["imphash"]:
            hash_equal += 1
        else:
            hash_diff.append((path, ours["imphash_note"], their_hash, ours["imphash"]))
        for dll, f in named:
            if f.get("name_from") != "ordinal table":
                still_numbers += 1
                continue
            names_total += 1
            want = ordlookup.ordLookup(dll.lower().encode(), f["ordinal"])
            want = want.decode() if isinstance(want, bytes) else want
            if want == f["name"]:
                names_equal += 1
            else:
                name_diff.append((path, dll, f["ordinal"], f["name"], want))
    lines = [f"files read {checked} (random {a.limit}, seed {a.seed}) | with ordinal imports from ws2_32/wsock32/oleaut32: "
             f"{with_ord}",
             f"import hash equal to pefile: {hash_equal} of {with_ord}",
             f"names from our table equal to pefile's table: {names_equal} of {names_total}; numbers not in our table: "
             f"{still_numbers}",
             "", "import hash different:"] + [f"  {d}" for d in hash_diff] + ["", "name different:"] + \
            [f"  {d}" for d in name_diff[:50]]
    Path(a.out).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines[:3]))


if __name__ == "__main__":
    main()
