"""LAB ONLY: measure why rule matching is slow on ~20 MiB files (gap G16, checkpoint 6b).

Not part of the product, and it changes no product code. It loads the
installed rule packs, reads ONE file read-only, and measures:

  1. the search patterns: how many, how many ignore case, how many search
     two forms (plain and UTF-16 "wide"), how many are plain text only;
  2. the engine's matching as installed (RuleSet.match, no time limit; since
     G6 6c Group 1 it uses the fast search) and the time of each pattern with
     the old regex search (the finditer loop the engine used before);
  3. a PROTOTYPE of the proposed speed fix: plain-text patterns searched
     with bytes.find on one lower-case copy, merged in regex order
     (leftmost first, no overlaps, first form wins at the same start),
     with the same 1,000-offset cap. Other patterns still use the regex.
     It checks that offsets and the first matched bytes are identical
     for every pattern.

Default file: the Intel graphics DLL measured in the 6a scan. Its SHA-256
is compared with the one saved by the scan when that record exists.

    py -3.14 lab\\g16_profile.py [--file PATH] [--repeat N]

Timings depend on the PC and its load. Run with nothing else busy.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from forensicsre.engines.binary import strings  # noqa: E402
from forensicsre.engines.rules import load_rule_packs  # noqa: E402
from forensicsre.engines.rules.engine import MAX_OFFSETS  # noqa: E402

DEFAULT_FILE = (r"C:\Windows\System32\DriverStore\FileRepository"
                r"\iigd_dch.inf_amd64_6dbda5f65ac7a369\igdrcl64.dll")
SCAN = ROOT / "lab" / "out" / "falsealarm-windows.jsonl"
_LITERAL = re.compile(rb"(?:\\x[0-9a-f]{2})+")
_PLAIN = re.compile(rb"^(?:\(\?:)?(?:\\x[0-9a-f]{2})+(?:\|(?:\\x[0-9a-f]{2})+)*\)?$")


def plain_forms(pattern: bytes):
    """The literal forms of a plain-text pattern, or None if it is a real regex."""
    if not _PLAIN.match(pattern):
        return None
    if pattern.startswith(b"(?:") != pattern.endswith(b")"):
        return None
    return [bytes.fromhex(m.group(0).replace(b"\\x", b"").decode()) for m in _LITERAL.finditer(pattern)]


def regex_scan(compiled, view):
    offsets, first = [], None
    for m in compiled.finditer(view):
        if first is None:
            first = m.group(0)[:64]
        offsets.append(m.start())
        if len(offsets) >= MAX_OFFSETS:
            break
    return offsets, first


def find_scan(forms, hay, view):
    """Emulate regex finditer over alternatives with bytes.find."""
    offsets, first, pos = [], None, 0
    nxt = [hay.find(f, 0) for f in forms]
    while len(offsets) < MAX_OFFSETS:
        best, best_i = -1, -1
        for i, f in enumerate(forms):
            if nxt[i] != -1 and nxt[i] < pos:
                nxt[i] = hay.find(f, pos)
            if nxt[i] != -1 and (best == -1 or nxt[i] < best):
                best, best_i = nxt[i], i
        if best == -1:
            break
        if first is None:
            first = view[best:best + len(forms[best_i])][:64]
        offsets.append(best)
        pos = best + len(forms[best_i])
    return offsets, first


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", default=DEFAULT_FILE)
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--scope", default="pe", help="pe, elf, file, or all (every pattern)")
    args = ap.parse_args()

    with open(args.file, "rb") as fh:                       # read-only
        data = fh.read()
    sha = hashlib.sha256(data).hexdigest()
    print(f"File: {args.file}\n  {len(data) / 2 ** 20:.1f} MiB, SHA-256 {sha}")
    if SCAN.exists():
        with open(SCAN, encoding="utf-8") as fh:
            saved = next((json.loads(l) for l in fh if args.file in l), None)
        if saved and saved.get("sha256"):
            print("  same file as in the 6a scan" if saved["sha256"] == sha
                  else "  WARNING: differs from the file in the 6a scan")

    rs = load_rule_packs(ROOT)
    # --scope all: every pattern in the packs (to check the prototype on all of them; the engine
    # itself searches only the patterns of rules whose scope fits the file).
    active = [r for r in rs.rules if args.scope == "all" or "any" in r.scope or args.scope in r.scope]
    keys = sorted({k for r in active for k in r.strings.values()})
    all_keys = {k for r in rs.rules for k in r.strings.values()}
    nocase = sum(1 for p, fl in keys if fl & re.IGNORECASE)
    plain = {k: plain_forms(k[0]) for k in keys}
    two = sum(1 for f in plain.values() if f and len(f) > 1)
    print(f"\nPatterns: {len(all_keys)} in all rule packs, {len(keys)} searched for scope '{args.scope}'")
    print(f"  ignore case: {nocase}; two forms (plain or wide): {two}; "
          f"plain text only: {sum(1 for f in plain.values() if f)}; real regex or wildcard hex: "
          f"{sum(1 for f in plain.values() if not f)}")

    view = data[:strings.DEFAULT_MAX_SCAN]
    for run in range(1, args.repeat + 1):
        t = time.perf_counter()
        res = rs.match(data, features={}, scope="pe" if args.scope == "all" else args.scope,
                       time_limit=10 ** 6)
        whole = time.perf_counter() - t

        old, per = {}, []
        t0 = time.perf_counter()
        for k in keys:
            t = time.perf_counter()
            old[k] = regex_scan(rs.patterns[k], view)
            per.append((time.perf_counter() - t, k))
        t_old = time.perf_counter() - t0

        new = {}
        t0 = time.perf_counter()
        lower = view.lower()                    # changes only A-Z, like re.IGNORECASE on bytes
        for k in keys:
            forms = plain[k]
            if forms is None:
                new[k] = regex_scan(rs.patterns[k], view)
            elif k[1] & re.IGNORECASE:
                new[k] = find_scan([f.lower() for f in forms], lower, view)
            else:
                new[k] = find_scan(forms, view, view)
        t_new = time.perf_counter() - t0

        same = sum(1 for k in keys if old[k] == new[k])
        print(f"\nRun {run}:")
        print(f"  RuleSet.match, engine as installed (no time limit): {whole:.1f} s, truncated={res['truncated']}")
        print(f"  old search (regex for every pattern): {t_old:.1f} s")
        print(f"  fast search (prototype, find):        {t_new:.1f} s")
        print(f"  identical offsets and first match: {same} of {len(keys)} patterns")
        for k in keys:
            if old[k] != new[k]:
                print(f"    DIFFERENT: {k[0][:60]!r}")
        print("  slowest patterns with the old search:")
        for sec, k in sorted(per, reverse=True)[:5]:
            print(f"    {sec:.2f} s  {k[0][:70].decode('ascii', 'replace')}")


if __name__ == "__main__":
    main()
