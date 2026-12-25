"""LAB ONLY: time every search pattern of the installed rule packs on ONE file, as the engine searches it.

Not part of the product; it changes nothing. It reads the file read-only, prints its SHA-256, and times each
unique pattern of the chosen scope with RuleSet.scan (the fast paths: plain find, whole-word find, window
search; real regexes otherwise), best of --repeat runs. Extra patterns can be added for comparison with
--extra (a JSON string spec), for example the 6d-2 onion address before it is in the pack:

    py -3.14 lab\\pattern_timing.py --extra "{\\"regex\\": \\"...\\", \\"required\\": \\".onion\\"}"

Timings depend on the PC and its load. Run with nothing else busy.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from forensicsre.engines.rules import compile_rules, load_rule_packs  # noqa: E402
from forensicsre.engines.rules.engine import MAX_SCAN  # noqa: E402

DEFAULT_FILE = (r"C:\Windows\System32\DriverStore\FileRepository"
                r"\iigd_dch.inf_amd64_6dbda5f65ac7a369\igdrcl64.dll")


def kind(rs, key):
    if key in rs.fullword:
        return "whole-word find"
    if key in rs.windows:
        return "window search"
    if rs.literals.get(key):
        return "plain find"
    return "regex"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", default=DEFAULT_FILE)
    ap.add_argument("--scope", default="pe")
    ap.add_argument("--repeat", type=int, default=3)
    ap.add_argument("--top", type=int, default=12)
    ap.add_argument("--extra", action="append", default=[], help="extra string spec (JSON), labelled EXTRA")
    args = ap.parse_args()

    with open(args.file, "rb") as fh:                      # read-only
        data = fh.read(MAX_SCAN)
    print(f"file   {args.file}\nsha256 {hashlib.sha256(data).hexdigest()}  ({len(data):,} bytes searched)")
    rs = load_rule_packs(ROOT)
    print("packs  " + ", ".join(f"{s['pack']}@{s['version']}" for s in rs.sources))
    owners = {}
    for r in rs.rules:
        if "any" in r.scope or args.scope in r.scope:
            for sid, key in r.strings.items():
                owners.setdefault(key, []).append(f"{r.meta['id']} {sid}")
    for i, spec in enumerate(args.extra):
        extra = compile_rules([{"id": f"extra{i}", "title": "t", "condition": "$a",
                                "strings": {"$a": json.loads(spec)}}])
        key = next(iter(extra.patterns))
        rs.patterns.setdefault(key, extra.patterns[key])
        rs.literals.setdefault(key, extra.literals[key])
        rs.fullword.update(extra.fullword)
        rs.windows.update(extra.windows)
        owners.setdefault(key, []).insert(0, f"EXTRA{i} {spec[:60]}")
    lowered = data.lower()
    rows = []
    for key, who in owners.items():
        best, hits = None, None
        for _ in range(args.repeat):
            start = time.perf_counter()
            hits = rs.scan(key, data, lowered)
            took = time.perf_counter() - start
            best = took if best is None else min(best, took)
        rows.append((best, kind(rs, key), len(hits[0]), who))
    rows.sort(reverse=True)
    total = sum(r[0] for r in rows)
    print(f"\n{len(rows)} patterns, {total:.2f} s in all (best of {args.repeat} each). Slowest first:\n")
    print("| Rank | Seconds | Search | Hits | Used by |")
    print("|---|---|---|---|---|")
    for rank, (sec, how, hits, who) in enumerate(rows, 1):
        mark = any(w.startswith("EXTRA") or "onion" in w for w in who) or "tor" in " ".join(who)
        if rank <= args.top or mark:
            print(f"| {rank} | {sec:.3f} | {how} | {hits} | {'; '.join(who)[:90]} |")


if __name__ == "__main__":
    main()
