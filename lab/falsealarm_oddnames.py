"""LAB ONLY: list the odd section names behind `odd_section_name` (gap G6, checkpoint 6b).

Not part of the product. Re-creates lab/out/oddnames.json, which
lab/falsealarm_simulate.py reads.

Inputs:
  lab/out/falsealarm-windows.jsonl   saved results of lab/falsealarm_scan.py
  the files it names                 only those with an `odd_section_name` anomaly

Safety: each file is only OPENED FOR READING. Before its names are used,
its SHA-256 must equal the one saved by the scan; a file that changed since
the scan (for example after a Windows update) is skipped and counted, never
mixed into the numbers.

A name is "odd" by the same test the PE parser uses (not in
pe.KNOWN_SECTIONS and not a packer name in pe.PACKER_SECTIONS).

    py -3.14 lab\\falsealarm_oddnames.py [--out FILE]

Output (JSON):
  files     number of files with at least one odd name
  counts    [name, files with that name], most common first
  examples  {name: first two file paths}
  per_file  {path: sorted list of its odd names}
  skipped   files left out, with the reason
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from forensicsre.engines.binary import pe  # noqa: E402  (read-only use of the parser)

OUT_DIR = ROOT / "lab" / "out"
SCAN = OUT_DIR / "falsealarm-windows.jsonl"


def odd_names(parsed: dict) -> list:
    names = set()
    for s in parsed.get("sections", []):
        low = s["name"].lower()
        if low not in pe.PACKER_SECTIONS and low not in pe.KNOWN_SECTIONS:
            names.add(s["name"])
    return sorted(names)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scan", default=str(SCAN))
    ap.add_argument("--out", default=str(OUT_DIR / "oddnames.json"))
    args = ap.parse_args()

    recs = []
    with open(args.scan, encoding="utf-8") as fh:
        for line in fh:
            r = json.loads(line)
            if r.get("status") == "analyzed" and any(a["id"] == "odd_section_name" for a in r["anomalies"]):
                recs.append(r)

    per_file, skipped = {}, []
    for r in recs:
        try:
            with open(r["path"], "rb") as fh:          # read-only
                data = fh.read()
        except OSError as err:
            skipped.append({"path": r["path"], "reason": f"could not open: {err.strerror or err}"})
            continue
        if hashlib.sha256(data).hexdigest() != r["sha256"]:
            skipped.append({"path": r["path"], "reason": "changed since the scan (SHA-256 differs)"})
            continue
        names = odd_names(pe.parse(data))
        if not names:
            skipped.append({"path": r["path"], "reason": "no odd name found when read again"})
            continue
        per_file[r["path"]] = names

    counts = Counter(n for names in per_file.values() for n in names)
    examples = {}
    for path, names in per_file.items():
        for n in names:
            examples.setdefault(n, [])
            if len(examples[n]) < 2:
                examples[n].append(path)
    result = {"files": len(per_file), "counts": [[n, c] for n, c in counts.most_common()],
              "examples": examples, "per_file": per_file, "skipped": skipped}
    Path(args.out).write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")

    print(f"Files with odd_section_name in the scan: {len(recs)}")
    print(f"Read again and used: {len(per_file)}; skipped: {len(skipped)}")
    for s in skipped[:10]:
        print(f"   skipped {s['path']}: {s['reason']}")
    print(f"Different odd names: {len(counts)}")
    print("Top 20: " + ", ".join(f"{n} {c}" for n, c in counts.most_common(20)))
    print(f"Wrote {args.out}")


if __name__ == "__main__":
    main()
