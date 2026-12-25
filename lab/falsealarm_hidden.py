"""Lab only: how often does the hidden-text decoder fire on ordinary Windows programs (gap G5)? Read only, never run.

    py -3.14 lab/falsealarm_hidden.py OUT.jsonl --limit 3000 --seed 2 [FOLDER ...]
"""
import argparse
import json
import os
import random
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
SUFFIXES = (".exe", ".dll", ".sys", ".cpl", ".scr", ".ocx")


def one(path):
    from forensicsre.engines.binary import hidden, pe, strings
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        return {"path": path, "skip": type(exc).__name__}
    if len(data) > 64 * 1024 * 1024 or not pe.is_pe(data):
        return {"path": path, "skip": "large" if len(data) > 64 * 1024 * 1024 else "not PE"}
    t = time.monotonic()
    r = hidden.decode(data, strings.extract(data))
    f = hidden.finding(r)
    return {"path": path, "size": len(data), "seconds": round(time.monotonic() - t, 2), "b64": len(r["base64"]),
            "b64_not_text": r["base64_not_text"], "xor": len(r["xor"]), "severity": f and f["severity"],
            "notes": r["notes"], "xor_samples": [[x["key"], x["decoded"][:120]] for x in r["xor"][:5]],
            "b64_samples": [[x["content"], x["decoded"][:120], sorted(x["kinds"])] for x in r["base64"][:5]]}


def main():
    a = argparse.ArgumentParser()
    a.add_argument("out"), a.add_argument("folders", nargs="*", default=[r"C:\Windows\System32", r"C:\Windows\SysWOW64", r"C:\Program Files", r"C:\Program Files (x86)"])
    a.add_argument("--limit", type=int, default=3000), a.add_argument("--seed", type=int, default=2)
    a = a.parse_args()
    files = [os.path.join(d, f) for top in a.folders for d, _, fs in os.walk(top) for f in fs if f.lower().endswith(SUFFIXES)]
    random.Random(a.seed).shuffle(files)
    with ProcessPoolExecutor(4) as pool, open(a.out, "x", encoding="utf-8", newline="\n") as fh:
        rows = []
        for row in pool.map(one, files[:a.limit], chunksize=4):
            rows.append(row)
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    done = [r for r in rows if "skip" not in r]
    n = len(done)
    pct = lambda k: f"{k} of {n} ({100 * k / n:.1f} %)"
    print(f"files chosen {len(rows)} of {len(files)}, analyzed {n}, skipped {dict(Counter(r['skip'] for r in rows if 'skip' in r))}")
    print("finding at all:", pct(sum(bool(r["severity"]) for r in done)), "| low:", pct(sum(r["severity"] == "low" for r in done)))
    print("base64 text:", pct(sum(r["b64"] > 0 for r in done)), "| XOR hits:", pct(sum(r["xor"] > 0 for r in done)),
          "| XOR hits in all:", sum(r["xor"] for r in done), "| keys:", Counter(k for r in done for k, _ in r["xor_samples"]).most_common(8))
    secs = sorted(r["seconds"] for r in done)
    print(f"seconds per file: median {secs[n // 2]}, 99 % {secs[int(n * .99)]}, max {secs[-1]}; notes {Counter(x for r in done for x in r['notes']).most_common(3)}")


if __name__ == "__main__":
    main()
