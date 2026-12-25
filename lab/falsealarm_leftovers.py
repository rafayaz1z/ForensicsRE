"""LAB ONLY (re-24): how often the new decoders and hash ways fire on ordinary programs. Reads only, stops after about a minute.
    py -3.14 lab/falsealarm_leftovers.py"""
import os
import random
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import hidden, lookups, strings  # noqa: E402


def one(path):
    try:
        data = Path(path).read_bytes()
    except OSError:
        return path, None, None
    return path, [(x["way"], x["decoded"][:70]) for x in hidden._other(data, strings.extract(data)["strings"])], \
        [(g["way"], [x["name"] for x in g["names"]][:6]) for g in lookups._hashes(data, {}) if g["way"] in lookups.MORE_HASHES]


if __name__ == "__main__":
    files = [str(p) for root in (r"C:\Windows\System32", r"C:\Program Files") for p in Path(root).rglob("*") if p.suffix.lower() in (".exe", ".dll")]
    random.Random(24).shuffle(files)
    files, start, count, ways, shown = [f for f in files if os.access(f, os.R_OK) and os.path.getsize(f) < 6e6], time.monotonic(), 0, Counter(), Counter()
    with ProcessPoolExecutor(6) as pool:
        for at in range(0, len(files), 120):
            if time.monotonic() - start > 50:
                break
            for path, other, hashes in pool.map(one, files[at:at + 120], chunksize=10):
                if other is None:
                    continue
                count += 1
                for way in {w for w, _ in other} | {w for w, _ in hashes}:
                    ways[way] += 1
                for hit in other + hashes:
                    shown[hit[0]] += 1
                    if shown[hit[0]] <= 8:
                        print(f"  {hit[0]}: {hit[1]!r}  {os.path.basename(path)}".encode("ascii", "replace").decode())
    print(f"{count} programs; programs with a hit: {dict(ways)}")
