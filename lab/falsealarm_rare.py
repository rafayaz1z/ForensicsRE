"""LAB ONLY (re-30): what do the rarer ways of writing and the 64-bit function numbers find in ordinary programs? Only read.   py -3.14 lab/falsealarm_rare.py MAX FOLDER..."""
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
    data = Path(path).read_bytes()
    other = hidden._other(data, strings.extract(data)["strings"])
    return path, [(x["way"], x["decoded"][:70]) for x in other], [(g["way"], len(g["names"])) for g in lookups._hashes(data, {}) if "64" in g["way"]]


if __name__ == "__main__":
    files = [os.path.join(f, n) for folder in sys.argv[2:] for f, _, names in os.walk(folder) for n in names if n.lower().endswith((".exe", ".dll"))]
    files = [f for f in files if os.path.getsize(f) < 3 << 20]
    files = random.Random(30).sample(files, min(int(sys.argv[1]), len(files)))
    t, ways, numbers, shown = time.monotonic(), Counter(), 0, Counter()
    with ProcessPoolExecutor(8) as pool:
        for path, other, hashed in pool.map(one, files, chunksize=8):
            ways.update(w for w, _ in other)
            numbers += bool(hashed)
            for w, text in other:
                shown[w] += 1
                if shown[w] <= 4:
                    print(w, "|", text.encode("ascii", "backslashreplace").decode(), "|", os.path.basename(path))
            if hashed:
                print("64-bit numbers", hashed, path)
    print(len(files), "programs;", dict(ways), "; with 64-bit numbers:", numbers, f"; {time.monotonic() - t:.0f} s")
