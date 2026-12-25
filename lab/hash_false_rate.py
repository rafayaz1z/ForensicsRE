"""LAB ONLY (re-27): how often random bytes look like a table of hashed function names.   py -3.14 lab/hash_false_rate.py ROUNDS"""
import random
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import lookups  # noqa: E402


def one(seed):
    return seed, lookups._hashes(random.Random(seed).randbytes(4 << 20), {})


if __name__ == "__main__":
    t, hits = time.monotonic(), []
    with ProcessPoolExecutor(6) as pool:
        for seed, found in pool.map(one, range(int(sys.argv[1]))):
            if found:
                hits.append((seed, found))
    print(f"{sys.argv[1]} blocks of 4 MiB, with a hit: {len(hits)}, {time.monotonic() - t:.0f} s", str(hits[:3])[:600])
