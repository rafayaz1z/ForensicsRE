"""LAB ONLY (re-27): which ordinary programs of this computer are called a package? Files are only read.   py -3.14 lab/falsealarm_packages.py FOLDER MAXFILES"""
import os
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import packages, pe  # noqa: E402


def one(path):
    try:
        data = Path(path).read_bytes()
        res = packages.read(data, pe.parse(data))
        return path, res and (res["kind"], res["opened"], len(res["entries"]))
    except OSError:
        return path, "not readable"


if __name__ == "__main__":
    files = []
    for folder, _, names in os.walk(sys.argv[1]):
        files += [os.path.join(folder, n) for n in names if n.lower().endswith((".exe", ".dll"))]
        if len(files) > int(sys.argv[2]) * 3:
            break
    files = [f for f in files if os.path.getsize(f) < 20 << 20][:int(sys.argv[2])]
    t, seen = time.monotonic(), Counter()
    with ProcessPoolExecutor(6) as pool:
        for path, found in pool.map(one, files, chunksize=20):
            seen[found if isinstance(found, str) else "recognised" if found else "no package"] += 1
            if found and not isinstance(found, str):
                print(path, found)
    print(dict(seen), f"{time.monotonic() - t:.0f} s")
