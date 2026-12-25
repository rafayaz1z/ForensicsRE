"""LAB ONLY (rx-03): names with an own start value in ordinary programs (a hit there is most likely wrong).   py -3.14 lab/falsealarm_seedhash.py MAX SECONDS FOLDER..."""
import os
import random
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, lookups, pe, seedhash  # noqa: E402


def one(job):
    path, until = job
    if time.time() > until:
        return None
    try:
        data = Path(path).read_bytes()
        parsed = (elf if data[:4] == b"\x7fELF" else pe).parse(data)
        if not parsed.get("ok") or (parsed.get("clr") or {}).get("valid"):
            return None
    except (OSError, ValueError):
        return None
    t, notes = time.monotonic(), []
    got = seedhash.scan(data, parsed, lookups.known_names(), notes)
    return path, time.monotonic() - t, [(g["way"], sorted({n["name"] for n in g["names"]})[:8]) for g in got], any("time limit" in n for n in notes)


if __name__ == "__main__":
    files = []
    for folder in sys.argv[3:]:
        for at, _dirs, names in os.walk(folder):
            for n in names:
                p = os.path.join(at, n)
                try:
                    if not os.path.islink(p) and 4096 < os.path.getsize(p) < 8 << 20 and open(p, "rb").read(4)[:2] in (b"MZ", b"\x7fE"):
                        files.append(p)
                except OSError:
                    pass
                if len(files) > 4000:
                    break
    random.Random(3).shuffle(files)
    until = time.time() + int(sys.argv[2])
    with ProcessPoolExecutor(int(os.environ.get("WORKERS", 2))) as pool:
        done = [r for r in pool.map(one, [(f, until) for f in files[:int(sys.argv[1])]]) if r]
    times = sorted(r[1] for r in done)
    for r in done:
        for way, names in r[2]:
            print(Path(r[0]).name, way, names)
    print(f"{len(done)} programs, with a hit: {sum(bool(r[2]) for r in done)}, time limit reached: {sum(r[3] for r in done)}; seconds: median {times[len(times) // 2]:.2f}, slowest {times[-1]:.1f}")
