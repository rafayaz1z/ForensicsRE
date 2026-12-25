"""LAB ONLY (rx-02): what does hidden_deep.py find in ordinary programs, and how long does it take? Only read.
   py -3.14 lab/falsealarm_deep.py MAX SECONDS FOLDER...      stops starting new files after SECONDS"""
import os
import random
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, hidden_deep, pe, strings  # noqa: E402

END = [0.0]


def one(job):
    path, end = job
    if time.time() > end:
        return None
    data = Path(path).read_bytes()
    parsed = pe.parse(data) if data[:2] == b"MZ" else elf.parse(data) if data[:4] == b"\x7fELF" else None
    found = strings.extract(data)
    t = time.perf_counter()
    res = hidden_deep.decode(data, parsed, found)
    return path, len(data), time.perf_counter() - t, [(x["method"], x["confidence"], x["decoded"][:90], x["key_from"]) for x in res["texts"]], res["raw_keys_tried"], res["notes"]


if __name__ == "__main__":
    files = [os.path.join(f, n) for folder in sys.argv[3:] for f, _, names in os.walk(folder) for n in names
             if (n.lower().endswith((".exe", ".dll")) or not folder[1:2] == ":") and not os.path.islink(os.path.join(f, n))]
    files = [f for f in files if os.path.isfile(f) and 4096 < os.path.getsize(f) < 4 << 20]
    files = random.Random(2).sample(files, min(int(sys.argv[1]), len(files)))
    t, n, kinds, shown, hit, times, notes, raw = time.time(), 0, Counter(), Counter(), Counter(), [], Counter(), 0
    with ProcessPoolExecutor(min(8, os.cpu_count())) as pool:
        for r in pool.map(one, [(f, t + float(sys.argv[2])) for f in files], chunksize=4):
            if not r:
                continue
            n += 1
            times.append((r[2], r[0]))
            raw += r[4] is not None
            notes.update(x.split(":")[0] for x in r[5])
            for c in {c for _, c, _, _ in r[3]}:
                hit[c] += 1
            for method, conf, text, where in r[3]:
                kinds[method if len(method) < 40 else method[:40], conf] += 1
                shown[method[:12], conf] += 1
                if shown[method[:12], conf] <= 5:
                    print(conf, "|", method[:60], "|", text.encode("ascii", "backslashreplace").decode(), "|", where[:40], "|", os.path.basename(r[0]))
    times.sort(reverse=True)
    print(n, "files; files with a hit by confidence:", dict(hit), "; raw search in", raw, "; notes", dict(notes))
    print("kinds", kinds.most_common(12))
    print(f"seconds for one file: median {times[len(times) // 2][0]:.2f}, slowest {times[0][0]:.1f} {os.path.basename(times[0][1])}; all {time.time() - t:.0f} s")
