"""LAB ONLY (G8, re-09): signs in the ordinary scripts of this computer (read only).   py -3.14 lab/script_scan.py [SECONDS]"""
import os
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.document import examine, script  # noqa: E402

TOPS = (r"C:\Windows\System32\WindowsPowerShell", r"C:\Windows\diagnostics", r"C:\Windows\System32\Printing_Admin_Scripts",
        r"C:\Program Files\WindowsPowerShell", r"C:\Program Files", r"C:\Program Files (x86)")


def one(path):
    start = time.monotonic()
    try:
        data = Path(path).read_bytes()
    except OSError:
        return None
    r = examine.examine(data, "text", path) if len(data) < 2 << 20 else None
    return r and (path, script.language(path), examine.severity(r), [(s["id"], s["severity"], s["where"][:1]) for s in r["signs"]], time.monotonic() - start)


if __name__ == "__main__":
    paths, kinds = [], Counter()
    for top in TOPS:
        for d, _dirs, files in os.walk(top):
            for f in files:
                lang = script.language(f)
                if lang and kinds[lang] < 1500 and os.path.join(d, f) not in paths[-1:]:
                    kinds[lang] += 1
                    paths.append(os.path.join(d, f))
    with ProcessPoolExecutor(6) as ex:
        rows = [r for r in ex.map(one, paths, chunksize=20) if r]
    print(len(rows), "ordinary scripts", dict(kinds), "| severity", dict(Counter(r[2] for r in rows)), "| slowest", max((round(r[4], 2), r[0][-50:]) for r in rows))
    print("signs:", Counter(i for r in rows for i, _s, _w in r[3]).most_common())
    for r in [r for r in rows if r[2] == "high"][:8]:
        print("high:", r[0][-60:], [x for x in r[3] if x[1] == "high"])
