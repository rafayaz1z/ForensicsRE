"""LAB ONLY (re-32): page hashes of the signed programs in folders. Only read.   py -3.14 lab/page_hashes.py FOLDER..."""
import os
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import authenticode, pe  # noqa: E402


def one(path):
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        return path, type(exc).__name__, None
    r = authenticode.check(data, pe.parse(data)) if data[:2] == b"MZ" else None
    return path, (r or {}).get("status"), (r or {}).get("pages")


if __name__ == "__main__":
    files = [os.path.join(f, n) for folder in sys.argv[1:] for f, _, names in os.walk(folder) for n in names if n.lower().endswith((".exe", ".dll", ".sys", ".efi"))]
    files = [f for f in files if os.path.getsize(f) < 20 << 20]
    t, c, pages = time.monotonic(), Counter(), 0
    with ProcessPoolExecutor(8) as pool:
        for path, status, p in pool.map(one, files, chunksize=8):
            good = p and "not_read" not in p and p["equal"] == p["pages"] and not p["table_only"] and p["end_fits"]
            c[status, "no page hashes" if not p else "not read" if "not_read" in p else "all pages fit" if good else "DIFFERS"] += 1
            pages += p["equal"] if p and "equal" in p else 0
            if p and not good:
                print(path, status, {k: (v if not isinstance(v, list) else (len(v), v[:3])) for k, v in p.items()})
    print(len(files), "files", dict(c), "pages equal:", pages, f"{time.monotonic() - t:.0f} s")
