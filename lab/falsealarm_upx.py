"""LAB ONLY (Windows): how often does our UPX header reader find a header in ordinary Windows programs?
Every hit is listed with the file's section names (UPX-packed programs normally have UPX0/UPX1). Read only.
    py -3.14 lab/falsealarm_upx.py OUT.txt [--limit N] [--seed S]
"""
import os
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import pe, upx  # noqa: E402

DIRS = [r"C:\Windows\System32", r"C:\Windows\SysWOW64", r"C:\Program Files", r"C:\Program Files (x86)"]


def main():
    out = sys.argv[1]
    limit = int(sys.argv[sys.argv.index("--limit") + 1]) if "--limit" in sys.argv else 5000
    seed = int(sys.argv[sys.argv.index("--seed") + 1]) if "--seed" in sys.argv else 5
    files = [os.path.join(r, f) for d in DIRS for r, _d, fs in os.walk(d) for f in fs
             if f.lower().endswith((".exe", ".dll", ".sys"))]
    random.Random(seed).shuffle(files)
    n, hits = 0, []
    for path in files[:limit]:
        try:
            if os.path.getsize(path) > 64 << 20:
                continue
            data = Path(path).read_bytes()
        except OSError:
            continue
        n += 1
        h = upx.find(data)
        if h:
            secs = [s["name"] for s in pe.parse(data).get("sections", [])]
            hits.append(f"{path}: {h['format']} {h['method']} v{h['version']} sections {secs}")
    text = f"files read {n} (random {limit}, seed {seed}), UPX header found in {len(hits)}\n" + "\n".join(hits) + "\n"
    Path(out).write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
