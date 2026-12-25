"""LAB ONLY (reva-final-10, G9/G5): what does the search far into big ordinary files report? py -3.14 lab/falsealarm_far.py MOST FOLDER..."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import hidden_far, pe  # noqa: E402

files = [f for d in sys.argv[2:] for f in sorted(Path(d).iterdir()) if f.suffix.lower() in (".dll", ".exe") and f.stat().st_size > 9 << 20][:int(sys.argv[1])]
n = 0
for f in files:
    data, start = f.read_bytes(), time.monotonic()
    got = hidden_far.search(data, pe.parse(data, 20))
    rows = got["xor"] + got["texts"]
    n += bool(rows)
    print(f.name, len(data) >> 20, "MiB", round(time.monotonic() - start, 1), "s", "language to", got["language_to"] >> 20, len(rows), [(hex(x["offset"]), x.get("method", x.get("key")), x["decoded"][:60]) for x in rows[:3]], flush=True)
print("files", len(files), "with a text", n)
