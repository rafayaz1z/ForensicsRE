"""LAB ONLY: our registry log reader against rla (Eric Zimmerman, MIT licence): both put the logs into the hive, the results are compared
byte for byte after the first block (its numbers and checksum are counted by each tool in its own way).
  py -3.14 lab/oracle_hivelog.py rla.exe OUT-FOLDER HIVE [HIVE ...]     each hive with its .LOG1 and .LOG2 next to it"""
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.windows import hivelog, regf  # noqa: E402


def count(data):
    root, keys, values = regf.Hive(data).root, 0, 0
    stack = [root]
    while stack:
        k = stack.pop()
        keys += 1
        values += len(k.values())
        stack += k.subkeys()
    return keys, values


tool, out, bad = str(Path(sys.argv[1]).resolve()), Path(sys.argv[2]).resolve(), 0
for name in sys.argv[3:]:
    path = Path(name).resolve()
    raw = path.read_bytes()
    logs = [(p.name, p.read_bytes()) for p in (Path(str(path) + e) for e in (".LOG1", ".LOG2")) if p.exists()]
    start = time.time()
    ours, r = hivelog.apply(raw, logs)
    took = time.time() - start
    folder = Path(tempfile.mkdtemp(dir=out))
    run = subprocess.run([tool, "-f", str(path), "--out", str(folder), "--nop", "--co", "false"], capture_output=True, text=True, timeout=100)
    made = [p for p in folder.rglob("*") if p.is_file() and p.read_bytes()[:4] == b"regf"]
    if not made:
        print(path.parent.name, "the tool wrote no hive:", run.stdout[-600:])
        bad += 1
        continue
    theirs = made[0].read_bytes()
    a, b = ours[4096:], theirs[4096:]
    pages = [i for i in range(0, max(len(a), len(b)), 512) if a[i:i + 512] != b[i:i + 512]]
    changed = sum(raw[4096 + i:4608 + i] != a[i:i + 512] for i in range(0, len(a), 512))
    bad += bool(pages)
    print(f"{path.parent.name}/{path.name}: change sets {r['entries']}, blocks {r['blocks']}, files {r['files']}, {took:.1f} s; sizes ours {len(ours)}, tool {len(theirs)}; "
          f"512-byte pieces compared {max(len(a), len(b)) // 512}, changed by the logs {changed}, different from the tool {len(pages)}; notes {r['notes']}")
    print("   keys and values before", count(raw), "ours", count(ours), "tool", count(theirs), "| first different piece", pages[:3])
print("hives that differ:", bad)
