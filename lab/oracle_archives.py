"""LAB ONLY (G8, re-09): our 7z and RAR readers against 7z and unrar.   python3 lab/oracle_archives.py FILE...
Compared: names, sizes, folders, CRC-32, encrypted; for 7z also the content (the original files under in/ are the answer)."""
import hashlib
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import sevenzip  # noqa: E402

try:
    from forensicsre.engines.binary import rar
except ImportError:
    rar = None
PASSWORD = "geheim"


def by_7z(path):
    r = subprocess.run(["7z", "l", "-slt", "-sccUTF-8", f"-p{PASSWORD}", str(path)], capture_output=True, text=True)
    rows, row = [], None
    for line in r.stdout.split("----------\n", 1)[-1].splitlines():
        key, _, value = line.partition(" = ")
        if key == "Path":
            row = {}
            rows.append(row)
        if row is not None:
            row[key.strip()] = value.strip()
    return {x["Path"]: (int(x.get("Size") or 0), x.get("Folder") == "+" or x.get("Attributes", "").startswith("D"),
                        (x.get("CRC") or "").lower() or None, x.get("Encrypted") == "+") for x in rows}


total = wrong = 0
for path in map(Path, sys.argv[1:]):
    data, start = path.read_bytes(), time.monotonic()
    reader = sevenzip if path.suffix == ".7z" else rar
    res = reader.read(data)
    if not res["ok"]:
        print(f"{path.name}: not read: {res['error']}")
        continue
    ours = {e["name"]: (e["size"], e["is_folder"], e["crc32"], e["encrypted"]) for e in res["entries"]}
    theirs, text = by_7z(path), ""
    bad = [(n, ours.get(n), theirs.get(n)) for n in sorted(set(ours) | set(theirs)) if ours.get(n) != theirs.get(n)]
    total += 4 * len(theirs)
    wrong += len(bad)
    got = same = 0
    reasons = set()
    for e, blob, why in reader.members(data, res):
        if blob is None:
            reasons.add(why)
            continue
        got += 1
        origin = path.parent / ("in" if reader is sevenzip else ".") / e["name"]
        if origin.is_file():
            same += hashlib.sha256(origin.read_bytes()).digest() == hashlib.sha256(blob).digest()
    print(f"{path.name}: {len(theirs)} entries, {len(bad)} different; content read {got}, equal to the original {same}"
          f"{'; not read: ' + '; '.join(sorted(reasons)) if reasons else ''}; {time.monotonic() - start:.1f} s", bad[:3] or "")
print(f"TOTAL {total} fields, entries that differ: {wrong}")
