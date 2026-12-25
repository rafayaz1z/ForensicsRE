"""LAB ONLY (G8, re-19, in the VM): content of packed files against unrar / 7z.   python3 lab/oracle_unpack.py FILE..."""
import subprocess
import sys
import time
import zlib
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import archives  # noqa: E402

KIND = {".7z": "7z", ".rar": "rar", ".zip": "zip", ".zipx": "zip"}
total = Counter()
for path in map(Path, sys.argv[1:]):
    data, kind = path.read_bytes(), KIND[path.suffix]
    res = archives.read(data, kind)
    if not res["ok"]:
        print(f"{path.name}: not listed: {res['error']}")
        continue
    t, good, reasons, bad, size = time.monotonic(), 0, Counter(), [], 0
    for e, blob, why in archives.members(data, res, 1 << 28):
        tool = ["unrar", "p", "-inul", "-p-", str(path), e["name"]] if kind == "rar" else ["7z", "e", "-so", "-bd", "-pnone", str(path), e["name"]]
        if blob is None:
            reasons[why] += 1
            continue
        size += len(blob)
        theirs = subprocess.run(tool, capture_output=True).stdout
        if theirs == blob:
            good += 1
        else:
            bad.append((e["name"], len(blob), len(theirs), f"{zlib.crc32(blob):08x}", e["crc32"]))
    total.update(equal=good, different=len(bad), not_unpacked=sum(reasons.values()))
    print(f"{path.name}: equal {good}, different {len(bad)} {bad[:2] or ''}, not unpacked {dict(reasons) or 0}; {size} bytes, {time.monotonic() - t:.1f} s")
print(dict(total))
