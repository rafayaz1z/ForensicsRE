"""LAB ONLY (re-26, in the VM): split archives against unrar / 7z, part groups taken from the file names.   python3 lab/oracle_volumes.py FOLDER"""
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import archives, resources, volumes  # noqa: E402

folder, total = Path(sys.argv[1]), Counter()
names = sorted(p.name for p in folder.iterdir() if p.suffix != ".uu")
for name in names:
    g = volumes.group(name, names)
    if g is None:
        g = {"way": "one", "parts": [name], "missing": [], "main": name}
        if name.rsplit(".", 1)[-1] not in ("rar", "zip", "7z", "zipx"):
            continue
    if g["main"] != name:
        continue
    blobs = [(folder / p).read_bytes() for p in g["parts"]]
    data, starts = b"".join(blobs), [sum(map(len, blobs[:i])) for i in range(len(blobs))]
    kind = resources.content_kind(data[:1 << 20])
    if kind not in archives.KINDS:
        print(name, "content", kind)
        total["no archive"] += 1
        continue
    res = archives.read(data, kind, starts if len(blobs) > 1 and g["way"] != "cut" else None)
    if not res["ok"]:
        print(f"{name}: not listed: {res['error']}")
        total["not listed"] += 1
        continue
    t, good, bad, reasons = time.monotonic(), 0, [], Counter()
    for e, blob, why in archives.members(data, res, 1 << 28):
        if blob is None:
            reasons[why] += 1
            continue
        first = str(folder / name)
        tool = ["unrar", "p", "-inul", "-p-", first, e["name"]] if kind == "rar" and g["way"] != "cut" else ["7z", "e", "-so", "-bd", "-pnone", first, e["name"]]
        theirs = subprocess.run(tool, capture_output=True).stdout
        if theirs == blob:
            good += 1
        else:
            bad.append((e["name"], len(blob), len(theirs)))
    total.update(equal=good, different=len(bad), not_unpacked=sum(reasons.values()))
    print(f"{name} ({len(blobs)} parts): equal {good}, different {bad[:3] or 0}, not unpacked {dict(reasons) or 0}, {time.monotonic() - t:.1f} s")
print(dict(total))
