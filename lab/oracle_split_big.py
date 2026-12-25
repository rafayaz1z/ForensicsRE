"""LAB ONLY (rx-11, G9): members of a split archive, read by our own code from the parts where they lie, against Python's zipfile on the uncut file (ZIP).
    py -3.14 lab/oracle_split_big.py KIND PART001 [WHOLE.zip]      prints name, size, CRC, SHA-256 of every member and compares them"""
import hashlib
import mmap
import sys
import time
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from forensicsre.engines.binary import archives, sevenzip, volumes  # noqa: E402

for limit in [n for n in dir(sevenzip) if n.startswith("MAX") and 1 << 24 < getattr(sevenzip, n) < 1 << 30]:
    setattr(sevenzip, limit, 1 << 30)                                     # the product stops at 256 MiB for one member
for f in vars(sevenzip).values():
    if getattr(f, "__defaults__", None):
        f.__defaults__ = tuple(1 << 30 if v == 256 << 20 else v for v in f.__defaults__)
kind, first = sys.argv[1], Path(sys.argv[2])
files = [open(p, "rb") for p in sorted(first.parent.glob(first.name[:-3] + "*"))]
parts = [mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) for f in files]
data, start = volumes.Joined(parts), time.time()
res = archives.read(data, kind)
ours = {}
for entry, content, why in archives.members(data, res, 1 << 30):
    ours[entry["name"]] = (len(content), zlib.crc32(content), hashlib.sha256(content).hexdigest()) if content is not None else why
print(len(parts), "parts,", len(data), "bytes,", round(time.time() - start), "s")
for name, v in ours.items():
    print(" ", name, v if not isinstance(v, tuple) else (v[0], f"{v[1]:08X}", v[2]))
if len(sys.argv) > 3:
    with zipfile.ZipFile(sys.argv[3]) as z:
        theirs = {n: (len(b := z.read(n)), zlib.crc32(b), hashlib.sha256(b).hexdigest()) for n in z.namelist()}
    print("same", sum(ours.get(n) == v for n, v in theirs.items()), "of", len(theirs))
