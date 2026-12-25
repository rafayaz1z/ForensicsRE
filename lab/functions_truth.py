"""LAB ONLY (reva-more-05): the answer key of a test sample: every function symbol of the program before 'strip', as
"address name ..." lines (the same reading as lab/oracle_functions.py), and the stripped twin packed with xz.
    python3 -I lab/functions_truth.py FOLDER NAME OUTFOLDER      (FOLDER made by lab/functions_samples_cross.py)"""
import lzma
import struct
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf  # noqa: E402

folder, name, out = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
twin = (folder / name).read_bytes()
full = elf.parse(twin)
table = next(s for s in full["sections"] if s["type"] == 2)
strings = full["sections"][table["link"]]
text = [(s["addr"], s["addr"] + s["size"]) for s in full["sections"] if s["executable"]]
real = defaultdict(set)
fmt = (">" if twin[5] == 2 else "<") + ("IBBHQQ" if full["bits"] == 64 else "IIIBBH")
for t in struct.iter_unpack(fmt, twin[table["offset"]:table["offset"] + table["size"]]):
    at, info, value, _size = (t[0], t[1], t[4], t[5]) if full["bits"] == 64 else (t[0], t[3], t[1], t[2])
    value -= value & (full["header"]["machine"] in (8, 40))
    if info & 15 in (2, 10) and any(a <= value < b for a, b in text):
        real[value].add(twin[strings["offset"] + at:twin.index(b"\0", strings["offset"] + at)].decode())
out.mkdir(parents=True, exist_ok=True)
short = name.split("-", 2)[2]
(out / f"{short}.txt").write_text("".join(f"{a:x} {' '.join(sorted(n))}\n" for a, n in sorted(real.items())), encoding="utf-8")
(out / f"{short}.xz").write_bytes(lzma.compress((folder / "stripped" / name).read_bytes(), preset=9 | lzma.PRESET_EXTREME))
print(short, len(real), "functions in the answer key")
