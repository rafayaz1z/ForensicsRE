"""LAB ONLY: function starts and recognised names in stripped static programs against their unstripped twins.
    python3 lab/oracle_functions.py FOLDER [PATTERN]      (PATTERN: only these files, for example 'a-O0-*'; made by lab/functions_samples.sh)"""
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, functions  # noqa: E402

folder, total, wrong = Path(sys.argv[1]), defaultdict(Counter), []


def plain(n):
    return re.sub(r"^(_+|libc_|GI_|nocancel_)+|@.*$", "", n).replace("_nocancel", "")


for p in sorted((folder / "stripped").glob(sys.argv[2] if len(sys.argv) > 2 else "*")):
    twin, data = (folder / p.name).read_bytes(), p.read_bytes()
    r = elf._Reader(twin, time.monotonic() + 60)
    full = elf.parse(twin)
    table, strings = next(s for s in full["sections"] if s["type"] == 2), None
    strings = full["sections"][table["link"]]
    text = [(s["addr"], s["addr"] + s["size"]) for s in full["sections"] if s["executable"]]
    import struct
    real = defaultdict(set)
    fmt = (">" if twin[5] == 2 else "<") + ("IBBHQQ" if full["bits"] == 64 else "IIIBBH")      # rx-19: big-endian MIPS too
    for t in struct.iter_unpack(fmt, twin[table["offset"]:table["offset"] + table["size"]]):
        name, info, value, size = (t[0], t[1], t[4], t[5]) if full["bits"] == 64 else (t[0], t[3], t[1], t[2])
        value -= value & (full["header"]["machine"] in (8, 40))             # an odd address marks Thumb code of ARM and microMIPS
        if (book := next((x for x in full["sections"] if x["name"] == ".opd"), None)) and book["addr"] <= value < book["addr"] + book["size"]:   # old 64-bit PowerPC: the name points to an entry that points to the code
            value = struct.unpack_from(">Q", twin, book["offset"] + value - book["addr"])[0]
        if info & 15 in (2, 10) and any(a <= value < b for a, b in text):
            real[value].add(twin[strings["offset"] + name:twin.index(b"\0", strings["offset"] + name)].decode())
    start = time.monotonic()
    got = functions.find(data, elf.parse(data))
    known = functions.recognise(got["image"], got["starts"])
    c = total[p.name.split("-", 2)[2]]
    c["files"] += 1
    c["real"] += len(real)
    c["found"] += len(set(real) & set(got["starts"]))
    c["extra"] += len(set(got["starts"]) - set(real))
    c["seconds"] += time.monotonic() - start
    for address, (names, size, _libs) in known.items():
        if address not in real:
            c["named, no function there"] += 1
        elif {plain(n) for n in names} & {plain(n) for n in real[address]}:
            c["named right"] += 1
        else:
            c["named wrong"] += 1
            wrong.append((p.name, hex(address), size, names, sorted(real[address])[:3]))
for label, c in sorted(total.items()):
    print(f"{label:14} files {c['files']} | function starts found {c['found']} of {c['real']} ({100 * c['found'] / c['real']:.1f}%), "
          f"not in the answer key {c['extra']} | named right {c['named right']}, wrong {c['named wrong']}, at no function {c['named, no function there']}"
          f" | {c['seconds'] / c['files']:.1f} s per file")
seen = set()
for w in wrong:
    if (w[3][0], w[4][0]) not in seen:
        seen.add((w[3][0], w[4][0]))
        print("WRONG", *w)
