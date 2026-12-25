"""LAB ONLY (rx-03): compares the names we find with the list lab/seedhash_samples.sh planted.   python3 lab/oracle_seedhash.py FOLDER [WORKERS] [PATTERN]"""
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, lookups, pe  # noqa: E402


def one(path):
    data = Path(path).read_bytes()
    parsed = (elf if data[:4] == b"\x7fELF" else pe).parse(data)
    t = time.monotonic()
    got = lookups.scan(data, parsed)
    return path, {x["name"] for g in got["hashed"] for x in g["names"]}, [g["way"] for g in got["hashed"]], time.monotonic() - t, got["notes"]


if __name__ == "__main__":
    truth = {r[0]: r for r in (line.split("\t") for line in Path(sys.argv[1], "truth.tsv").read_text().splitlines())}
    table, shown, slow = {}, 0, 0.0
    with ProcessPoolExecutor(int((sys.argv + [5])[2])) as pool:
        for path, names, ways, took, notes in pool.map(one, sorted(map(str, Path(sys.argv[1]).glob((sys.argv + [5, "*.prog"])[3] if len(sys.argv) > 3 else "*.prog"))), chunksize=8):
            b, O, kind = Path(path).stem.split("-", 2)
            _, way, start, end, want = truth[b]
            want = set(want.split(","))
            c = table.setdefault(("Windows " if b[0] == "w" else "Linux ") + kind, Counter())
            c["programs"] += 1
            c["names"] += len(want)
            c["names found"] += len(want & names)
            c["wrong names"] += len(names - want)
            value = start if int(end, 16) == 0 else end
            c["start value or XOR number right"] += any(way in w and (value in w or value == "0x0" and "start value 0x" not in w) for w in ways)
            slow = max(slow, took)
            if want - names or names - want:
                shown += 1
                if shown < 30:
                    print(Path(path).name, way, start, end, "missed", sorted(want - names)[:4], "of", len(want), "wrong", sorted(names - want)[:4], ways[:2], notes[-1:])
    for kind, c in sorted(table.items()):
        print(kind, dict(c))
    print(f"slowest {slow:.1f} s")
