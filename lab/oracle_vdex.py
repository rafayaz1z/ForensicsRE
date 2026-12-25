"""LAB ONLY (reva-more-03): real .vdex and .odex files (lab/android_image_parts.py). Judge: every DEX file carries an Adler-32 and a SHA-1 of its bytes before the system exchanged
instructions, so one wrong byte after putting them back shows; the .vdex file and the .odex file also name the check number of each DEX file.
    python3 lab/oracle_vdex.py FOLDER [WORKERS]"""
import re
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import dex, oatdex  # noqa: E402


def one(path):
    data, c, notes, t = Path(path).read_bytes(), Counter(files=1), [], time.monotonic()
    try:
        got = oatdex.read(data)
    except dex.NotReadable as exc:
        return path, "?", {"files": 1, "not read": 1}, [str(exc)], [], 0
    c.update({"DEX files": len(got["files"]), "put back": got["restored"], "methods left": got["left"], "problems": len(got["problems"])})
    notes += got["problems"]
    for name, d in got["files"]:
        good = all(d.checks.values())
        c["compact" if type(d) is not dex.Dex else "ordinary"] += 1
        c["checks fit"] += good
        n = {}
        lines = [x for x in dex.listing(d, n) if x.startswith("    // could not") or re.match(r"    [0-9a-f]{4}: \S*(-quick|no-barrier|execute-inline)", x)]
        c.update({"methods": n["with_code"], "instructions": n["instructions"], "not decoded": n["not_decoded"], "still exchanged": len(lines) - n["not_decoded"]})
        if not good or n["not_decoded"]:
            notes.append(f"{name} {d.checks} {lines[:2]}")
    return path, f"{got['kind']} {got['version']}", dict(c), notes, [*got["sums"]], time.monotonic() - t


if __name__ == "__main__":
    table, sums, slow = {}, {}, 0
    with ProcessPoolExecutor(int((sys.argv + [3])[2])) as pool:
        for path, kind, c, notes, all_sums, took in pool.map(one, sorted(map(str, Path(sys.argv[1]).glob("*.?d*")))):
            table.setdefault(kind, Counter()).update(c)
            sums[path], slow = all_sums, max(slow, took)
            if notes and sum(table[kind].values()) and table[kind]["shown"] < 4:
                table[kind]["shown"] += 1
                print(Path(path).name, kind, str(notes)[:300])
    for k, c in sorted(table.items()):
        c.pop("shown", 0)
        print(k, dict(c))
    vdex, odex = ([v for k, v in sums.items() if k.endswith(e) and v] for e in ("vdex", "odex"))
    print(".odex files", len(odex), "of them with the same check numbers as a .vdex file here", sum(v in vdex for v in odex), f"slowest {slow:.1f} s")
