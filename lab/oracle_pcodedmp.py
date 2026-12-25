"""LAB ONLY (re-25): our P-code lines against the printed output of pcodedmp (GPL; run as a program, nothing of it is used in the product).
    python3 lab/oracle_pcodedmp.py PCODEDMP-PYTHON FILE...      (PCODEDMP-PYTHON: the Python that has pcodedmp)
pcodedmp prints "Line #n:" and then one instruction per row. Compared: number of instructions, names and numbers, and whether the names of the
instructions always go together (one of ours with one of theirs)."""
import collections
import io
import re
import subprocess
import sys
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.document import ole, vba  # noqa: E402


def theirs(path):
    run = subprocess.run([sys.argv[1], "-m", "pcodedmp.pcodedmp", "-d", str(path)], capture_output=True, text=True, errors="replace")
    mods, now, line = collections.OrderedDict(), None, None
    for row in run.stdout.splitlines():
        m = re.match(r"^(\S.*?) - (\d+) bytes$", row)
        if m:
            now = mods.setdefault(m[1].rsplit("/", 1)[-1], [])
        elif re.match(r"^Line #\d+:", row) and now is not None:
            line = []
            now.append(line)
        elif row.startswith("\t") and line is not None:
            line.append(row.strip())
        elif line and row.strip():
            line[-1] += "\n" + row                      # a text with a line end inside
    return mods, run.stderr.strip().splitlines()[-1:]


wrong_files = collections.defaultdict(lambda: [0, 0])
pairs, total, shown = collections.defaultdict(collections.Counter), collections.Counter(), 0
paths = list(map(Path, sys.argv[2:]))
with ThreadPoolExecutor(4) as pool:
    answers = list(pool.map(theirs, paths))
for path, (mods, err) in zip(paths, answers):
    data = path.read_bytes()
    parts = [data]
    if data[:2] == b"PK":
        z = zipfile.ZipFile(io.BytesIO(data))
        parts = [z.read(n) for n in z.namelist() if n.lower().endswith("vbaproject.bin")]
    ours = {}
    for part in parts:
        res = vba.read(ole.Ole(part))
        for m in res["modules"] if res else ():
            if m["compiled"]:
                ours[m["name"]] = m["compiled"]["steps"]
    if err and not mods:
        print(path.name, "pcodedmp:", err)
    for name, steps in ours.items():
        other = mods.get(name)
        if other is None:
            total["modules not in pcodedmp's output"] += 1
            continue
        total["modules"] += 1
        if len(other) != len(steps):
            total["modules with another number of lines"] += 1
            print(path.name, name, "lines", len(steps), len(other))
        for a, b in zip(steps, other):
            total["lines"] += 1
            if len(a) != len(b):
                total["lines with another number of instructions"] += 1
                if shown < 12:
                    shown += 1
                    print(path.name, name, a, b)
                continue
            for x, y in zip(a, b):
                total["instructions"] += 1
                pairs[x.split(" ")[0]][re.split(r"[ \t]", y)[0]] += 1
                word = re.match(r"(?:get|store|set|call|get-member|store-member|get-with-arguments|call-member) (\w+)", x)
                if word and not word[1].startswith("built-in"):
                    total["names"] += 1
                    good = word[1].lower() in y.lower()
                    total["names different"] += not good
                    wrong_files[path.name][good] += 1
                    if not good and shown < 20:
                        shown += 1
                        print("NAME", path.name, name, x, "|", y)
print(dict(total))
print("files: all names equal", sum(not v[0] for v in wrong_files.values()), "| some different", {k: v for k, v in wrong_files.items() if v[0]})
print("one of ours with more than one of theirs:", {k: dict(v) for k, v in pairs.items() if len(v) > 1})
back = collections.defaultdict(set)
for k, v in pairs.items():
    for y in v:
        back[y].add(k)
print("one of theirs with more than one of ours:", {k: sorted(v) for k, v in back.items() if len(v) > 1})
print(len(pairs), "of our names, pairs:", " ".join(f"{k}={'/'.join(v)}" for k, v in sorted(pairs.items())))
