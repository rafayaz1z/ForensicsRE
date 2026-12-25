"""LAB ONLY (Ubuntu VM, rx-07): encrypted archives opened by our code and by 7z or unrar, every file compared.
    python3 lab/oracle_locked.py FOLDER/out        files named PASSWORD__name; LIB__: the passwords of libarchive's own tests"""
import os
import re
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import archives, locked, resources  # noqa: E402


def one(path):
    word, name = path.name.split("__", 1)
    words = ["12345678", "password"] if word == "LIB" else [word.replace("~", " ")]
    parts = sorted(path.parent.glob(re.sub(r"part0*1\.rar$", "part*.rar", path.name.replace("[", "[[]")))) if re.search(r"part0*1\.rar$", name) else [path]
    data, starts = b"", []
    for p in parts:
        starts.append(len(data))
        data += p.read_bytes()
    kind, start = resources.content_kind(data), time.monotonic()
    res = archives.read(data, kind, starts if len(parts) > 1 else None, locked.Secrets(["not-this-one", *words]))
    c, notes = Counter(files=1), []
    mine = {e["name"]: (blob, why, e) for e, blob, why in archives.members(data, res, 1 << 28)} if res["ok"] else {}
    if not res["ok"]:
        notes.append(("list", res["error"]))
    took = time.monotonic() - start
    best = {}
    for w in words:
        with tempfile.TemporaryDirectory() as tmp:
            run = ["unrar", "x", "-idq", "-y", "-p" + w, str(path), tmp + "/"] if kind == "rar" else ["7z", "x", "-y", "-p" + w, "-o" + tmp, str(path)]
            subprocess.run(run, capture_output=True, stdin=subprocess.DEVNULL)
            theirs = {str(p.relative_to(tmp)): p.read_bytes() for p in Path(tmp).rglob("*") if p.is_file()}
            for k, v in theirs.items():
                if len(v) >= len(best.get(k, b"")):
                    best[k] = v
    for k, (blob, why, e) in mine.items():
        c["members"] += 1
        if blob is None:
            c["not opened"] += 1
            notes.append((k, why))
        elif best.get(k) == blob:
            c["same"] += 1
        elif k not in best:
            c["only ours (checksum fits)"] += 1
        else:
            c["different"] += 1
            notes.append((k, "DIFFERENT", len(blob), len(best[k])))
    bad = archives.read(data, kind, starts if len(parts) > 1 else None, locked.Secrets(["wrong"]))
    if bad["ok"]:
        c["opened with a wrong password"] += sum(b is not None and e["encrypted"] and e["size"] for e, b, _w in archives.members(data, bad, 1 << 28))
    return path.name, c, notes[:2], took, len(best)


if __name__ == "__main__":
    total = Counter()
    files = [p for p in sorted(Path(sys.argv[1]).iterdir()) if not re.search(r"part(?!0*1\.rar)\d+\.rar$", p.name)]
    with ProcessPoolExecutor(6) as pool:
        for name, c, notes, took, n in pool.map(one, files):
            total.update(c)
            if notes or took > 20 or c["opened with a wrong password"]:
                print(f"{name[:70]:70} {dict(c)} {took:.1f} s, other tool {n}", str(notes)[:330])
    print(dict(total))
