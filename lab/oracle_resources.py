"""Lab only: compare our PE resources with pefile (every resource: type, name, language, size, SHA-256), and count types.

    .venv-lab/Scripts/python.exe lab/oracle_resources.py OUT.jsonl --limit 3000 --seed 1 [FOLDER ...]
    .venv-lab/Scripts/python.exe lab/oracle_resources.py OUT.jsonl --samples DIR     also save up to 40 samples of each
                                                         content kind (for `file --mime-type` in the Ubuntu VM)

Files are opened for reading only, never run. pefile is an answer key, never part of the product.
"""
import argparse
import hashlib
import json
import os
import random
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
SUFFIXES = (".exe", ".dll", ".sys", ".cpl", ".scr", ".ocx", ".mui")


def theirs(data):
    import pefile
    p = pefile.PE(data=data, fast_load=True)
    p.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
    out = []
    key = lambda e: str(e.name) if e.name is not None else e.struct.Id
    for t in getattr(p, "DIRECTORY_ENTRY_RESOURCE", None).entries if hasattr(p, "DIRECTORY_ENTRY_RESOURCE") else []:
        for n in t.directory.entries:
            for lang in n.directory.entries:
                s = lang.data.struct
                try:
                    blob = p.get_data(s.OffsetToData, s.Size) if s.Size else b""
                except pefile.PEFormatError:
                    blob = None
                out.append([key(t), key(n), key(lang), s.Size, blob and hashlib.sha256(blob[:s.Size]).hexdigest()])
    return out


def one(path):
    from forensicsre.engines.binary import pe, resources
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        return {"path": path, "skip": type(exc).__name__}
    if len(data) > 64 * 1024 * 1024 or not pe.is_pe(data):
        return {"path": path, "skip": "large" if len(data) > 64 * 1024 * 1024 else "not PE"}
    back = {v: k for k, v in pe.RESOURCE_TYPES.items()}
    parsed = pe.parse(data, 60)
    found = resources.examine(data, parsed)
    ours = [[back.get(x["type"], x["type"]), x["name"], x["lang"], x["size"], x["sha256"] if x["size"] else None]
            for x in found["items"]]
    try:
        want = theirs(data)
    except Exception as exc:
        return {"path": path, "skip": f"pefile {type(exc).__name__}"}
    want = [w[:4] + [w[4] or None] for w in want]
    cut = sum(x["cut"] for x in found["items"])
    diff = [[a, b] for a, b in zip(ours, want) if a != b][:5] or ([["count", len(ours), len(want)]] if len(ours) != len(want) else [])
    return {"path": path, "resources": len(ours), "cut": cut, "diff": diff, "not_examined": found["not_examined"],
            "kinds": Counter(x["content"] for x in found["items"]), "notable": resources.count_text(found),
            "where": [[x["content"], x["offset"], x["stored"], str(x["type"])] for x in found["items"] if x["stored"]][:400]}


def main():
    a = argparse.ArgumentParser()
    a.add_argument("out"), a.add_argument("folders", nargs="*", default=[r"C:\Windows\System32", r"C:\Windows\SysWOW64", r"C:\Program Files", r"C:\Program Files (x86)"])
    a.add_argument("--limit", type=int, default=3000), a.add_argument("--seed", type=int, default=1), a.add_argument("--samples")
    a = a.parse_args()
    files = [os.path.join(d, f) for top in a.folders for d, _, fs in os.walk(top) for f in fs if f.lower().endswith(SUFFIXES)]
    random.Random(a.seed).shuffle(files)
    rows = []
    with ProcessPoolExecutor(4) as pool, open(a.out, "w", encoding="utf-8", newline="\n") as fh:
        for row in pool.map(one, files[:a.limit], chunksize=8):
            rows.append(row)
            fh.write(json.dumps({k: v for k, v in row.items() if k != "where"}, ensure_ascii=False) + "\n")
    done = [r for r in rows if "skip" not in r]
    print(f"files chosen {len(rows)} of {len(files)}; compared {len(done)}; skipped {dict(Counter(r['skip'] for r in rows if 'skip' in r))}")
    print(f"resources {sum(r['resources'] for r in done)}; files that differ {sum(bool(r['diff']) for r in done)}; cut {sum(r['cut'] for r in done)}; not examined {sum(r['not_examined'] for r in done)}")
    print("kinds", dict(sum((Counter(r["kinds"]) for r in done), Counter()).most_common()))
    print(f"files with a finding: {sum(bool(r['notable']) for r in done)} of {len(done)}")
    for r in [r for r in done if r["diff"]][:12]:
        print("DIFF", r["path"], r["diff"][:2])
    if a.samples:
        os.makedirs(a.samples)
        count, seen = Counter(), set()
        for r in done:
            data = None
            for kind, off, size, label in r["where"]:
                if count[kind] < 40 and size < 4_000_000:
                    data = data or Path(r["path"]).read_bytes()
                    blob = data[off:off + size]
                    h = hashlib.sha256(blob).hexdigest()
                    if h not in seen:
                        seen.add(h)
                        count[kind] += 1
                        (Path(a.samples) / f"{kind}__{count[kind]:02d}.bin").write_bytes(blob)
        print("samples", dict(count))


if __name__ == "__main__":
    main()
