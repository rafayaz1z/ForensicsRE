"""LAB ONLY: how often does one new check fire on ordinary files? Same three file sets as lab/falsealarm_scan.py.
    py -3.14 lab/re_falsealarm.py CHECK windows|programfiles|linux LIST.jsonl OUT.jsonl [--limit N] [--seed S] [--workers W]
CHECK is a function in this file (below). LIST.jsonl: a result file of falsealarm_scan.py; only its paths are used.
Files are only read; nothing is run. Files over 64 MiB are left out (counted)."""
import json
import os
import random
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def _parsed(data):
    from forensicsre.engines.binary import elf, pe
    return elf.parse(data) if data[:4] == b"\x7fELF" else pe.parse(data)


def obfuscation(data):
    from forensicsre.engines.binary import obfuscation as m
    r = m.scan(data, _parsed(data))
    out = {f"{s['id']}/{s['confidence']}": s["count"] for s in r["signs"]}
    if m.finding(r):
        out["FINDING"] = len(r["signs"])
    return out


def hidden(data):
    from forensicsre.engines.binary import hidden_more as m, strings
    r = m.decode(data, _parsed(data), strings.extract(data))
    out = dict(Counter(x["method"].split(" by")[0] if "key" in x["method"] else x["method"].split()[0] for x in r["texts"]))
    if r["texts"]:
        out["ANY TEXT"] = len(r["texts"])
    if r["stack"]:
        out["stack text"] = len(r["stack"])
    return out


def lookups(data):
    from forensicsre.engines.binary import lookups as m, strings
    r = m.scan(data, _parsed(data), strings.extract(data))
    out = {f"hash {g['way']}/{'medium' if len({x['name'] for x in g['names']}) >= 5 else 'low'}": len(g["names"]) for g in r["hashed"]}
    if r["hashed"]:
        out["ANY HASH"] = len(r["hashed"])
    out.update({k: len(r[k]) for k in ("called", "in_text") if r[k]})
    if r["finders"]:
        out["imports a lookup function"] = 1
    return out


def rules(data):
    """Every rule of capabilities-core and which of them are new."""
    from forensicsre.engines.binary import capabilities as m, strings
    global PACK
    if "PACK" not in globals():
        PACK = m.load_rule_packs(m.project_root())
    p = _parsed(data)
    return {c["id"]: 1 for c in m.analyze(data, p, strings.extract(data, classify_strings=False), ruleset=PACK)["capabilities"]}


def one(job):
    check, path = job
    try:
        if os.path.getsize(path) > 64 << 20:
            return path, "too large", 0, {}
        data = Path(path).read_bytes()
    except OSError:
        return path, "not readable", 0, {}
    t = time.perf_counter()
    try:
        hits = globals()[check](data)
    except Exception as exc:                                 # a crash on an ordinary file is a result too
        return path, f"CRASH {type(exc).__name__}: {exc}", 0, {}
    return path, "ok", round(time.perf_counter() - t, 3), hits


def main():
    args = sys.argv[1:]

    def opt(name, default):
        return int(args[args.index(name) + 1]) if name in args else default
    check, label, listing, out = args[:4]
    paths = [json.loads(x).get("path") for x in open(listing, encoding="utf-8")]
    paths = sorted({p for p in paths if p})
    total = len(paths)
    random.Random(opt("--seed", 1)).shuffle(paths)
    paths = paths[:opt("--limit", total)]
    states, signs, example, slow, begin = Counter(), Counter(), {}, [], time.perf_counter()
    with ProcessPoolExecutor(opt("--workers", max(1, (os.cpu_count() or 4) // 2))) as pool, \
            open(out, "w", encoding="utf-8", newline="\n") as fh:
        for path, state, sec, hits in pool.map(one, [(check, p) for p in paths], chunksize=8):
            states[state.split(":")[0]] += 1
            slow.append((sec, path))
            if state.startswith("CRASH"):
                print(state, path)
            for s in hits:
                signs[s] += 1
                example.setdefault(s, []).append((hits[s], path))
            fh.write(json.dumps({"path": path, "state": state, "seconds": sec, "hits": hits}) + "\n")
    n = states["ok"]
    print(f"{check} on {label}: {n} files read (of {total} in the list), {dict(states)}, {time.perf_counter() - begin:.0f} s")
    for s, c in signs.most_common():
        print(f"  {s:40} {c:6} files {100 * c / max(n, 1):6.2f}%  e.g. "
              + "; ".join(f"{v}x {Path(p).name}" for v, p in sorted(example[s], reverse=True)[:4]))
    slow.sort(reverse=True)
    print("  slowest:", [(s, Path(p).name) for s, p in slow[:3]])


if __name__ == "__main__":
    main()
