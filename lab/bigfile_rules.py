"""LAB ONLY (G9, re-10): rules that fire on large ordinary programs only because the whole file is searched now.
    py -3.14 lab/bigfile_rules.py LIST.jsonl ..."""
import json
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def one(path):
    from forensicsre.engines.binary import capabilities, pe, strings
    data, start = Path(path).read_bytes(), time.monotonic()
    p = pe.parse(data)
    found = strings.extract(data, classify_strings=False)
    rules = capabilities.load_rule_packs(capabilities.project_root())
    new = capabilities.analyze(data, p, found, ruleset=rules)
    real = rules.match
    rules.match = lambda d, **kw: real(d, **{**kw, "max_scan": 64 << 20})
    old = {c["id"] for c in capabilities.analyze(data, p, found, ruleset=rules)["capabilities"]}
    return (Path(path).name, len(data) >> 20, [(c["id"], c["severity"], str(c.get("evidence") or c.get("matched_strings"))[:300]) for c in new["capabilities"] if c["id"] not in old],
            p["incomplete_steps"], round(time.monotonic() - start))


if __name__ == "__main__":
    best = {}
    for f in sys.argv[1:]:
        for r in map(json.loads, open(f, encoding="utf-8")):
            if r.get("size", 0) > 64 << 20 and Path(r["path"]).is_file():
                best.setdefault((Path(r["path"]).name, r["size"]), r["path"])
    paths = sorted(best.values(), key=lambda p: -Path(p).stat().st_size)
    with ProcessPoolExecutor(3) as ex:
        rows = list(ex.map(one, paths))
    for name, size, extra, missing, sec in rows:
        print(f"{name} {size} MiB {sec} s, parser steps missing {list(missing)}, new rules {[(i, s) for i, s, _e in extra]}")
    print(len(rows), "files; new rule hits:", Counter((i, s) for r in rows for i, s, _e in r[2]).most_common())
    for r in rows:
        for i, s, e in r[2]:
            if s in ("medium", "high", "critical"):
                print("  ", r[0], i, s, e)
