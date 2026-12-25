"""LAB ONLY (G14, re-08): how often ordinary Windows programs get a nested-file finding, its severity, time and failures.
    py -3.14 lab/nested_scan.py LIST.jsonl OUT.jsonl [LIMIT] [SEED]"""
import json
import random
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
RULES = None


def one(path):
    global RULES
    from forensicsre.engines.binary import capabilities, nested, pe, resources
    if RULES is None:
        RULES = capabilities.load_rule_packs(capabilities.project_root())
    try:
        if Path(path).stat().st_size > 64 << 20:
            return {"path": path, "skipped": "over 64 MiB"}
        data = Path(path).read_bytes()
    except OSError as exc:
        return {"path": path, "skipped": str(exc)}
    start = time.monotonic()
    try:
        p = pe.parse(data)
        res = nested.examine(data, p, resources.examine(data, p), RULES)
        f = nested.finding(res)
    except Exception as exc:
        return {"path": path, "crash": f"{type(exc).__name__}: {exc}"}
    return {"path": path, "seconds": round(time.monotonic() - start, 2), "files": res["files"], "notes": res["notes"][:5],
            "title": f and f["title"], "severity": f and f["severity"],
            "rules": sorted({a["id"] for _d, n in nested.walk(res["nodes"]) for a in n["abilities"] if a["severity"] in ("medium", "high", "critical")})}


if __name__ == "__main__":
    paths = [r["path"] for r in map(json.loads, open(sys.argv[1], encoding="utf-8")) if "path" in r]
    if len(sys.argv) > 3:
        paths = random.Random(int(sys.argv[4]) if len(sys.argv) > 4 else 8).sample(paths, min(int(sys.argv[3]), len(paths)))
    with ProcessPoolExecutor(6) as ex:
        rows = list(ex.map(one, paths, chunksize=10))
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        f.writelines(json.dumps(r) + "\n" for r in rows)
    done = [r for r in rows if "files" in r]
    print(len(paths), "files |", len(done), "analyzed |", sum("skipped" in r for r in rows), "skipped |", sum("crash" in r for r in rows), "crashes")
    print("with a finding:", sum(bool(r["title"]) for r in done), Counter(r["severity"] for r in done if r["title"]),
          "| slowest", max((r["seconds"], Path(r["path"]).name) for r in done))
    print("rules of medium or more:", Counter(x for r in done for x in r["rules"]).most_common(12))
    for r in rows:
        if "crash" in r:
            print("CRASH", r)
