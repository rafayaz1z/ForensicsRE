"""LAB ONLY (G20, re-07): structure checks, dates and debug entries of every ordinary .NET program of a list.
    py -3.14 lab/dotnet_checks_scan.py LIST.jsonl OUT.jsonl"""
import json
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def one(path):
    from forensicsre.engines.binary import pe
    try:
        if Path(path).stat().st_size > 20 << 20:
            return None
        data = Path(path).read_bytes()
    except OSError:
        return None
    if b"BSJB" not in data:
        return None
    p = pe.parse(data)
    if not (p.get("clr") or {}).get("valid"):
        return None
    d = p.get("debug") or {}
    return {"path": path, "ts": p["coff"]["timestamp"], "repro": bool(d.get("reproducible")),
            "debug": [x for x in d.get("entries", [])],
            "anomalies": [(a["id"], a["severity"], a["text"][:90]) for a in p["anomalies"]]}


if __name__ == "__main__":
    paths = [r["path"] for r in map(json.loads, open(sys.argv[1], encoding="utf-8")) if "path" in r]
    with ProcessPoolExecutor(8) as ex:
        rows = [r for r in ex.map(one, paths, chunksize=40) if r]
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        f.writelines(json.dumps(r) + "\n" for r in rows)
    print(len(rows), ".NET programs of", len(paths))
    print("date with the top bit set (2038 and later), by REPRO entry:", Counter((r["repro"], r["ts"] >= 0x80000000) for r in rows))
    print("structure notes:", Counter((a[0], a[1]) for r in rows for a in r["anomalies"]).most_common())
