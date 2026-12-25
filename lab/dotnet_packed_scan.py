"""LAB ONLY (G20, re-07): the entropy note and the packed rule on all ordinary .NET programs, old facts against new ones.
    py -3.14 lab/dotnet_packed_scan.py ROWS.jsonl ...      (made by lab/dotnet_checks_scan.py)"""
import json
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def one(path):
    from forensicsre.engines.binary import pe
    p = pe.parse(Path(path).read_bytes())
    n = sum(len(d["functions"]) for d in p["imports"])
    out = []
    for new in (False, True):
        e = [(s.get("entropy_without_resources", s["entropy"]) if new else s["entropy"], s["executable"]) for s in p["sections"] if s["entropy"] is not None]
        code, every = max([x for x, c in e if c] or [0]), max([x for x, _c in e] or [0])
        out.append(n < 15 and (code >= 7.2 or (every >= 7.2 and n > 0)))
    note = next((a["severity"] for a in p["anomalies"] if a["id"] == "high_entropy_section"), None)
    return Path(path).name, out[0], out[1], note


if __name__ == "__main__":
    paths = [json.loads(line)["path"] for f in sys.argv[1:] for line in open(f, encoding="utf-8")]
    with ProcessPoolExecutor(10) as ex:
        rows = list(ex.map(one, paths, chunksize=60))
    print(len(rows), ".NET programs; packed rule (entropy part) before:", sum(r[1] for r in rows), "after:", sum(r[2] for r in rows),
          "| entropy note now:", Counter(r[3] for r in rows))
    print("still:", sorted({r[0] for r in rows if r[2]}))
