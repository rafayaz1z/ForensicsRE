"""LAB ONLY (G55, re-13): how many methods of ordinary .NET programs are rebuilt, why not, how long it takes.
    py -3.14 lab/dotnet_source_scan.py COUNT LIST.jsonl ..."""
import json
import random
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def one(path):
    from forensicsre.engines.binary import dotnet, dotnet_source, pe
    try:
        data = Path(path).read_bytes()
        if b"BSJB" not in data:
            return None
        program = dotnet.read(data, pe.parse(data))
    except (OSError, dotnet.NotReadable):
        return None
    begin = time.perf_counter()
    try:
        lines = sum(1 for _ in dotnet_source.source(program))
    except Exception as exc:  # noqa: BLE001  a crash is what this looks for
        return {"path": path, "crash": repr(exc)}
    return {"path": path, "lines": lines, "s": time.perf_counter() - begin, **program.rebuilt, "kept": dict(Counter(getattr(program, "kept", {}).values())),
            "hidden": getattr(program, "hidden_helpers", 0)}


if __name__ == "__main__":
    paths = [r["path"] for name in sys.argv[2:] for r in map(json.loads, open(name, encoding="utf-8")) if "path" in r and r.get("size", 1 << 30) < 2 << 20]
    random.Random(13).shuffle(paths)
    with ProcessPoolExecutor(6) as ex:
        rows = [r for r in ex.map(one, paths[:int(sys.argv[1])], chunksize=10) if r]
    crashed = [r for r in rows if "crash" in r]
    rows = [r for r in rows if "crash" not in r]
    done, missed = sum(r["methods"] for r in rows), sum(r["not_rebuilt"] for r in rows)
    print(f"{len(rows)} .NET programs, {done + missed} methods with IL, rebuilt {done} ({100 * done / max(1, done + missed):.2f}%), "
          f"of these {sum(r['with_goto'] for r in rows)} still hold a goto; crashes {len(crashed)}; slowest {max(r['s'] for r in rows):.1f} s")
    for r in crashed[:10]:
        print("  CRASH", r)
    for why, n in sum((Counter(r["reasons"]) for r in rows), Counter()).most_common(14):
        print(f"  {n:6} {why}")
    kept = sum((Counter(r["kept"]) for r in rows), Counter())
    print(f"helper classes of the compiler undone: {sum(r['hidden'] for r in rows)}; methods still shown with them: {sum(kept.values())}")
    for why, n in kept.most_common(20):
        print(f"  {n:6} {why}")
    for r in rows:
        if r["kept"]:
            print("  e.g.", r["path"], r["kept"], file=sys.stderr)
