"""LAB ONLY (re-35): how much of real programs is rebuilt, and does anything crash?   python3 lab/oracle_pseudo_many.py FILE...  (run it in the old and in the new version and compare)"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, native, pe  # noqa: E402

for path in map(Path, sys.argv[1:]):
    data, t = path.read_bytes(), time.monotonic()
    p = native.Program(data, (pe if data[:2] == b"MZ" else elf).parse(data))
    list(p.listing())
    lines = list(p.pseudo())
    why = {}
    for line in lines:
        if "not rebuilt:" in line:
            key = line.split("not rebuilt:")[1].strip()
            why[key] = why.get(key, 0) + 1
    c = p.counts
    print(f"{path.name}: whole {c['pseudo_whole']}, with ASM lines {c['pseudo_with_asm']}, not {c['pseudo_not']}; ASM lines {sum('ASM(' in x for x in lines) - 1}; {time.monotonic() - t:.0f} s; unexpected {sum(v for k, v in why.items() if 'unexpected' in k)} {[k for k in why if 'unexpected' in k]}")
