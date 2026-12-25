"""LAB ONLY (reva-final-09, gap G18): does the parser keep its time limit?   py -3.14 lab/time_limit_check.py LIMIT FILE...
Reading and counting are timed apart: counting the bytes for the entropy is not part of the limit, it takes a known time per MiB."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, entropy, pe  # noqa: E402

spent, plain = [0.0], entropy.ByteCounts.counts


def counted(self, a, b):
    t = time.perf_counter()
    try:
        return plain(self, a, b)
    finally:
        spent[0] += time.perf_counter() - t


entropy.ByteCounts.counts = counted
limit, worst = float(sys.argv[1]), 0
for name in sys.argv[2:]:
    data = Path(name).read_bytes()
    spent[0], t = 0.0, time.perf_counter()
    r = (elf if data[:4] == b"\x7fELF" else pe).parse(data, limit)
    whole = time.perf_counter() - t
    worst = max(worst, whole - spent[0])
    print(f"{Path(name).name[:40]:40} {len(data) >> 20:4} MiB  reading {whole - spent[0]:6.2f} s, counting {spent[0]:6.2f} s; not finished: {list(r.get('incomplete_steps') or {})}")
print(f"limit {limit} s, longest reading {worst:.2f} s")
