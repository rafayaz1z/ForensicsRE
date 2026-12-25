"""LAB ONLY (re-16): listing and pseudo-C of many ordinary programs; counts, reasons and times, nothing is run.
    py -3.14 lab/native_scan.py COUNT FOLDER [FOLDER ...]   (a fixed random choice)"""
import random
import re
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, native, pe  # noqa: E402


def look(path):
    data, t = Path(path).read_bytes(), time.time()
    try:
        p = native.Program(data, elf.parse(data) if data[:1] == b"\x7f" else pe.parse(data))
        n = sum(1 for _ in p.listing())
    except native.NotReadable as exc:
        return path, None, str(exc), 0, 0
    a = time.time()
    why, asm = Counter(), Counter()
    for line in p.pseudo():
        if line.startswith("// ") and "not rebuilt: " in line:
            why[re.sub(r"0x\w+", "N", line.split("not rebuilt: ")[1])] += 1
        m = re.match(r' *ASM\("(?:\w+ (?=movs|stos|scas|cmps))?(\S+)', line)
        if m:
            asm[m[1].rstrip('");')] += 1
    return path, p.counts, (why, asm), a - t, time.time() - a


if __name__ == "__main__":
    files = []
    for folder in sys.argv[2:]:
        for f in Path(folder).rglob("*"):
            try:
                if f.is_file() and 8_000 < f.stat().st_size < 6_000_000:
                    with open(f, "rb") as h:
                        if h.read(4)[:2] in (b"MZ", b"\x7fE"):
                            files.append(str(f))
            except OSError:
                continue
    files = random.Random(16).sample(sorted(files), min(int(sys.argv[1]), len(files)))
    total, why, asm, slow = Counter(), Counter(), Counter(), []
    with ProcessPoolExecutor(8 if sys.platform == "win32" else 4) as pool:
        for path, counts, rest, a, b in pool.map(look, files):
            if counts is None:
                total["files not x86 or not readable"] += 1
                continue
            total["files"] += 1
            total.update(counts)
            why.update(rest[0])
            asm.update(rest[1])
            slow.append((round(a + b, 1), round(b, 1), path))
    print(dict(total))
    print("not rebuilt:", why.most_common(12))
    print("assembly lines:", asm.most_common(40))
    print("slowest (all, pseudo-C):", sorted(slow, reverse=True)[:4])
