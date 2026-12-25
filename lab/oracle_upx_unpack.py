"""LAB ONLY: our unpacked bytes against "upx -d" (the NAME.d files of lab/upx_unpack_samples.sh).
   py -3.14 lab/oracle_upx_unpack.py lab/out/upx-u1 [elf|pe]        Reads only; runs no sample."""
import os
import sys
import time
from collections import Counter
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import upx, upx_unpack  # noqa: E402


def compare(key: Path) -> tuple:
    data, want = key.with_suffix("").read_bytes(), key.read_bytes()
    t = time.perf_counter()
    r = upx_unpack.unpack(data, upx.find(data))
    t = time.perf_counter() - t
    if r["status"] != "unpacked":
        word = f"not unpacked: {r['reason']}"
    elif r["data"] == want:
        word = "identical"
    else:
        diff = [i for i, (a, b) in enumerate(zip(r["data"], want)) if a != b]
        word = f"DIFFERENT: {len(r['data'])} / {len(want)} bytes, {len(diff)} differ, first at {[hex(i) for i in diff[:6]]}"
    return key.stem, "pe" if data[:2] == b"MZ" else "elf", t, word, len(want)


if __name__ == "__main__":
    only = sys.argv[2] if len(sys.argv) > 2 else ""
    seen, total, seconds, slowest = Counter(), 0, 0.0, (0.0, "")
    with Pool(min(4, os.cpu_count() or 1)) as pool:
        for name, kind, t, word, size in pool.imap(compare, sorted(Path(sys.argv[1]).glob("*.d"))):
            if only and kind != only:
                continue
            seen[kind, word.split(":")[0]] += 1
            total, seconds, slowest = total + size, seconds + t, max(slowest, (t, name))
            if word != "identical":
                print(f"{name:44} {t:5.1f} s  {word}"[:260])
    print(dict(seen), f"| {total / 1048576:.0f} MiB in {seconds:.0f} s of work, slowest {slowest[1]} {slowest[0]:.1f} s")
