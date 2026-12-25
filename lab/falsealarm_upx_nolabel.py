"""LAB ONLY (rx-04): do ordinary programs look as if UPX had packed them?   py -3.14 lab/falsealarm_upx_nolabel.py MAX FOLDER..."""
import os
import random
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import upx_unpack  # noqa: E402


def one(path):
    data = Path(path).read_bytes()
    t = time.monotonic()
    return path, upx_unpack.looks_packed(data), time.monotonic() - t


if __name__ == "__main__":
    files = []
    for folder in sys.argv[2:]:
        for at, _dirs, names in os.walk(folder):
            for n in names:
                p = os.path.join(at, n)
                try:
                    if not os.path.islink(p) and 4096 < os.path.getsize(p) < 64 << 20 and open(p, "rb").read(4)[:2] in (b"MZ", b"\x7fE"):
                        files.append(p)
                except OSError:
                    pass
    random.Random(5).shuffle(files)
    with ProcessPoolExecutor(6) as pool:
        done = list(pool.map(one, files[:int(sys.argv[1])], chunksize=8))
    print([r[0] for r in done if r[1]][:20])
    print(f"{len(done)} programs, look packed: {sum(r[1] for r in done)}, slowest {max(r[2] for r in done):.2f} s, all {sum(r[2] for r in done):.0f} s")
