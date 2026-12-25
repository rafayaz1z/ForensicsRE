"""LAB ONLY (reva-final-03, G63), in the Ubuntu VM: PPMd variant I with every way to go on when the memory is full.
    TMPDIR=... python3 lab/oracle_ppmd_freeze.py MAKER WORKDIR ROUNDS
MAKER is lab/ppmd_freeze_maker.c, built with the public-domain PPMd files of 7-Zip's source. It packs, it unpacks again (first answer key), and ours must give back the original."""
import random
import subprocess
import sys
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import ppmd_i  # noqa: E402

MAKER, WORK, ROUNDS = sys.argv[1], Path(sys.argv[2]), int(sys.argv[3])
FILES = [f for f in map(Path, ("/usr/bin/bash", "/usr/share/dict/words", "/usr/lib/python3.14/typing.py", "/usr/lib/python3.14/argparse.py", "/usr/bin/openssl", "/etc/services",
                               "/usr/share/common-licenses/GPL-3", "/usr/bin/gawk", "/usr/lib/python3.14/turtle.py")) if f.is_file()]


def one(n):
    r = random.Random(n)
    data = b""
    while len(data) < 700_000:
        kind = r.randrange(5)
        if kind < 3:
            whole = r.choice(FILES).read_bytes()
            at = r.randrange(len(whole))
            data += whole[at:at + r.randrange(1000, 300_000)]
        elif kind == 3:
            data += bytes(r.choices(range(256), k=r.randrange(100, 40_000)))
        else:
            data += r.randbytes(r.randrange(1, 9)) * r.randrange(10, 20_000)
    data = data[:1_200_000]
    order, way = r.randrange(2, 17), n % 3
    a, b, c = (WORK / f"{n}.{x}" for x in ("in", "packed", "back"))
    a.write_bytes(data)
    end = subprocess.run([MAKER, "e", a, b, str(order), "1", str(way)], capture_output=True, text=True).stderr.strip()[-1:]
    subprocess.run([MAKER, "d", b, c, str(len(data))])
    ppmd_i.TIME_LIMIT = 600
    try:
        ours = ppmd_i.unpack_zip(b.read_bytes(), len(data)) == data
    except ppmd_i.NotRead as exc:
        ours = str(exc)
    for x in (a, b, c):
        x.write_bytes(b"")
    return n, order, way, end, c and ours


if __name__ == "__main__":
    WORK.mkdir(parents=True, exist_ok=True)
    good, frozen = [0, 0, 0], 0
    with Pool(3) as pool:
        for n, order, way, end, ours in pool.imap_unordered(one, range(ROUNDS)):
            good[way] += ours is True
            frozen += end == "3"
            if ours is not True:
                print("DIFFERENT", n, "order", order, "way", way, end, ours, flush=True)
    print(f"{ROUNDS} files: equal with restart {good[0]}, cut-off {good[1]}, freeze {good[2]} (frozen before the end: {frozen})")
