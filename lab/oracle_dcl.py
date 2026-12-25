"""LAB ONLY (reva-final-03, G63), in the Ubuntu VM: PKWARE's DCL implode (ZIP method 10) against blast.c of zlib 1.3.1 (contrib/blast, built with -DTEST).
    python3 lab/oracle_dcl.py BLAST TEST.PK ROUNDS"""
import random
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import dcl_maker  # noqa: E402
from forensicsre.engines.binary import oldzip  # noqa: E402

blast = lambda raw: subprocess.run([sys.argv[1]], input=raw, capture_output=True).stdout  # noqa: E731
raw = Path(sys.argv[2]).read_bytes()
print("the file that comes with blast.c:", "equal" if blast(raw) == oldzip.dcl(raw, 1 << 20) else "DIFFERENT")
r, good, rounds = random.Random(1), 0, int(sys.argv[3])
books = [Path(p).read_bytes() for p in ("/usr/share/common-licenses/GPL-3", "/usr/bin/bash", "/etc/services", "/usr/lib/python3.14/typing.py")]
for n in range(rounds):
    data = b"".join(r.choice([lambda: (b := r.choice(books))[(a := r.randrange(len(b))):a + r.randrange(5000)], lambda: r.randbytes(r.randrange(300)), lambda: r.randbytes(r.randrange(1, 4)) * r.randrange(900)])()
                    for _ in range(r.randrange(12)))
    packed = dcl_maker.pack(data, r.random() < .5, r.choice((4, 5, 6)))
    good += blast(packed) == data == oldzip.dcl(packed, 1 << 24)
print(f"{good} of {rounds} own files: blast.c and ours both give back the original")
