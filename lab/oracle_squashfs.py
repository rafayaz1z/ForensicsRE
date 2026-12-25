"""LAB ONLY (vx-05, in the VM, as root): files read by our squashfs reader against the mounted snaps.   sudo python3 lab/oracle_squashfs.py [FILES PER SNAP]"""
import hashlib
import os
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.disk import squashfs  # noqa: E402

count, total, same = int(sys.argv[1]) if len(sys.argv) > 1 else 150, 0, 0
for link in sorted(Path("/snap").glob("*/current")):
    name, revision, rng, start = link.parent.name, os.readlink(link), random.Random(1), time.time()
    base = link.parent / revision
    files = [p for p in sorted(base.rglob("*")) if p.is_file() and p.stat().st_size < 20 << 20]
    good, bad, links = 0, [], 0
    with open(f"/var/lib/snapd/snaps/{name}_{revision}.snap", "rb") as handle:
        image = squashfs.Image(handle)
        for p in rng.sample(files, min(count, len(files))):
            inside = p.relative_to(base).as_posix()
            if base not in p.resolve().parents:
                links += 1                                                 # the link leads out of the snap
                continue
            try:
                mine = image.read(inside)
            except squashfs.NotRead as exc:
                mine = str(exc)
            if isinstance(mine, bytes) and hashlib.sha256(mine).digest() == hashlib.sha256(p.read_bytes()).digest():
                good += 1
            else:
                bad.append((inside, str(mine)[:80]))
        wanted = len(files)
    total, same = total + good + len(bad), same + good
    print(name, revision, image.kind, "files", wanted, "compared", good + len(bad), "same", good, "links out", links, f"{time.time() - start:.1f} s", bad[:3])
print("together", same, "of", total)
