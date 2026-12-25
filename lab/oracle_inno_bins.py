"""LAB ONLY (rx-07): our Inno Setup reader on the installers of inno_samples.sh; the fingerprints of innoextract (sums.txt) are the answer key.   py -3.14 lab/oracle_inno_bins.py FOLDER"""
import collections
import hashlib
import pathlib
import sys

sys.path.insert(0, ".")
from forensicsre.engines.binary import installers  # noqa: E402

total = collections.Counter()
for d in sorted(p.parent for p in pathlib.Path(sys.argv[1]).glob("*/sums.txt")):
    want = [line.split()[0] for line in (d / "sums.txt").read_text(encoding="utf-8", errors="replace").splitlines()]
    res = installers.inno((d / "setup.exe").read_bytes(), {i: p.read_bytes() for i, p in enumerate(sorted(d.glob("*.bin")))})
    have = {hashlib.sha256(b).hexdigest() for _n, b in res["members"]} if res else set()
    same = sum(h in have for h in want)
    total.update(installers=1, theirs=len(want), same=same, ours=len(have), not_theirs=len(have - set(want)))
    if same < len(want):
        print(d.name, same, "of", len(want), res and res["notes"][-1][:200])
print(dict(total))
