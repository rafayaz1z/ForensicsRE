"""LAB ONLY (rx-22): python3 lab/oracle_upx_old_lib.py FOLDER (made by lab/upx_old_lib_samples.sh).
Each packed library, as it is and with its label wiped: the result must equal the original program outside the bytes the result names
as lost; and no lost range may stand whole anywhere in the packed file."""
import re, sys, collections
from pathlib import Path
sys.path[:0] = ["."]
from forensicsre.engines.binary import upx, upx_unpack as u
from tests.test_upx_unpack import wiped
S, c = Path(sys.argv[1]), collections.Counter()
for f in sorted(S.glob("v*.so")):
    src = re.sub(r".*-", "", f.name); orig = (S / src).read_bytes(); packed = f.read_bytes()
    for how, d in (("plain", packed), ("wiped", wiped(packed)), ("wiped+sizes", wiped(packed, True))):
        h = upx.find(d)
        r = u.unpack(d, h) if h or u.looks_packed(d) else {"status": "no", "reason": "not recognised"}
        g = r.get("data")
        if not g:
            c[how, src, "not unpacked: " + r["reason"][:80]] += 1; continue
        lost = r.get("not_restored", []); keep = bytearray(orig)
        for a, b in lost:
            keep[a:b] = bytes(b - a)
        if how == "plain":
            for a, b in lost:
                whole = packed.find(orig[a:b]) >= 0
                c["lost range found whole in the packed file", whole] += 1
        c[how, src, "identical" if g == orig else f"original except {sum(b - a for a, b in lost)} named lost bytes" if g == bytes(keep)
          else "DIFFERENT", f"{len(r['checks'])} check(s)"] += 1
for k, v in sorted(c.items()):
    print(*k, v)
print("files:", len(list(S.glob("v*.so"))))
