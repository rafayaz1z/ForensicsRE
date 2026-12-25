"""LAB ONLY: lab/lookup_samples.sh against its truth.tsv.   python3 lab/oracle_lookups.py FOLDER"""
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, lookups, pe, strings  # noqa: E402

folder, score, shown = Path(sys.argv[1]), Counter(), 0
for line in (folder / "truth.tsv").read_text(encoding="utf-8").splitlines():
    name, kind, want = line.split("\t")
    want = set(want.split(","))
    for p in sorted(folder.glob(f"{name}-*.prog")):
        data = p.read_bytes()
        r = lookups.scan(data, (elf if data[:4] == b"\x7fELF" else pe).parse(data), strings.extract(data))
        if kind == "called":
            got, label = {c["name"] for c in r["called"]}, ("dlsym " if name[0] == "l" else "GetProcAddress ") + p.stem.split("-")[2]
        else:
            got, label = {x["name"] for g in r["hashed"] if g["way"] == kind for x in g["names"]}, "numbers: " + kind
        score[label, "found"] += len(got & want)
        score[label, "planted"] += len(want)
        score[label, "not planted"] += len(got - want)
        if got != want and shown < 12:
            shown += 1
            print(p.name, "missing", sorted(want - got)[:5], "extra", sorted(got - want)[:5])
for label in sorted({k[0] for k in score}):
    print(f"  {label:45} {score[label, 'found']:4} of {score[label, 'planted']:4} names, not planted but reported {score[label, 'not planted']}")
