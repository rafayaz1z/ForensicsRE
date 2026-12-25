"""LAB ONLY (vx-06): all points of one saved settings check (a login or a copy) against OpenSCAP's answers.   py -3.14 lab/oracle_cis_login.py SETTINGS.json ANSWERS.json"""
import json
import sys
from collections import defaultdict
from pathlib import Path

mine, theirs = defaultdict(set), defaultdict(list)
data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
for r in (data.get("result") or data)["rows"]:
    mine[r["source"].split()[-1]].add(r["state"])
for rule, numbers, answer in json.loads(Path(sys.argv[2]).read_text()):
    for n in numbers:
        theirs[n].append((rule, answer))
equal, other = 0, []
for n in sorted(mine, key=lambda n: [int(x) for x in n.split(".")]):
    ours = "differs" if "differs" in mine[n] else "not known" if "not known" in mine[n] else "as recommended"
    them = "not asked" if not theirs.get(n) else "differs" if any(a == "fail" for _, a in theirs[n]) else "as recommended"
    equal += ours == them
    if ours != them:
        other.append((n, ours, them))
print(f"{equal} of {len(mine)} numbers equal", *other, sep="\n")
level = {n for n in theirs if n not in mine and n.count(".") >= 2 and not n.startswith("8")}
print("numbers of OpenSCAP's profile without an answer from us:", sorted(level, key=lambda n: [int(x) if x.isdigit() else 0 for x in n.split(".")]))
