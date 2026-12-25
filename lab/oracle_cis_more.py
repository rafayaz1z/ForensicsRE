"""LAB ONLY (vx-06): the further benchmark points against OpenSCAP's answers on this machine.   sudo python3 -B lab/oracle_cis_more.py ANSWERS.json
ANSWERS.json: [(rule, [CIS numbers], pass/fail)] from `oscap xccdf eval` (SCAP Security Guide, CIS Ubuntu 24.04 Level 1 Server)."""
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import cismore  # noqa: E402

parts, notes = cismore.check(Path("/"), seconds=100)
rows = [r for _, part in parts for r in part]
theirs = defaultdict(list)
for rule, numbers, answer in json.loads(Path(sys.argv[1]).read_text()):
    for n in numbers:
        theirs[n].append((rule, answer))
equal = total = 0
mine = defaultdict(list)
for r in rows:
    mine[r["source"].split()[-1]].append(r)
for number in sorted(mine, key=lambda n: [int(x) for x in n.split(".")]):
    states = {r["state"] for r in mine[number]}
    ours = "differs" if "differs" in states else "not known" if "not known" in states else "as recommended"
    answers = theirs.get(number, [])
    other = "not asked" if not answers else "differs" if any(a == "fail" for _, a in answers) else "as recommended"
    total, equal = total + 1, equal + (ours == other)
    print(f"{'equal    ' if ours == other else 'DIFFERENT'} {number:10} ours {ours:15} OpenSCAP {other:15}" + ("" if ours == other else f" {[(r['wanted'][:70], r['seen'][:150]) for r in mine[number]]} {answers}"))
print(f"{equal} of {total} numbers equal")
print("OpenSCAP only:", {n: [(r, a) for r, a in v][:4] for n, v in sorted(theirs.items()) if n not in mine and re.match(r"(?:1\.[134567]|2\.[234]|3\.1|4|5\.[234]|6|7)\.", n)} if len(sys.argv) > 2 else "")
print(notes)
