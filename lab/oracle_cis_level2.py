"""LAB ONLY (vx-13): the Level 2 points against OpenSCAP's answers.   sudo python3 -B lab/oracle_cis_level2.py ANSWERS.json [ROOT]
ANSWERS.json: [(rule, [CIS numbers], pass/fail/notapplicable...)] from `oscap xccdf eval` (SCAP Security Guide, profile cis_level2_server);
ROOT: the top folder that OpenSCAP looked at (OSCAP_PROBE_ROOT), / by default."""
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import cislevel2  # noqa: E402

parts, notes = cislevel2.check(Path(sys.argv[2] if len(sys.argv) > 2 else "/"), seconds=300)
theirs = defaultdict(list)
for rule, numbers, answer in json.loads(Path(sys.argv[1]).read_text()):
    for n in numbers:
        theirs[n].append((rule, answer))
mine = defaultdict(list)
for _, part in parts:
    for r in part:
        mine[r["source"].split()[-1]].append(r)
equal = total = 0
for number in sorted(mine, key=lambda n: [int(x) for x in n.split(".")]):
    states = {r["state"] for r in mine[number]}
    ours = "differs" if "differs" in states else "not known" if "not known" in states else "as recommended"
    answers = [(r, a) for r, a in theirs.get(number, []) if a in ("pass", "fail")]
    other = "not asked" if not answers else "differs" if any(a == "fail" for _, a in answers) else "as recommended"
    total, equal = total + 1, equal + (ours == other)
    print(f"{'equal    ' if ours == other else 'DIFFERENT'} {number:10} ours {ours:15} OpenSCAP {other:15}" + ("" if ours == other else f" {[r['seen'][:160] for r in mine[number]]} {answers}"))
print(f"{equal} of {total} numbers equal")
print("OpenSCAP Level 2 numbers we did not answer:", sorted({n for n in theirs if n not in mine and n in sys.argv[3:]}) if len(sys.argv) > 3 else "")
print(notes)
