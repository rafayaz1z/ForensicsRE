"""LAB ONLY (va-12): the added benchmark points against OpenSCAP's answers on this machine.   sudo python3 -B lab/oracle_benchmark.py ANSWERS.json
ANSWERS.json: [(rule, [CIS numbers], pass/fail)] from `oscap xccdf eval` (SCAP Security Guide, CIS Ubuntu 24.04 Level 1 Server)."""
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import benchmark, settings  # noqa: E402

rows = [r for f in (benchmark.check_kernel, benchmark.check_texts, benchmark.check_passwords, benchmark.check_groups, settings.check_files) for r in f("/")[0]]
theirs = defaultdict(list)
for rule, numbers, answer in json.loads(Path(sys.argv[1]).read_text()):
    for n in numbers:
        theirs[n].append((rule, answer))
equal = total = 0
for number in sorted({r["source"].split()[-1] for r in rows if not r["source"].split()[-1].startswith(("5.1.", "7.1."))}, key=lambda n: [int(x) for x in n.split(".")]):
    mine = [r for r in rows if r["source"].split()[-1] == number]
    ours = "differs" if any(r["state"] == "differs" for r in mine) else "not known" if any(r["state"] == "not known" for r in mine) else "as recommended"
    answers = theirs.get(number, [])
    other = "not asked" if not answers else "differs" if any(a == "fail" for _, a in answers) else "as recommended"
    total, equal = total + 1, equal + (ours == other)
    print(f"{'equal    ' if ours == other else 'DIFFERENT'} {number:10} ours {ours:15} OpenSCAP {other:15}" + ("" if ours == other else f" {[(r['wanted'], r['seen']) for r in mine if r['state'] != other][:3]} {answers}"))
kernel = {r["wanted"].split(" ")[0]: r["state"] for r in rows if r["source"].split()[-1].startswith("3.3.")}
same = [(k, v, a) for rule, _n, a in json.loads(Path(sys.argv[1]).read_text()) if rule.startswith("sysctl_") for k, v in kernel.items() if k.replace(".", "_") == rule[7:]]
print(f"{equal} of {total} numbers equal; kernel values one by one: {sum((v == 'as recommended') == (a == 'pass') for _, v, a in same)} of {len(same)} equal")
