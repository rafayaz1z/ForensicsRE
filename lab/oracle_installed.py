"""LAB ONLY (va-04): our package check against OpenSCAP on the same list and the same system, and our version order against dpkg.
    py -3.14 lab/oracle_installed.py LIST.xml.bz2 STATUS OS-RELEASE KERNEL OSCAP.txt     (OSCAP.txt: output of oscap oval eval LIST.xml)
    python3 lab/oracle_installed.py --order STATUS                                       (in the VM: dpkg --compare-versions)"""
import random
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import installed  # noqa: E402

if sys.argv[1] == "--order":
    rng, versions = random.Random(4), sorted({v for rows in installed.read_status(Path(sys.argv[2]).read_text(encoding="utf-8")).values() for v, _, _ in rows})
    pairs = [(rng.choice(versions), rng.choice(versions)) for _ in range(600)]
    for _ in range(1400):                                          # small changes of one version: the hard cases
        a = rng.choice(versions)
        i = rng.randrange(1, len(a) + 1)
        pairs.append((a, a[:i] + rng.choice(["~", "+", ".", "0", "1", "9", "a", "Z", "~~", ""]) + a[i + rng.randrange(2):]))
    equal, left = 0, 0
    for a, b in pairs:
        answer = [subprocess.run(["dpkg", "--compare-versions", a, op, b], capture_output=True) for op in ("lt", "gt")]
        if any(x.stderr for x in answer):
            left += 1                                              # dpkg calls this version text malformed
            continue
        theirs = -1 if answer[0].returncode == 0 else 1 if answer[1].returncode == 0 else 0
        equal += theirs == installed.compare(a, b)
        if theirs != installed.compare(a, b):
            print("DIFFERENT", a, b, "dpkg", theirs, "ours", installed.compare(a, b))
    print(f"{equal} of {len(pairs) - left} orders equal to dpkg; {left} texts refused by dpkg left out")
else:
    start = time.monotonic()
    listed = installed.read_list(sys.argv[1])
    packages = installed.read_status(Path(sys.argv[2]).read_text(encoding="utf-8"))
    release = installed.read_release(Path(sys.argv[3]).read_text(encoding="utf-8"))
    result = installed.check(listed, packages, release["VERSION_CODENAME"], sys.argv[4],
                             installed.read_provided(Path(sys.argv[2]).read_text(encoding="utf-8")))
    print(f"{len(listed['entries'])} entries, {len(packages)} packages, {time.monotonic() - start:.0f} s, fits {len(result['open'])}, with a repaired version "
          f"{sum(e['fix'] for e in result['open'])}, not decided {result['unknown']}")
    theirs = {m[1]: m[2] for m in re.finditer(r"(?m)^Definition (\S+): (\w+)", Path(sys.argv[5]).read_text(encoding="utf-8"))}
    numbers = re.compile(r"<definition id=\"(\S+?)\"[^>]*>\s*<metadata>\s*<title>([^<]*)")
    import bz2
    title = dict(numbers.findall(bz2.open(sys.argv[1]).read().decode()))
    truth = sorted(title[i] for i, a in theirs.items() if a == "true" and "Check that" not in title[i])
    ours = sorted(e["title"] for e in result["open"])
    print(f"OpenSCAP: {len(theirs)} definitions, {len(truth)} true; equal lists: {ours == truth}")
    a, b = set(ours), set(truth)
    print(" only ours:", sorted(a - b)[:8], "\n only OpenSCAP:", sorted(b - a)[:8])
