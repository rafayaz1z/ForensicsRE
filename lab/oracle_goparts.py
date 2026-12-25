"""LAB ONLY (reva-final-11, G58, Ubuntu VM): the Go modules we read out of programs against "go version -m"; Rust lists against objcopy + json.   python3 lab/oracle_goparts.py FILE-LIST"""
import json
import subprocess
import sys
import zlib
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import insideparts  # noqa: E402

c = Counter()
for name in open(sys.argv[1]).read().split("\n"):
    if not name:
        continue
    data = Path(name).read_bytes()
    run = subprocess.run(["go", "version", "-m", name], capture_output=True, text=True)
    lines = run.stdout.split("\n") if run.returncode == 0 else []
    ours = insideparts.go(data)
    if not lines or ": go" not in lines[0] and ": devel" not in lines[0]:
        c["both say: no Go program" if ours is None else "only ours"] += 1
        if ours:
            print("only ours", name, ours["go"])
    else:
        version = lines[0].rsplit(": ", 1)[1]
        main, deps = insideparts._go_lines("\n".join(x[1:] for x in lines[1:]))
        ok = ours is not None and (ours["go"], ours["main"], ours["modules"]) == (version, main, deps)
        c["Go same" if ok else "Go different"] += 1
        c["Go modules"] += len(deps)
        if not ok:
            print("different", name, version, ours and ours["go"], len(deps), ours and len(ours["modules"]))
    out = Path.home() / "par2/tmp/dep.bin"
    out.unlink(missing_ok=True)
    subprocess.run(["objcopy", "--dump-section", f".dep-v0={out}", name, "/dev/null"], capture_output=True)
    if out.exists():
        want = [(p["name"], p["version"]) for p in json.loads(zlib.decompress(out.read_bytes()))["packages"]]
        got = insideparts.rust(data)
        c["Rust same" if got is not None and [(p["name"], p["version"]) for p in got] == want else "Rust different"] += 1
        c["Rust packages"] += len(want)
print(dict(c))
