"""LAB ONLY (Ubuntu VM, rx-06): functions and names read from stripped Go programs against the symbols of their unstripped twins ("go tool nm" and
"go version -m" of the Go tool).     python3 lab/oracle_go.py FOLDER      (made by lab/go_samples.py)"""
import subprocess
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import callmap, elf, gocode, pe  # noqa: E402


def one(p):
    data = p.read_bytes()
    parsed = (pe if data[:2] == b"MZ" else elf).parse(data)
    res = gocode.read(callmap.Image(data, parsed))
    real = {}
    for line in subprocess.run(["go", "tool", "nm", str(p.parent.parent / "full" / p.name)], capture_output=True, text=True, check=True).stdout.splitlines():
        part = line.split(maxsplit=2)
        if len(part) == 3 and part[1] in "tT" and part[2] != "runtime.etext":
            real.setdefault(int(part[0], 16), set()).add(part[2])
    mine = {a: n for a, (_l, n) in res["functions"].items()} if res else {}
    c = Counter(real=len(real), found=len(real.keys() & mine.keys()), extra=len(mine.keys() - real.keys()))
    wrong = []
    for a in real.keys() & mine.keys():
        real[a] = {n.removesuffix(".abi0").replace("\u00b7", ".") for n in real[a]}               # added by the linker for its own list
        mine[a] = mine[a].replace("\u00b7", ".")                           # shown as a point there
        if mine[a] in real[a] or mine[a].replace("[...]", "") in {n.split("[")[0] + n.split("]")[-1] if "[" in n else n for n in real[a]}:
            c["right"] += 1
        else:
            wrong.append((p.name, hex(a), mine[a], sorted(real[a])[:2]))
    told = subprocess.run(["go", "version", "-m", str(p)], capture_output=True, text=True).stdout.split("\n")[0].split(": ")[-1]
    c["version"] = bool(res) and res.get("version", "") == told
    missed = [(hex(a), sorted(real[a])[:1]) for a in sorted(real.keys() - mine.keys())][:3]
    return p.name, res and (res["form"], res.get("version"), res.get("path")), c, wrong[:3], missed


if __name__ == "__main__":
    total = Counter()
    with ProcessPoolExecutor(6) as pool:
        for name, info, c, wrong, missed in pool.map(one, sorted((Path(sys.argv[1]) / "stripped").iterdir())):
            total.update(c)
            total["files"] += 1
            print(f"{name:26} {info} functions {c['found']}/{c['real']}, extra {c['extra']}, names right {c['right']}", wrong, missed if c["found"] < c["real"] else "")
    print(dict(total))
