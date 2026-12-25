"""LAB ONLY (rx-23): shrink each function whose rebuilt source behaves differently. Runs under python3 (3.14) in the project copy;
the Python of the version compiles and runs the stories.   python3 lab/python_story_shrink.py VERSION M.pkl R.pkl COUNT  (M.pkl, R.pkl: made by lab/oracle_python_story.py make and rebuild)"""
import marshal, pickle, subprocess, sys, json
from pathlib import Path
sys.path.insert(0, ".")
from forensicsre.engines.binary import pymarshal, pysource
V = sys.argv[1]; PY = f"{Path.home()}/pys/{V}/python/bin/python{V}"; version = tuple(map(int, V.split(".")))
HELP = r'''
import sys, marshal, json, warnings
sys.path.insert(0, "lab"); warnings.simplefilter("ignore")
import oracle_python_story as s, random
rng = random.Random(5)
ways = [tuple(rng.choice((0, 1, 1, None, 2, "E", "F")) for _ in range(rng.randrange(1, 9))) for _ in range(60)]
for line in sys.stdin:
    q = json.loads(line)
    try:
        if q[0] == "c":
            out = marshal.dumps(compile(q[1], "t.py", "exec", dont_inherit=True)).hex()
        else:
            one, two = s.story(q[1], ways), s.story(q[2], ways)
            out = one == two or [r[:-1] + [r[-1][:2]] for r in one] == [r[:-1] + [r[-1][:2]] for r in two]
    except SyntaxError:
        out = None
    print(json.dumps(out), flush=True)
'''
proc = subprocess.Popen([PY, "-W", "ignore", "-c", HELP], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def ask(*q):
    proc.stdin.write(json.dumps(q) + "\n"); proc.stdin.flush(); return json.loads(proc.stdout.readline())
def bad(text):
    c = ask("c", text)
    if c is None:
        return False
    try:
        got, _, failed = pysource.rebuild(pymarshal.load(bytes.fromhex(c), version), version)
    except Exception:
        return False
    if failed:
        return False
    same = ask("s", text, got)
    return same is False
def stmts(lines):
    """(start, end) of every statement: a line and the deeper lines after it."""
    out = []
    for i, l in enumerate(lines):
        if i == 0: continue
        d = len(l) - len(l.lstrip()); j = i + 1
        while j < len(lines) and len(lines[j]) - len(lines[j].lstrip()) > d: j += 1
        out.append((i, j))
    return out
def shrink(text):
    lines = text.rstrip("\n").split("\n")
    changed = True
    while changed:
        changed = False
        for i, j in sorted(stmts(lines), key=lambda x: x[0] - x[1]):
            for cand in (lines[:i] + lines[j:], lines[:i] + [lines[i][:len(lines[i]) - len(lines[i].lstrip())] + "pass"] + lines[j:]):
                if cand != lines and bad("\n".join(cand) + "\n"):
                    lines, changed = cand, True
                    break
            if changed: break
    return "\n".join(lines) + "\n"
rows, ours = pickle.load(open(sys.argv[2], "rb"))[1], pickle.load(open(sys.argv[3], "rb"))
n = 0
for (text, _), new in zip(rows, ours):
    if new is None or not bad(text):
        continue
    small = shrink(text)
    got, _, _ = pysource.rebuild(pymarshal.load(bytes.fromhex(ask("c", small)), version), version)
    print(f"=== {V} case {n}\n--- was\n{small}--- ours\n{got}", flush=True)
    n += 1
    if n >= int(sys.argv[4]): break
