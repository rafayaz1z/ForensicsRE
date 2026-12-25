"""LAB ONLY (reva-final-01): the smallest functions that are NOT rebuilt, one group for each reason. Runs under python3 (3.14); the Python of the version compiles.
    python3 lab/python_refused_shrink.py VERSION M.pkl EACH [REASON]      (M.pkl: made by lab/oracle_python_story.py make)"""
import json
import marshal
import os
import pickle
import subprocess
import sys

sys.path.insert(0, ".")
from forensicsre.engines.binary import pymarshal, pysource  # noqa: E402

V = sys.argv[1]
PY, version = os.path.expanduser(f"~/pys/{V}/python/bin/python{V}"), tuple(map(int, V.split(".")))
HELP = """
import sys, marshal, json
for line in sys.stdin:
    try:
        out = marshal.dumps(compile(json.loads(line), "t.py", "exec", dont_inherit=True)).hex()
    except SyntaxError:
        out = None
    print(json.dumps(out), flush=True)
"""
proc = subprocess.Popen([PY, "-W", "ignore", "-c", HELP], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)


def why(text):
    proc.stdin.write(json.dumps(text) + "\n")
    proc.stdin.flush()
    c = json.loads(proc.stdout.readline())
    if c is None:
        return None
    try:
        failed = pysource.rebuild(pymarshal.load(bytes.fromhex(c), version), version)[2]
    except Exception as exc:
        return repr(exc)
    return failed[0][1] if failed else None


def shrink(text, reason):
    lines, changed = text.rstrip("\n").split("\n"), True
    pad = lambda l: len(l) - len(l.lstrip())
    while changed:
        changed = False
        for i in range(1, len(lines)):
            j = i + 1
            while j < len(lines) and pad(lines[j]) > pad(lines[i]):
                j += 1
            up = [l[4:] for l in lines[i + 1:j]]
            for cand in (lines[:i] + lines[j:], lines[:i] + up + lines[j:], lines[:i] + [" " * pad(lines[i]) + "pass"] + lines[j:], lines[:i] + [" " * pad(lines[i]) + "g(a)"] + lines[j:]):
                if (len(cand), sum(map(len, cand))) < (len(lines), sum(map(len, lines))) and why("\n".join(cand) + "\n") == reason:
                    lines, changed = cand, True
                    break
            if changed:
                break
    return "\n".join(lines)


groups = {}
for text, _ in pickle.load(open(sys.argv[2], "rb"))[1]:
    w = why(text)
    if w and (len(sys.argv) < 5 or sys.argv[4] in w):
        groups.setdefault(w, []).append(text)
for w, texts in sorted(groups.items(), key=lambda g: -len(g[1])):
    print(f"##### {V} {len(texts)} x {w}")
    small = sorted({shrink(t, w) for t in sorted(texts, key=len)[:int(sys.argv[3]) * 4]}, key=len)
    print("\n--\n".join(small[:int(sys.argv[3])]), flush=True)
