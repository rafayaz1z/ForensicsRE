"""LAB ONLY (reva-more-01), in the Ubuntu VM: a few library modules rebuilt by us stand in front of the originals; Python's own tests of them run with both.
    python3 lab/oracle_python_modules.py VERSION LIB.pkl TESTS OUT      LIB.pkl: lab/oracle_pysource.py compile; TESTS: folder with Lib/test of that version (read only); OUT: new folder"""
import os
import pickle
import re
import subprocess
import sys

sys.path.insert(0, ".")
from forensicsre.engines.binary import pymarshal, pysource  # noqa: E402

V, lib, tests, out = sys.argv[1:5]
PAIRS = {"graphlib": "test.test_graphlib", "os": "test.test_os.WalkTests test.test_os.FwalkTests test.test_os.BytesWalkTests", "sre_parse": "test.test_re", "cgi": "test.test_cgi", "signal": "test.test_signal",
         "_osx_support": "test.test__osx_support", "traceback": "test.test_traceback", "threading": "test.test_threading.ThreadTests test.test_threading.ThreadingExceptionTests", "_py_warnings": "test.test_warnings", "warnings": "test.test_warnings"}
PY = os.path.expanduser(f"~/pys/{V}/python/bin/python{V}")
OFF = ["-X", "frozen_modules=off"] if tuple(map(int, V.split("."))) >= (3, 11) else []        # else os comes from inside the interpreter
version, rows = pickle.load(open(lib, "rb"))
os.makedirs(out)
env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")


def run(path, names):
    e = dict(env, PYTHONPATH=os.pathsep.join(path))
    try:
        text = subprocess.run([PY, *OFF, "-W", "ignore", "-m", "unittest", *names.split()], env=e, cwd=out, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=100).stderr
    except subprocess.TimeoutExpired:
        return "over the time limit"
    return " ".join(re.findall(r"^(?:Ran \d+ tests?|OK.*|FAILED.*)", text, re.M)) or "the test file does not start: " + text.strip().splitlines()[-1]


same = other = 0
for name, data in rows:
    m = os.path.basename(name)[:-3]
    if m not in PAIRS:
        continue
    text, n, failed = pysource.rebuild(pymarshal.load(data, version), version, 60)
    if failed:
        print(V, m, "not rebuilt:", failed[0][1])
        other += 1
        continue
    d = os.path.join(out, m)
    os.makedirs(d)
    with open(os.path.join(d, m + ".py"), "w", encoding="utf-8") as f:
        f.write(text)
    a, b = run([tests], PAIRS[m]), run([d, tests], PAIRS[m])
    used = subprocess.run([PY, *OFF, "-c", f"import {m}; print({m}.__file__)"], env=dict(env, PYTHONPATH=d), capture_output=True, text=True).stdout.strip()
    ok = a == b and used.startswith(d)
    same, other = same + ok, other + (not ok)
    print(V, m, n, "functions;", b if ok else f"DIFFERENT: original {a} / ours {b} / used {used}", flush=True)
print(V, "same", same, "different", other)
