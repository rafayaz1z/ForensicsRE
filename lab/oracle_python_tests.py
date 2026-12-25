"""LAB ONLY (reva-final-01), in the Ubuntu VM: Python's own test files compiled, rebuilt by us and run; the original file runs next to it.
    python3 lab/oracle_python_tests.py VERSION test_patma test_with ...        tests: github.com/python/cpython, tag of the version, PSF licence (fetched by oracle_python_suite.sh)
The rebuilt file must give the same number of tests and the same result for each of them. A function that stayed instructions raises an error when it is called:
left empty (pass, as the rebuilt text shows it) a test would count as "ok" though nothing was tested."""
import os
import pickle
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, ".")
V = sys.argv[1]
PY, version = os.path.expanduser(f"~/pys/{V}/python/bin/python{V}"), tuple(map(int, V.split(".")))
TESTS = os.path.expanduser(f"~/rx12/suite-{V}/tests")
BOX = os.path.abspath(f"st/tests-{V}")


def results(path, name):
    env = {**os.environ, "PYTHONPATH": path + ":" + TESTS, "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run([PY, "-W", "ignore", "-m", "unittest", "-v", name], capture_output=True, text=True, env=env, cwd=BOX, timeout=110, errors="replace")
    rows = dict(re.findall(r"^(\w+ \([\w.]+\)).*?\.\.\. .*?(ok|FAIL|ERROR|skipped|expected failure)", done.stderr, re.M | re.S))
    ran = re.findall(r"^Ran (\d+) test", done.stderr, re.M)
    return rows, ran[0] if ran else done.stderr[-300:], done.stderr


def one(name):
    from forensicsre.engines.binary import pymarshal, pysource
    file = f"{TESTS}/test/{name}.py"
    if not os.path.exists(file):
        return f"{name}: not there"
    data = subprocess.run([PY, "-W", "ignore", "-c", "import sys, marshal; sys.stdout.buffer.write(marshal.dumps(compile(open(sys.argv[1], 'rb').read(), sys.argv[1], 'exec', dont_inherit=True)))", file],
                          capture_output=True, check=True).stdout
    text, n, failed = pysource.rebuild(pymarshal.load(data, version), version, 100)
    text = re.sub(r"^( *)pass(  # .*: not rebuilt as source: )", r"\1raise SystemError('not rebuilt')\2", text, flags=re.M)      # an empty function would count as "ok"
    os.makedirs(BOX, exist_ok=True)
    open(f"{BOX}/our_{name}.py", "w", encoding="utf-8").write(text)
    left = sorted({f"{c.name}: {w}" for c, w in failed})
    (old, a, _), (new, b, log) = results(TESTS + "/test", "test." + name), results(BOX, "our_" + name)
    open(f"{BOX}/our_{name}.log", "w", encoding="utf-8").write(log)
    clean = lambda rows: {re.sub(r"[\w.]*?(\w+(\.\w+)?)\)$", r"\1)", k.replace("our_", "")): v for k, v in rows.items()}
    old, new = clean(old), clean(new)
    other = [f"{k}: {v} -> {new.get(k)}" for k, v in old.items() if new.get(k) != v]
    return f"{V} {name}: {n} functions, not rebuilt {len(failed)} {left[:4]}; tests {a} -> {b}, other result: {len(other)} {other[:6]}"


if __name__ == "__main__":
    with ThreadPoolExecutor(3) as pool:
        for row in pool.map(one, sys.argv[2:]):
            print(row, flush=True)
