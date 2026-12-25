"""Full test suite in parallel (lab only): every test module in its own process, N at a time, counts added up.

The number of tests found by the normal loader is compared with the number run, so no test can get lost.
Usage: python lab/par_suite.py [workers]      Exit code 0 only when every module passed and the counts agree.
"""
import re
import subprocess
import sys
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SLOW = ("test_realpc_bugs", "test_locked", "test_slow_greetings", "test_seedhash", "test_gui_02", "test_stage3_closing",
        "test_risc", "test_lookups", "test_ai_chat")            # started first, so they do not run alone at the end
ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]


def count(suite):
    return sum(count(t) if isinstance(t, unittest.TestSuite) else 1 for t in suite)


def one(name):
    t = time.monotonic()
    p = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", f"{name}.py"], cwd=ROOT,
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    m = re.search(r"^Ran (\d+) test", p.stderr, re.M)
    s = re.search(r"skipped=(\d+)", p.stderr)
    return name, p.returncode, int(m[1]) if m else 0, int(s[1]) if s else 0, time.monotonic() - t, p.stdout + p.stderr


def main():
    workers = int(sys.argv[1]) if len(sys.argv) > 1 else 4
    names = sorted((p.stem for p in (ROOT / "tests").glob("test_*.py")),
                   key=lambda n: (n not in SLOW, -(ROOT / "tests" / f"{n}.py").stat().st_size))
    start = time.monotonic()
    with ThreadPoolExecutor(workers) as pool:
        rows = list(pool.map(one, names))
    found = count(unittest.defaultTestLoader.discover(str(ROOT / "tests")))
    ran, bad = sum(r[2] for r in rows), [r for r in rows if r[1] != 0]
    for r in bad:
        print(f"--- {r[0]} (exit {r[1]})\n{r[5][-6000:]}")
    print("slowest:", ", ".join(f"{r[0]} {r[4]:.0f}s" for r in sorted(rows, key=lambda r: -r[4])[:6]))
    print(f"modules {len(rows)}, found {found}, ran {ran}, skipped {sum(r[3] for r in rows)}, "
          f"modules failed {len(bad)}, {time.monotonic() - start:.0f}s with {workers} workers")
    return 0 if not bad and found == ran else 1


if __name__ == "__main__":
    sys.exit(main())
