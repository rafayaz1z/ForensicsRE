"""LAB ONLY. Real two-process race on one case (Stage 3 checkpoint 3f3, custody lock).

    py -3.14 lab/stage3f3_race.py [--rounds N] [--no-lock]        (Ubuntu: python3 lab/stage3f3_race.py)

Each round makes a throw-away project folder in lab/out/race-3f3/ (packs copied, case RACE, one small evidence file
written by this script) and then starts, at the same moment, FOUR real processes:
  * two appenders (this script with --append), each adding 25 custody entries "race_append" to the case, with
    random pauses of 0 to 20 ms so their writes interleave with everything else;
  * two real "run.py report --case RACE --format html" processes.
Afterwards (read only) it checks: every process exited 0; custody verify says "chain intact"; exactly 50 race_append
entries, 25 per appender; every report folder has exactly one report_created entry; no .partial file is left.

--no-lock (demonstration only): the two APPENDERS replace the lock with "no lock" inside their own process (a
monkeypatch in this lab script; the product code is not changed). It shows what the old code could do; whether the
chain breaks in a given run depends on timing, so a clean result there proves nothing.
Writes only inside lab/out/race-3f3/. No network. Deletes nothing. Runs no evidence file.
"""
import argparse
import contextlib
import json
import random
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
APPENDS = 25


def appender(root, case_id, tag, no_lock):
    from forensicsre.core import custody as custody_mod
    from forensicsre.core.case import Case
    if no_lock:
        custody_mod.file_lock = lambda *a, **k: contextlib.nullcontext()
    case = Case(root, case_id)
    rnd = random.Random(tag)
    for i in range(APPENDS):
        case.custody.record("race_append", {"writer": tag, "n": i})
        time.sleep(rnd.uniform(0, 0.02))
    return 0


def one_round(base, n, no_lock):
    from forensicsre.core.case import Case
    root = base / f"r{n}"
    root.mkdir(parents=True)
    shutil.copytree(ROOT / "packs", root / "packs")
    sample = root / "sample.bin"
    sample.write_bytes(b"ForensicsRE 3f3 race sample, plain bytes, never run.\n" * 64)
    case = Case.create(root, "RACE", "Race test", "3f3 race round", True)
    case.evidence.add(sample, "race sample")
    me = [sys.executable, str(Path(__file__).resolve())]
    cmds = [me + ["--append", str(root), "RACE", f"A{n}"] + (["--no-lock"] if no_lock else []),
            me + ["--append", str(root), "RACE", f"B{n}"] + (["--no-lock"] if no_lock else []),
            [sys.executable, str(ROOT / "run.py"), "--root", str(root), "report", "--case", "RACE", "--format", "html"],
            [sys.executable, str(ROOT / "run.py"), "--root", str(root), "report", "--case", "RACE", "--format", "html"]]
    procs = [subprocess.Popen(c, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) for c in cmds]
    outs = [p.communicate(timeout=300)[0] for p in procs]
    codes = [p.returncode for p in procs]
    case = Case(root, "RACE")
    ok, message, count = case.custody.verify()
    entries = case.custody.entries()
    appends = [e for e in entries if e.get("action") == "race_append"]
    per = {}
    for e in appends:
        per[e["detail"]["writer"]] = per.get(e["detail"]["writer"], 0) + 1
    created = [e["detail"].get("report_id") for e in entries if e.get("action") == "report_created"]
    mism = [e for e in entries if e.get("action") == "report_fingerprint_mismatch"]
    flagged = [e["detail"].get("report_id") for e in entries
               if e.get("action") == "report_created" and e["detail"].get("fingerprint_mismatch")]
    folders = sorted(p.name for p in (case.dir / "reports").iterdir() if p.is_dir())
    partials = sorted(str(p.relative_to(case.dir)) for p in (case.dir / "reports").rglob("*.partial"))
    one_each = all(created.count(f) == 1 for f in folders) and sorted(created) == folders
    seqs = [e.get("seq") for e in entries]
    good = (codes == [0, 0, 0, 0] and ok and len(appends) == 2 * APPENDS
            and sorted(per.values()) == [APPENDS, APPENDS] and one_each and not partials and len(folders) == 2
            and seqs == list(range(1, len(entries) + 1)))
    print(f"round {n}: exit codes {codes}; custody verify: {'OK ' if ok else 'FAILED '}{message} ({count} lines); "
          f"race_append {len(appends)} {dict(sorted(per.items()))}; report folders {folders}; report_created "
          f"{created}; fingerprint_mismatch true in {flagged or 'none'}; report_fingerprint_mismatch entries "
          f"{len(mism)}; .partial files {partials or 'none'}; seq 1..{len(entries)} without gaps or doubles: "
          f"{seqs == list(range(1, len(entries) + 1))} -> {'PASS' if good else 'FAIL'}")
    for c, o in zip(codes, outs):
        if c != 0:
            print("   output of a process that failed:\n   " + o.strip().replace("\n", "\n   "))
    return good


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--no-lock", action="store_true")
    ap.add_argument("--append", nargs=3, metavar=("ROOT", "CASE", "TAG"))
    a = ap.parse_args()
    if a.append:
        return appender(Path(a.append[0]), a.append[1], a.append[2], a.no_lock)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = ROOT / "lab" / "out" / "race-3f3" / (stamp + ("-nolock" if a.no_lock else ""))
    print(f"3f3 race: {a.rounds} round(s), mode {'NO LOCK in the appenders (demonstration)' if a.no_lock else 'lock'}, "
          f"Python {sys.version.split()[0]}, {sys.platform}, folder {base.relative_to(ROOT)}")
    results = [one_round(base, n, a.no_lock) for n in range(1, a.rounds + 1)]
    print(f"RESULT: {sum(results)} of {len(results)} rounds passed")
    if a.no_lock:
        return 0
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
