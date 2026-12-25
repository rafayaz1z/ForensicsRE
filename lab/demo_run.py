"""LAB ONLY. Run one demo scenario end to end and print PASS or FAIL against its ground truth.

    py -3.14 lab/demo_run.py 1|2|3 [--image PATH]          (Windows)
    py -3.14 lab/demo_run.py 4|4b|5|6|7|7-offline|8|tour [--target IP] (Windows: runs the rows of docs/DEMO_RUNBOOK.md, see run_files)
    py -3.14 lab/demo_run.py gui-1 ... gui-8 [--image PATH]  (the scenarios through the GUI, compared with run.py; lab/demo_gui.py)
    python3 lab/demo_run.py 1|2|3 [--image PATH]           (Ubuntu)

Before anything else the image (default lab/demo/scenarioN.img, git-ignored) is checked against
lab/demo/images.sha256; a missing or different image stops the run before a case is made.
Then it runs the docs/DEMO_RUNBOOK.md commands in order through run.py, in a new case DEMO<N>-<time> under
cases/ (git-ignored; nothing is ever deleted): init, evidence add, analyze --addon disk --carve with raised limits,
for scenario 1 the photo extracted from the data disk (evidence add, analyze without --addon: chosen by content),
finding list, ask, timeline, score against lab/demo/truth/scenarioN.json with the saved Sleuth Kit found list
(lab/demo/truth/scenarioN-tsk.json, made in the lab VM from the same image), evidence verify, custody verify,
report --share. Every command must succeed; the score must equal the expected numbers in EXPECT (the known misses
are explained in docs/DEMO_RUNBOOK.md). Full output: lab/out/demo-run-s<N>-<time>.log.
Exit code 0 = PASS, 1 = FAIL, 2 = could not start.
"""
from __future__ import annotations

import argparse
import os
import hashlib
import json
import shlex
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "lab" / "demo"
TARGET = "192.168.20.128"                                       # scenario 7: the owner's Metasploitable VM on VMnet2
FILES = ROOT / "lab" / "demo_files"                       # files made on 2026-12-20; lab/demo itself is read-only
CASES = {4: "DEMO-P4", "4b": "DEMO-P4X", 5: "DEMO-P5", 6: "DEMO-P6", 7: "DEMO-P7", "7-offline": "DEMO-P7F", 8: "DEMO-P8", "tour": "DEMO-T"}
LIMITS = ["--max-read-mib", "8192", "--max-seconds", "1800", "--ntfs-records", "100000"]
TITLES = {1: "Demo scenario 1: insider cover-up", 2: "Demo scenario 2: ransomware with double extortion",
          3: "Demo scenario 3: tool comparison"}
# Expected ForensicsRE score per scenario (images of lab/demo/images.sha256, disk add-on 0.8.0).
EXPECT = {
    1: {"file_found": 69, "file_hash": 69, "deleted_found": 10, "carve_hash": 0, "indicator_found": 11},
    2: {"file_found": 64, "file_hash": 64, "deleted_found": 1, "carve_hash": 1, "indicator_found": 3},
    3: {"file_found": 21, "file_hash": 21, "deleted_found": 6, "carve_hash": 6, "indicator_found": 0},
}
PHOTO = "<photo extracted from E001>"


def check_image(img: Path, sums: Path) -> str:
    if not img.is_file():
        raise SystemExit(f"image not found: {img} (copy it from the lab VM; see docs/DEMO_RUNBOOK.md)")
    want = {}
    for line in sums.read_text(encoding="utf-8").splitlines():
        if line.strip():
            h, name = line.split(maxsplit=1)
            want[name.lstrip("*").strip()] = h.lower()
    h = hashlib.sha256()
    with open(img, "rb") as fh:
        while chunk := fh.read(8 * 1024 * 1024):
            h.update(chunk)
    got = h.hexdigest()
    if want.get(img.name) != got:
        raise SystemExit(f"{img.name}: SHA-256 {got} does not match {sums.name} ({want.get(img.name, 'not listed')})")
    return got


def steps(n: int, case: str, img: Path) -> list:
    s = [("init", ["init", "--case-id", case, "--examiner", "Demo run (lab/demo_run.py)", "--title", TITLES[n],
                   "--authorized"]),
         ("evidence add", ["evidence", "add", str(img), "--case", case, "--note", f"demo scenario {n} image"]),
         ("analyze disk", ["analyze", "--case", case, "--evidence", "E001", "--addon", "disk", "--carve", *LIMITS])]
    if n == 1:
        s += [("evidence add photo", ["evidence", "add", PHOTO, "--case", case, "--note",
                                      "site_photo.jpg extracted by the disk analysis of E001"]),
              ("analyze photo (add-on chosen by content)", ["analyze", "--case", case, "--evidence", "E002"])]
    s += [("finding list", ["finding", "list", "--case", case, "--min-severity", "low"]),
          ("ask", ["ask", "--case", case, "what should I do next?"]),
          ("timeline", ["timeline", "--case", case]),
          ("score", ["score", "--case", case, "--evidence", "E001", "--truth",
                     str(DEMO / "truth" / f"scenario{n}.json"), "--compare",
                     f"Sleuth Kit={DEMO / 'truth' / f'scenario{n}-tsk.json'}"]),
          ("evidence verify", ["evidence", "verify", "--case", case]),
          ("custody verify", ["custody", "verify", "--case", case]),
          ("report", ["report", "--case", case, "--share"])]
    return s


def file_hashes() -> dict:
    """SHA-256 of the files of the scenarios from 4 on, by path from the project folder."""
    out = {}
    for sums in (DEMO / "programs.sha256", DEMO / "traces.sha256", FILES / "files.sha256", ROOT / "lab" / "demo8" / "files.sha256"):
        for line in sums.read_text(encoding="utf-8").splitlines():
            if line.strip():
                h, path = line.split(maxsplit=1)
                out[f"lab/{sums.parent.name}/" + path.lstrip("*").strip()] = h.lower()
    return out


def runbook(n) -> list:
    """The rows of a scenario; scenario 8 has a runbook of its own."""
    import rehearse_runbook as rb
    return rb.parse((ROOT / "docs" / ("DEMO_RUNBOOK_8.md" if n == 8 else "DEMO_RUNBOOK.md")).read_text(encoding="utf-8"))[n]


def file_steps(n, case: str, target: str = TARGET) -> list:
    """Scenarios from 4 on: (arguments for run.py, expected lines) of every row of the runbook, with the case renamed.
    A row that is no run.py command (it only shows a saved text file) becomes ["powershell", the command]."""
    sys.path.insert(0, str(ROOT / "lab"))
    rows = runbook(n)
    name, out = CASES[n], []
    for r in rows:
        cmd = r["command"].replace(name, case).replace(TARGET, target)
        args = shlex.split(cmd.replace("\\", "/"))[3:] if cmd.startswith("py -3.14 run.py ") else ["powershell", cmd]
        out.append((args, [e.replace(name, case).replace(TARGET, target) for e in r["expected"]]))
    return out


def run_files(n, target: str = TARGET) -> int:
    """These scenarios hold single files and no ground truth: every expected line of the runbook must be printed."""
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    case, listed = f"DEMO{n}-{stamp}", file_hashes()
    rows = file_steps(n, case, target)
    print(f"Scenario {n}: checking the files against their saved SHA-256 ...", flush=True)
    for args, _ in rows:
        if args[:2] == ["evidence", "add"] and not args[2].startswith("cases/"):           # a file made by a step before has no saved value
            path = ROOT / args[2]
            got = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "file not found"
            if got != listed.get(args[2]):
                print(f"CANNOT START: {args[2]}: {got} (see docs/DEMO_RUNBOOK.md)")
                return 2
    print("  files OK")
    (ROOT / "lab" / "out").mkdir(exist_ok=True)
    log, ok_all, start = ROOT / "lab" / "out" / f"demo-run-s{n}-{stamp}.log", False, time.monotonic()
    server = subprocess.Popen([sys.executable, str(FILES / "tls_server.py")], stdout=subprocess.PIPE, text=True) if n == "tour" else None
    if server:
        print("  " + server.stdout.readline().strip())
        # the SNMP step asks our own test snmpd in the VM (lab/vx11_snmpd.sh, made-up test users); its passwords come from these variables
        os.environ.setdefault("FRE_SNMP_AUTH", "vx11-auth-pass")
        os.environ.setdefault("FRE_SNMP_PRIV", "vx11-priv-pass")
        started = subprocess.run(["ssh", "-o", "BatchMode=yes", "forensicsre-vm", "bash vx11_snmpd.sh start"], stdin=subprocess.DEVNULL, capture_output=True, text=True)
        print(f"  SNMP test server in the VM: {'started' if started.returncode == 0 else 'NOT started: ' + (started.stderr or started.stdout).strip()[:200]}")
        # tour-2: our SQL Server stand-in on 127.0.0.1 (answers only PRELOGIN) and our own net-snmp with Cisco's AES forms in the VM (lab/vx17_snmpd.sh)
        sql = subprocess.Popen([sys.executable, str(ROOT / "lab" / "fake_mssql.py"), "1433", "14340", "15.0.2000.5", "0", "1200"], stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        copied = subprocess.run(["scp", "-q", "-o", "BatchMode=yes", str(ROOT / "lab" / "vx17_snmpd.sh"), "forensicsre-vm:/run/user/1000/vx17_snmpd.sh"], stdin=subprocess.DEVNULL, capture_output=True, text=True)
        cisco = subprocess.run(["ssh", "-o", "BatchMode=yes", "forensicsre-vm", "bash /run/user/1000/vx17_snmpd.sh start"], stdin=subprocess.DEVNULL, capture_output=True, text=True) if copied.returncode == 0 else copied
        print(f"  SNMP test server with Cisco's AES forms in the VM: {(cisco.stdout or cisco.stderr).strip()[:200]}")
    try:
        ok_all = _run_rows(rows, log)
    finally:
        if server:
            server.terminate()
            server.wait(timeout=10)
            stopped = subprocess.run(["ssh", "-o", "BatchMode=yes", "forensicsre-vm", "bash vx11_snmpd.sh stop"], stdin=subprocess.DEVNULL, capture_output=True, text=True)
            print(f"  SNMP test server in the VM: {(stopped.stdout or stopped.stderr).strip()[:200]}")
            sql.terminate()
            sql.wait(timeout=10)
            stopped = subprocess.run(["ssh", "-o", "BatchMode=yes", "forensicsre-vm", "bash /run/user/1000/vx17_snmpd.sh stop"], stdin=subprocess.DEVNULL, capture_output=True, text=True)
            print(f"  SQL Server stand-in stopped; SNMP test server with Cisco's AES forms: {(stopped.stdout or stopped.stderr).strip()[:200]}")
    print(f"{'PASS' if ok_all else 'FAIL'}: scenario {n}, case {case}, {time.monotonic() - start:.0f} s; log {log}")
    return 0 if ok_all else 1


def _run_rows(rows: list, log: Path) -> bool:
    import rehearse_runbook as rb
    ok_all = True
    with open(log, "x", encoding="utf-8", newline="\n") as lf:
        for number, (args, expected) in enumerate(rows, 1):
            run = (["powershell.exe", "-NoProfile", "-Command", args[1]] if args[0] == "powershell"
                   else [sys.executable, str(ROOT / "run.py"), *args])
            t0 = time.monotonic()
            p = subprocess.run(run, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
            took = time.monotonic() - t0
            missing = [e for e in expected if not rb.matches(e, p.stdout)] + ([f"exit code {p.returncode}"] if p.returncode else [])
            lf.write(f"$ run.py {' '.join(args)}\n{p.stdout}{p.stderr}" + "".join(f"  NOT FOUND: {m}\n" for m in missing) + "\n")
            ok_all &= not missing
            print(f"  [{'FAILED' if missing else 'ok'}] step {number} {' '.join(args[:2])[:70]}: {len(expected)} expected lines ({took:.1f} s)", flush=True)
            for m in missing:
                print(f"    not found: {m[:200]}")
    return ok_all


def judge(n: int, scores: dict) -> list:
    o, e = scores["ForensicsRE"], EXPECT[n]
    d = o["deleted_file"]
    ind = o.get("indicator", {"found": 0, "missed": [], "wrong": []})
    checks = [("files found", o["file"]["path_matched"], e["file_found"]),
              ("file hashes equal", o["file"]["hash_matched"], e["file_hash"]),
              ("deleted files found", d["path_matched"] + d.get("first_character_lost", 0), e["deleted_found"]),
              ("carved files with equal hash", o["carve"]["hash_matched"], e["carve_hash"]),
              ("planted actions found", ind["found"], e["indicator_found"]),
              ("planted actions wrong", len(ind["wrong"]), 0)]
    return [{"name": name, "got": got, "want": want, "ok": got == want} for name, got, want in checks]


def main() -> int:
    ap = argparse.ArgumentParser(description="run one demo scenario and print PASS or FAIL")
    ap.add_argument("scenario", type=lambda s: int(s) if s.isdigit() else s,
                    choices=(1, 2, 3, *CASES, *(f"gui-{i}" for i in range(1, 8)), "gui-7live", "gui-8"))
    ap.add_argument("--image", help="default lab/demo/scenarioN.img")
    ap.add_argument("--target", default=TARGET, help=f"scenario 7 only: address of the practice VM (default {TARGET})")
    a = ap.parse_args()
    if not a.target.startswith("192.168.20."):
        ap.error("--target must be an address on the closed lab network 192.168.20.x")
    n = a.scenario
    if isinstance(n, str) and n.startswith("gui-"):              # the scenario driven through the GUI (lab/demo_gui.py)
        import demo_gui
        return demo_gui.run(n, a.image)
    if n in CASES:
        return run_files(n, a.target)
    img = Path(a.image) if a.image else DEMO / f"scenario{n}.img"
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    case = f"DEMO{n}-{stamp}"
    print(f"Scenario {n}: checking {img} against lab/demo/images.sha256 ...", flush=True)
    try:
        sha = check_image(img, DEMO / "images.sha256")
    except SystemExit as exc:
        print(f"CANNOT START: {exc}")
        return 2
    print(f"  image OK, SHA-256 {sha}")
    (ROOT / "lab" / "out").mkdir(exist_ok=True)
    log = ROOT / "lab" / "out" / f"demo-run-s{n}-{stamp}.log"
    ok_all, t_all = True, time.monotonic()
    with open(log, "x", encoding="utf-8", newline="\n") as lf:
        for name, args in steps(n, case, img):
            if PHOTO in args:
                work = json.loads((ROOT / "cases" / case / "work" / "E001-disk-001.json").read_text(encoding="utf-8"))
                stored = next(e["stored_as"] for v in work["ntfs_volumes"] for e in v["extracted"]
                              if e["path"] == "/Pictures/site_photo.jpg")
                args = [str(ROOT / "cases" / case / "work" / stored) if x == PHOTO else x for x in args]
            t0 = time.monotonic()
            p = subprocess.run([sys.executable, str(ROOT / "run.py"), *args], cwd=ROOT, capture_output=True,
                               text=True, encoding="utf-8", errors="replace")
            dt = time.monotonic() - t0
            lf.write(f"$ run.py {' '.join(args)}\n{p.stdout}{p.stderr}(exit {p.returncode}, {dt:.1f} s)\n\n")
            good = p.returncode == 0 and (name != "custody verify" or "OK: chain intact" in p.stdout)
            ok_all &= good
            print(f"  [{'ok' if good else 'FAILED'}] {name} ({dt:.1f} s)", flush=True)
            if not good:
                print("    " + (p.stdout + p.stderr).strip().splitlines()[-1][:200])
                break
    if ok_all:
        work = ROOT / "cases" / case / "work"
        acc = sorted(work.glob("E001-accuracy-[0-9][0-9][0-9].json"))[-1]
        res = json.loads(acc.read_text(encoding="utf-8"))
        for c in judge(n, res["scores"]):
            ok_all &= c["ok"]
            print(f"  {'PASS' if c['ok'] else 'FAIL'}  {c['name']}: {c['got']} (expected {c['want']})")
        sk = res.get("agreement", {}).get("Sleuth Kit")
        if sk:
            print(f"  info  against Sleuth Kit: {sk['file']['path_matched']} of {sk['file']['reference']} files, "
                  f"{sk['file']['hash_matched']} of {sk['file']['hash_compared']} hashes equal")
    print(f"{'PASS' if ok_all else 'FAIL'}: scenario {n}, case {case}, {time.monotonic() - t_all:.0f} s; log {log}")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
