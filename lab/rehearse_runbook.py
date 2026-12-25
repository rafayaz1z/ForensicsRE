"""LAB ONLY. Rehearse docs/DEMO_RUNBOOK.md exactly as written, on Windows (owner request 2026-12-15).

    py -3.14 lab/rehearse_runbook.py [--scenarios 1 2 3 4 4b 5] [--suffix 2] [--out FILE]

Reads the scenario tables of the runbook. Every row's command is run as written in PowerShell (powershell.exe
-NoProfile -Command), from the project folder, one after another; its output is checked against every backticked
snippet of the "Expected lines" column (spaces collapsed; "..." stands for any text between the pieces, in order)
and timed. A `serve` row is started as its own process: the address it prints is fetched with urllib on 127.0.0.1
(the start page and the findings list), the findings list must show every finding title of `finding list`, then
the process is stopped (only this process, started here). --suffix N renames the case ids (DEMO-A becomes DEMO-AN)
for a repeat run, because case ids are never reused and case folders are never deleted.
Writes a report (default lab/out/runbook-rehearsal-<time>.txt). Exit code 0 when every step matched.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEAD = re.compile(r"^## Scenario (\d+(?:b|-offline)?)(?![\w-])")
TOUR = re.compile(r"^## Capabilities (tour)\b")
ROW = re.compile(r"^\|\s*(\d+)\s*\|(.*)\|(.*)\|(.*)\|\s*$")
TICKS = re.compile(r"`([^`]+)`")
CASE = re.compile(r"\bDEMO-([ABCT]|P4X|P7F|P[4567])\b")


def number(text: str):
    """Scenario number, or a text such as "4b" (optional scenario) or "7-offline"."""
    return int(text) if text.isdigit() else text


def parse(text: str) -> dict:
    out, cur = {}, None
    for line in text.splitlines():
        m = HEAD.match(line) or TOUR.match(line)
        if m:
            cur = number(m.group(1))
            out[cur] = []
            continue
        if line.startswith("## "):
            cur = None
            continue
        r = ROW.match(line)
        if cur is None or not r:
            continue
        cmds = TICKS.findall(r.group(2))
        cmd = cmds[0] if len(cmds) == 1 and r.group(2).strip() == f"`{cmds[0]}`" else r.group(2).strip()
        out[cur].append({"step": r.group(1), "command": cmd, "time": r.group(3).strip(),
                         "expected": TICKS.findall(r.group(4)), "serve": " run.py serve " in f" {cmd} "})
    return out


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def matches(snippet: str, output: str) -> bool:
    out = _norm(output)
    pos = 0
    for piece in (_norm(p) for p in snippet.split("...")):
        if not piece:
            continue
        i = out.find(piece, pos)
        if i < 0:
            return False
        pos = i + len(piece)
    return True


def with_suffix(text: str, suffix: str) -> str:
    return CASE.sub(lambda m: f"DEMO-{m.group(1)}{suffix}", text) if suffix else text


def run_serve(cmd: str, titles: list[str], log) -> tuple[bool, str, float]:
    t0 = time.monotonic()
    args = cmd.split()
    exe = [sys.executable] + args[2:] if args[:2] == ["py", "-3.14"] else args
    proc = subprocess.Popen(exe, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            encoding="utf-8", errors="replace")
    lines, url = [], None
    try:
        while time.monotonic() - t0 < 20:
            line = proc.stdout.readline()
            if not line:
                break
            lines.append(line)
            m = re.search(r"(http://127\.0\.0\.1:\d+/[A-Za-z0-9_-]+/)", line)
            if m:
                url = m.group(1)
                break
        if not url:
            return False, "".join(lines) + "\n(no address printed)", time.monotonic() - t0
        start = urllib.request.urlopen(url, timeout=10).read().decode("utf-8", "replace")
        page = urllib.request.urlopen(url + "findings", timeout=10).read().decode("utf-8", "replace")
        import html
        text = html.unescape(re.sub(r"<[^>]+>", " ", page))
        missing = [t for t in titles if _norm(t) not in _norm(text)]
        log.write(f"  fetched {len(start)} + {len(page)} bytes from 127.0.0.1; finding titles shown "
                  f"{len(titles) - len(missing)} of {len(titles)}\n")
        ok = not missing and bool(titles)
        return ok, "".join(lines) + (f"\nmissing titles: {missing}" if missing else ""), time.monotonic() - t0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenarios", nargs="*", type=number, default=[1, 2, 3, 4, 5])
    ap.add_argument("--suffix", default="")
    ap.add_argument("--out")
    a = ap.parse_args()
    book = parse((ROOT / "docs" / "DEMO_RUNBOOK.md").read_text(encoding="utf-8"))
    out = Path(a.out) if a.out else ROOT / "lab" / "out" / f"runbook-rehearsal-{datetime.now():%Y%m%d-%H%M%S}.txt"
    all_ok = True
    with open(out, "x", encoding="utf-8", newline="\n") as log:
        for n in a.scenarios:
            total, bad, titles = 0.0, 0, []
            log.write(f"===== Scenario {n}\n")
            print(f"Scenario {n}")
            for s in book[n]:
                cmd = with_suffix(s["command"], a.suffix)
                exp = [with_suffix(e, a.suffix) for e in s["expected"]]
                if s["serve"]:
                    ok, text, dt = run_serve(cmd, titles, log)
                    missing = [] if ok else ["findings shown on the web page"]
                else:
                    t0 = time.monotonic()
                    p = subprocess.run(["powershell.exe", "-NoProfile", "-Command", cmd], cwd=ROOT,
                                       capture_output=True, text=True, encoding="utf-8", errors="replace")
                    dt = time.monotonic() - t0
                    text = p.stdout + p.stderr
                    missing = [e for e in exp if not matches(e, text)]
                    if p.returncode:
                        missing.append(f"exit code {p.returncode}")
                    if " finding list " in f" {cmd} ":
                        titles = [m.group(1).strip() for m in re.finditer(r"^F\d{4}\s+\w+\s+\S+\s+(.+)$", text, re.M)]
                total += dt
                ok = not missing
                bad += not ok
                print(f"  [{'ok' if ok else 'MISMATCH'}] step {s['step']} ({dt:.1f} s, runbook says {s['time']})")
                log.write(f"--- step {s['step']} ({dt:.1f} s; runbook: {s['time']}): {'ok' if ok else 'MISMATCH'}\n"
                          f"$ {cmd}\n{text.rstrip()}\n" + "".join(f"  NOT FOUND: {m}\n" for m in missing) + "\n")
            all_ok &= bad == 0
            line = f"Scenario {n}: {len(book[n]) - bad} of {len(book[n])} steps matched, total {total:.0f} s"
            print(line)
            log.write(line + "\n\n")
    print(f"{'ALL MATCHED' if all_ok else 'MISMATCHES'}; report {out}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
