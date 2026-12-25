"""Stage 4a proof (lab only): real run.py processes on a hostile hand-built GPT image inside lab/out.

Builds a throw-away project folder (addons, packs copied), a case, one hostile image (overlap, broken entry CRC,
no backup, a partition name with ESC, BEL, RLO, <script> and Urdu), runs `run.py analyze --addon disk`,
`run.py report --format html`, `custody verify`, and checks: exit codes, no raw control characters in the output,
the evidence file unchanged, only the expected work file. Output shown with escapes as \\xNN.
Usage: py -3.14 lab/stage4a_proof.py --out docs/oracle/stage4a-proof-windows-2026-12-13.txt
"""
import argparse
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
import disk_builders as D  # noqa: E402


def shown(text: str) -> str:
    out = []
    for ch in text:
        o = ord(ch)
        if ch == "\n" or (32 <= o < 127):
            out.append(ch)
        elif o < 256:
            out.append(f"\\x{o:02x}")
        else:
            out.append(f"\\u{o:04x}" if o < 0x10000 else f"\\U{o:08x}")
    return "".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    work = ROOT / "lab" / "out" / "proof-4a"
    if work.exists():
        raise SystemExit(f"{work} exists; use a fresh folder (nothing is deleted by this script)")
    work.mkdir(parents=True)
    shutil.copytree(ROOT / "addons", work / "addons")
    shutil.copytree(ROOT / "packs", work / "packs")
    name = "\x1b[2J\x07‮evil<script>alert(1)</script> اردو"
    img = D.gpt_image([(D.LINUX, 2048, 5000, name), (D.BASIC, 4000, 6000, "data")], size_sectors=16384,
                      break_entries_crc=True, backup="none")
    ev_path = work / "hostile.dd"
    ev_path.write_bytes(img)
    before = hashlib.sha256(img).hexdigest()
    run = [sys.executable, str(ROOT / "run.py"), "--root", str(work)]
    log, checks = [], []

    def call(*a, stdin=None):
        p = subprocess.run(run + list(a), input=stdin, capture_output=True, text=True, encoding="utf-8",
                           errors="replace")
        log.append(f"$ run.py {' '.join(a)}\nexit {p.returncode}\n{shown(p.stdout)}{shown(p.stderr)}")
        return p

    p = call("init", "--case-id", "P4A", "--examiner", "Lab Examiner", "--title", "Stage 4a proof", "--authorized")
    checks.append(("init exit 0", p.returncode == 0))
    p = call("evidence", "add", str(ev_path), "--case", "P4A")
    checks.append(("evidence add exit 0", p.returncode == 0))
    p = call("analyze", "--case", "P4A", "--evidence", "E001", "--addon", "disk")
    checks.append(("analyze exit 0", p.returncode == 0))
    checks.append(("analyze output has no raw ESC, BEL or RLO",
                   not any(c in p.stdout for c in ("\x1b", "\x07", "‮"))))
    checks.append(("attention medium", "Attention: medium" in p.stdout))
    p = call("finding", "list", "--case", "P4A")
    checks.append(("finding list has no raw control characters", not any(c in p.stdout for c in ("\x1b", "\x07",
                                                                                                  "‮"))))
    p = call("report", "--case", "P4A", "--format", "both")
    checks.append(("report saved (exit 0)", p.returncode == 0))
    html_path = work / "cases" / "P4A" / "reports" / "R0001" / "report.html"
    html = html_path.read_text(encoding="utf-8") if html_path.exists() else ""
    checks.append(("report HTML has no <script>alert", "<script>alert" not in html))
    checks.append(("report HTML shows [U+001B] and [U+202E]", "[U+001B]" in html and "[U+202E]" in html))
    p = call("custody", "verify", "--case", "P4A")
    checks.append(("custody chain intact", p.returncode == 0))
    checks.append(("evidence file unchanged", hashlib.sha256(ev_path.read_bytes()).hexdigest() == before))
    wf = sorted(x.name for x in (work / "cases" / "P4A" / "work").iterdir())
    checks.append(("work files: E001-disk-001.json only", wf == ["E001-disk-001.json"]))
    lines = ["Stage 4a proof: real run.py processes on a hostile hand-built GPT image (lab/out/proof-4a)", ""]
    lines += log
    lines.append("")
    lines += [f"{'PASS' if ok else 'FAIL'}  {t}" for t, ok in checks]
    lines.append(f"{sum(ok for _, ok in checks)} of {len(checks)} checks passed")
    Path(args.out).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(lines[-1])
    return 0 if all(ok for _, ok in checks) else 1


if __name__ == "__main__":
    sys.exit(main())
