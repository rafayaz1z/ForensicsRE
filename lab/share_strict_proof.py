"""LAB ONLY. Proof for session 2026-12-12c task 1 (strict share path rule, G35).

    py -3.14 lab/share_strict_proof.py [--out docs/oracle/<name>.txt]

1. Builds a throw-away hand-built case (tests/cases.analyzed_case) in lab/out/share-strict-proof/<time>/ and runs a real
   `run.py report --share` process on it; prints the screen output (with the kept identity fields line).
2. For every hostile path form, puts it into each known path field of that case's report data (evidence path, finding
   location, work-file name), runs share_data() and the HTML writer, and prints the value shown; then puts the raw value
   back after sharing and shows that honesty rule R10 refuses the report.
Writes only inside lab/out/ and the --out file. Evidence is never run (the hand-built samples are byte strings).
"""
import argparse
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
lines = []


def out(text=""):
    lines.append(text)
    print(text)


def main():
    import cases
    from forensicsre.report import document, honesty, share
    from forensicsre.report.html import render_html
    from forensicsre.report.model import build_report_data
    from test_stage3_share_strict import HOSTILE
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    a = ap.parse_args()
    base = ROOT / "lab" / "out" / "share-strict-proof" / time.strftime("%Y%m%dT%H%M%S")
    base.mkdir(parents=True)
    case = cases.analyzed_case(base)
    out(f"Throw-away case {case.case_id} in {base.relative_to(ROOT)}")
    r = subprocess.run([sys.executable, str(ROOT / "run.py"), "--root", str(base), "report", "--case", case.case_id,
                        "--share", "--format", "html"], capture_output=True, text=True, encoding="utf-8")
    out(f"run.py report --share: exit {r.returncode}")
    for ln in r.stdout.splitlines():
        out("  | " + ln.replace(str(base), "<base>"))
    html = (case.dir / "reports" / "R0001" / "report.html").read_text(encoding="utf-8")
    checks = [("exit 0", r.returncode == 0),
              ("kept identity fields printed", "Kept in the shared version: examiner name, case title, "
                                               "authorization statement" in r.stdout),
              ("identity note in the report", "examiner name, case title and authorization statement are kept" in html),
              ("case folder not in the report", str(case.dir) not in html)]
    out("")
    out("Hostile values in every known field (data of the same case, NOW fixed):")
    now = "2026-12-12T10:00:00+00:00"
    for value, expected in HOSTILE:
        data = build_report_data(case, now)
        data["evidence"][0]["path"] = value
        data["findings"][0]["location"] = value
        if data["work_files"]:
            data["work_files"][0]["name"] = value
        shared = share.share_data(data)
        page, result = render_html(shared)
        shown = (shared["evidence"][0]["path"], shared["findings"][0]["location"],
                 shared["work_files"][0]["name"] if shared["work_files"] else None)
        ok_shared = result["ok"] and all(v == expected for v in shown if v is not None)
        shared["evidence"][0]["path"] = value                      # put the raw value back after sharing
        res = honesty.check(shared, document.build_segments(shared))
        refused = [p["text"] for p in res["problems"] if p["rule"] == "R10"]
        out(f"  {value!r:40} -> {shown[0]!r:38} rendered ok={result['ok']}; raw value back: "
            f"{'REFUSED' if refused else 'NOT refused'} ({refused[0] if refused else '-'})")
        checks.append((f"{value!r} shortened and rendered", ok_shared))
        checks.append((f"{value!r} refused when left raw", bool(refused)))
    out("")
    failed = [n for n, ok in checks if not ok]
    out(f"Checks: {len(checks) - len(failed)} of {len(checks)} passed")
    for n in failed:
        out(f"  FAILED: {n}")
    out("RESULT: " + ("all checks passed" if not failed else "some checks FAILED"))
    if a.out:
        Path(a.out).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
