"""LAB ONLY. Proof for checkpoint 3f2: a real `run.py report --share` on an existing case.

    py -3.14 lab/stage3f2_proof.py --case DC3F-WIN2 [--out docs/oracle/<name>.txt]

Reads the evidence (SHA-256 before and after; the evidence is never run), runs one real `run.py report --share`
process, then compares the shared report with the newest normal report of the same case: local paths (drive letter,
UNC, home) in the saved HTML, the case folder and the evidence folders absent, the evidence file names, SHA-256 and
finding ids present, the report_created entry with share true, honesty notes, custody verify. Writes only what
`run.py report` writes (a new report folder and one custody entry) and the --out file inside the project.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
lines = []


def out(text=""):
    lines.append(text)
    print(text)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    from forensicsre.core.case import Case
    from forensicsre.report.share import LEFT_OUT, PATH_RE
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", required=True)
    ap.add_argument("--out")
    a = ap.parse_args()
    case = Case(ROOT, a.case)
    evidence = case.evidence.all()
    before = {e["id"]: sha(e["path"]) for e in evidence}
    normal = sorted(p for p in (case.dir / "reports").iterdir() if (p / "report.html").exists())
    out(f"3f2 proof on case {a.case}, Python {sys.version.split()[0]}, {sys.platform}")
    out(f"evidence: {', '.join(f'{e['id']} {Path(e['path']).name} sha256 {before[e['id']]}' for e in evidence)}")
    r = subprocess.run([sys.executable, str(ROOT / "run.py"), "report", "--case", a.case, "--share"],
                       capture_output=True, text=True, encoding="utf-8", errors="backslashreplace")
    out("$ run.py report --case " + a.case + " --share")
    out(r.stdout.rstrip("\n"))
    if r.stderr:
        out("stderr: " + r.stderr.rstrip("\n"))
    out(f"(exit {r.returncode})")
    entry = case.custody.entries()[-1]
    folder = case.dir / "reports" / entry["detail"]["report_id"]
    html = (folder / "report.html").read_text(encoding="utf-8")
    ref = (normal[-1] / "report.html").read_text(encoding="utf-8") if normal else ""
    notes = json.loads((folder / "honesty-notes.json").read_text(encoding="utf-8"))["notes"]
    after = {e["id"]: sha(e["path"]) for e in evidence}
    ok, msg, count = case.custody.verify()
    hashes = lambda t: sorted(set(re.findall(r"\b[0-9a-f]{64}\b", t)))           # noqa: E731
    ids = lambda t: sorted(set(re.findall(r"\bF\d{4}\b", t)))                     # noqa: E731
    checks = {
        "exit 0": r.returncode == 0,
        "report_created with share true": entry["action"] == "report_created" and entry["detail"].get("share") is True,
        "no drive-letter, UNC or home path in the shared HTML": PATH_RE.search(html) is None,
        "case folder absent": str(case.dir) not in html and str(case.dir).replace("\\", "/") not in html,
        "evidence folders absent": all(str(Path(e["path"]).parent) not in html for e in evidence),
        "evidence file names present": all(Path(e["path"]).name in html for e in evidence),
        "left-out line present": LEFT_OUT in html,
        "evidence SHA-256 present": all(e["sha256"] in html for e in evidence),
        "same finding ids as the newest normal report": not ref or ids(html) == ids(ref),
        "custody verify intact": ok,
        "evidence unchanged (SHA-256 before = after)": before == after,
    }
    if ref:
        only_normal = sorted(set(hashes(ref)) - set(hashes(html)))
        out(f"newest normal report {normal[-1].name}: SHA-256 values only in it: {len(only_normal)} "
            "(the custody fingerprint changes with every new entry; evidence and work-file values must be shared)")
        path_lines = [l.strip() for l in ref.split("\n") if PATH_RE.search(l)]
        out(f"lines with a local path in {normal[-1].name}: {len(path_lines)}; in the shared report: "
            f"{len([l for l in html.split(chr(10)) if PATH_RE.search(l)])}")
    out(f"honesty notes in the shared report: {len(notes)}")
    for n in notes:
        out(f"  note: {n['text']}")
    out("report_created detail: " + json.dumps(entry["detail"], sort_keys=True))
    for name, good in checks.items():
        out(f"{name}: {'yes' if good else 'NO'}")
    out(f"custody verify: {msg} ({count} lines)")
    out(f"RESULT: {'all checks passed' if all(checks.values()) else 'FAILED'}")
    if a.out:
        p = (ROOT / a.out).resolve()
        if ROOT not in p.parents:
            raise SystemExit("--out must be inside the project")
        p.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
