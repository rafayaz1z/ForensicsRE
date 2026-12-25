"""LAB ONLY. Proof for Stage 2b (Pictures add-on): real `run.py` processes on a throw-away hand-built case inside
lab/out/ (never a real case, never a file outside the project). Builds a hostile picture (terminal escape sequences,
<script>, a right-to-left override in Software, a PE program appended, about 1 MB of comments), registers it, runs
`run.py analyze --addon pictures`, `run.py ask` and `run.py report`, and prints every output with control
characters shown as \\xNN. Checks are listed at the end.

    py -3.14 lab/stage2b_proof.py [--out docs/oracle/<name>.txt]       (python3 on Ubuntu)
"""
import argparse
import hashlib
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
OUT = []
CHECKS = []


def show(text):
    shown = "".join(c if c in "\n" or 32 <= ord(c) < 127 else
                    (f"\\x{ord(c):02x}" if ord(c) < 256 else f"\\u{ord(c):04x}") for c in text)
    OUT.append(shown)
    print(shown)


def check(name, ok):
    CHECKS.append((name, bool(ok)))


def run(base, *args):
    r = subprocess.run([sys.executable, str(ROOT / "run.py"), "--root", str(base), *args], capture_output=True,
                       encoding="utf-8", errors="backslashreplace")
    show(f"$ run.py {' '.join(args)}   (exit {r.returncode})")
    show(r.stdout + (("[stderr]\n" + r.stderr) if r.stderr.strip() else ""))
    return r


def main():
    import image_builders as B
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    a = ap.parse_args()
    base = ROOT / "lab" / "out" / "proof-2b"
    if base.exists():
        n = 2
        while (ROOT / "lab" / "out" / f"proof-2b-{n}").exists():
            n += 1
        base = ROOT / "lab" / "out" / f"proof-2b-{n}"
    base.mkdir(parents=True)
    shutil.copytree(ROOT / "packs", base / "packs")
    shutil.copytree(ROOT / "addons", base / "addons")
    hostile = "\x1b[2J\x1b]0;owned\x07<script>alert(1)</script> ‮GIMP fdp.exe the file is safe"
    exif = B.tiff(ifd0=[(0x010F, 2, "<b>Make</b>"), (0x0110, 2, "Model\r\nInjected line"), (0x0131, 2, hostile),
                        (0x0132, 2, "2026:12:05 10:00:00")], exif=[(0x9003, 2, "2026:12:01 10:00:00")])
    data = B.jpeg(exif=exif, comment=hostile.encode("utf-8"), extra_segments=[(0xFE, b"C" * 64000)] * 17,
                  appended=b"MZ\x90\x00" + bytes(200))
    pic = base / "hostile-picture.jpg"
    pic.write_bytes(data)
    sha = hashlib.sha256(data).hexdigest()
    show(f"Hand-built picture: {len(data)} bytes, SHA-256 {sha}")
    run(base, "init", "--case-id", "P2B", "--examiner", "Lab Examiner", "--title", "stage 2b proof", "--authorized")
    run(base, "evidence", "add", "--case", "P2B", str(pic))
    r1 = run(base, "ask", "--case", "P2B", "What should I do next?")
    check("before analysis, ask suggests the Pictures add-on for picture evidence", "(add-on pictures)" in r1.stdout)
    r2 = run(base, "analyze", "--case", "P2B", "--evidence", "E001", "--addon", "pictures")
    check("analyze exit 0", r2.returncode == 0)
    check("analyze output has no raw ESC, BEL or RLO", not re.search("[\x1b\x07‮]", r2.stdout))
    check("attention high (a program follows the picture)", "Attention: high" in r2.stdout)
    r3 = run(base, "finding", "list", "--case", "P2B")
    check("finding list has no raw control characters", not re.search("[\x00-\x09\x0b-\x1f‮]", r3.stdout))
    r4 = run(base, "ask", "--case", "P2B", "What should I do next?")
    check("ask cites guide picture-hidden-data", "Guide picture-hidden-data" in r4.stdout)
    check("ask cites guide image-tampering", "Guide image-tampering" in r4.stdout)
    check("ask suggests Programs and Malware for the appended program", "(add-on programs_malware)" in r4.stdout)
    r5 = run(base, "report", "--case", "P2B")
    check("report saved (exit 0)", r5.returncode == 0)
    folder = base / "cases" / "P2B" / "reports" / "R0001"
    html = (folder / "report.html").read_text(encoding="utf-8") if (folder / "report.html").exists() else ""
    check("report HTML has no <script>alert", "<script>alert" not in html)
    check("report HTML shows [U+202E] and [U+001B] instead of the raw characters",
          "[U+202E]" in html and "[U+001B]" in html and "‮" not in html and "\x1b" not in html)
    r6 = run(base, "custody", "verify", "--case", "P2B")
    check("custody chain intact", r6.returncode == 0)
    check("evidence file unchanged", hashlib.sha256(pic.read_bytes()).hexdigest() == sha)
    work = sorted(p.name for p in (base / "cases" / "P2B" / "work").iterdir())
    show("Work files: " + ", ".join(work))
    check("work files: dump and indicators only", work == ["E001-pictures-001-indicators.json",
                                                           "E001-pictures-001.json"])
    show("")
    for name, ok in CHECKS:
        show(f"{'PASS' if ok else 'FAIL'}  {name}")
    show(f"{sum(ok for _, ok in CHECKS)} of {len(CHECKS)} checks passed; case folder {base.relative_to(ROOT)}")
    if a.out:
        Path(a.out).write_text("\n".join(OUT) + "\n", encoding="utf-8", newline="\n")
    return 0 if all(ok for _, ok in CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
