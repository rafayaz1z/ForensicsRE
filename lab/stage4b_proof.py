"""Stage 4b proof (lab only): real run.py processes on a hostile hand-built FAT image inside lab/out.

One MBR image with a FAT16 partition (hand-built by tests/fat_builders.py) holding: a file name with ESC, BEL, RLO
and <script>, an Urdu name, a 255-character name, a deleted file with a hostile long name, a looping chain, a
cross-link, FAT1 differing from FAT2 and a modified-before-created time. Runs `run.py analyze --addon disk`,
`finding list`, `report --format both`, `custody verify`; checks exit codes, no raw control characters on screen or
in the report, the evidence file unchanged, the work files and the extracted files (generated names, SHA-256 equal to
the file content in the builder). Output shown with escapes as \\xNN.
Usage: py -3.14 lab/stage4b_proof.py --out docs/oracle/stage4b-proof-windows-2026-12-13b.txt [--folder proof-4b]
"""
import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
import disk_builders as D  # noqa: E402
import fat_builders as F  # noqa: E402

sys.path.insert(0, str(ROOT / "lab"))
from stage4a_proof import shown  # noqa: E402

HOSTILE = "\x1b[2J\x07‮evil<script>alert(1)"


def image():
    b = F.FatImage("16")
    b.add_dir("/DOCS")
    b.add_file("/" + HOSTILE + ".txt", b"hostile name\n")
    b.add_file("/اردو فائل.txt", b"urdu\n")
    b.add_file("/" + "n" * 251 + ".txt", b"long\n")
    b.add_file("/DOCS/loop.bin", b"L" * 2000)
    b.add_file("/DOCS/a.bin", b"A" * 700)
    b.add_file("/DOCS/b.bin", b"B" * 700)
    b.add_file("/DOCS/when.txt", b"t", times={"created": (2024, 5, 1, 9, 0, 0), "modified": (2023, 1, 1, 9, 0, 0)})
    b.add_file("/DOCS/gone " + HOSTILE + ".txt", b"G" * 1500)
    b.delete("/DOCS/gone " + HOSTILE + ".txt")
    b.loop("/DOCS/loop.bin")
    b.crosslink("/DOCS/a.bin", "/DOCS/b.bin")
    b.fat2_differs(cluster=300)
    vol = b.build()
    n = len(vol) // 512
    img = bytearray(D.mbr_image([(0x06, 2048, n)], size_sectors=2048 + n + 64))
    img[2048 * 512:2048 * 512 + len(vol)] = vol
    return bytes(img), {"hostile": b"hostile name\n"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--folder", default="proof-4b")
    args = ap.parse_args()
    work = ROOT / "lab" / "out" / args.folder
    if work.exists():
        raise SystemExit(f"{work} exists; use a fresh folder (nothing is deleted by this script)")
    work.mkdir(parents=True)
    shutil.copytree(ROOT / "addons", work / "addons")
    shutil.copytree(ROOT / "packs", work / "packs")
    img, known = image()
    ev_path = work / "hostile-fat.dd"
    ev_path.write_bytes(img)
    before = hashlib.sha256(img).hexdigest()
    run = [sys.executable, str(ROOT / "run.py"), "--root", str(work)]
    log, checks = [], []
    raw = ("\x1b", "\x07", "‮")

    def call(*a):
        p = subprocess.run(run + list(a), capture_output=True, text=True, encoding="utf-8", errors="replace")
        log.append(f"$ run.py {' '.join(a)}\nexit {p.returncode}\n{shown(p.stdout)}{shown(p.stderr)}")
        return p

    p = call("init", "--case-id", "P4B", "--examiner", "Lab Examiner", "--title", "Stage 4b proof", "--authorized")
    checks.append(("init exit 0", p.returncode == 0))
    p = call("evidence", "add", str(ev_path), "--case", "P4B")
    checks.append(("evidence add exit 0", p.returncode == 0))
    p = call("analyze", "--case", "P4B", "--evidence", "E001", "--addon", "disk")
    checks.append(("analyze exit 0", p.returncode == 0))
    checks.append(("analyze output has no raw ESC, BEL or RLO", not any(c in p.stdout + p.stderr for c in raw)))
    checks.append(("analyze names the FAT16 volume in partition MBR 1",
                   "FAT volume in partition MBR 1: FAT16" in p.stdout))
    checks.append(("attention medium", "Attention: medium" in p.stdout))
    p = call("finding", "list", "--case", "P4B")
    checks.append(("finding list has no raw control characters", not any(c in p.stdout for c in raw)))
    ids = [line.split()[0] for line in p.stdout.splitlines() if line.startswith("F0")]
    shown_all = ""
    for fid in ids:
        q = call("finding", "show", "--case", "P4B", fid)
        shown_all += q.stdout
    checks.append(("finding show has no raw control characters, shows [U+202E]",
                   not any(c in shown_all for c in raw) and "[U+202E]" in shown_all))
    for word in ("cross-linked", "loop", "FAT1 and FAT2 differ", "Deleted directory entries", "modified 2023-01-01",
                 "recovery possible (confidence low)"):
        checks.append((f"findings mention {word!r}", word.lower() in shown_all.lower()))
    p = call("report", "--case", "P4B", "--format", "both")
    checks.append(("report saved (exit 0)", p.returncode == 0))
    html_path = work / "cases" / "P4B" / "reports" / "R0001" / "report.html"
    html = html_path.read_text(encoding="utf-8") if html_path.exists() else ""
    checks.append(("report HTML has no <script>alert and no raw ESC, BEL, RLO",
                   "<script>alert" not in html and not any(c in html for c in raw)))
    checks.append(("report HTML shows [U+001B] and [U+202E]", "[U+001B]" in html and "[U+202E]" in html))
    p = call("custody", "verify", "--case", "P4B")
    checks.append(("custody chain intact", p.returncode == 0))
    checks.append(("evidence file unchanged", hashlib.sha256(ev_path.read_bytes()).hexdigest() == before))
    wdir = work / "cases" / "P4B" / "work"
    wf = sorted(x.name for x in wdir.iterdir())
    checks.append(("work files: report, listing, files folder",
                   wf == ["E001-disk-001-fat-V1.json", "E001-disk-001-files", "E001-disk-001.json"]))
    rep = json.loads((wdir / "E001-disk-001.json").read_text(encoding="utf-8"))
    ex = rep["fat_volumes"][0]["extracted"]
    good = all((wdir / x["stored_as"]).is_file() and hashlib.sha256((wdir / x["stored_as"]).read_bytes()).hexdigest()
               == x["sha256"] for x in ex)
    checks.append((f"{len(ex)} extracted files exist and match their recorded SHA-256", good and len(ex) > 0))
    names_ok = all(x.name.startswith("V1-") and x.name.endswith(".bin") for x in (wdir / "E001-disk-001-files").iterdir())
    checks.append(("extracted files have generated names only", names_ok))
    hostile = next(x for x in ex if x["path"].startswith("/\x1b"))
    checks.append(("hostile-name file content equals the builder content",
                   (wdir / hostile["stored_as"]).read_bytes() == known["hostile"]))
    lines = [f"Stage 4b proof: real run.py processes on a hostile hand-built FAT16-in-MBR image (lab/out/{args.folder})",
             ""]
    lines += log
    lines.append("")
    lines += [f"{'PASS' if ok else 'FAIL'}  {t}" for t, ok in checks]
    lines.append(f"{sum(ok for _, ok in checks)} of {len(checks)} checks passed")
    Path(args.out).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(lines[-1])
    for t, ok in checks:
        if not ok:
            print("FAIL", t)
    return 0 if all(ok for _, ok in checks) else 1


if __name__ == "__main__":
    sys.exit(main())
