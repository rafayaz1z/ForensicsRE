"""LAB ONLY. Copy the useful files of one demo run into a new folder for docs/oracle (run in the lab VM).

    python3 lab/demo/collect_docs.py OUTDIR CASEDIR DEST [extra file names in OUTDIR ...]

DEST must not exist. Copies run.log, build.log, the ground truth and planted-action files, Sleuth Kit output,
the timeline oracle, the accuracy sheet, the timeline CSV and the shared report. The VM home folder is replaced by
"~" in the copies; HOME_REPLACED.txt (kept in DEST) lists the original SHA-256 of every changed file.
Nothing is ever deleted.
"""
import hashlib
import sys
from pathlib import Path

out, case, dest = (Path(a).expanduser() for a in sys.argv[1:4])
extra = sys.argv[4:]
if dest.exists():
    raise SystemExit("DEST must not exist")
dest.mkdir(parents=True)
home = str(Path.home()).encode()
names = ["run.log", "build.log", "tsk_found.json", "tsk_raw.txt", "timeline_oracle.txt", *extra]
names += [p.name for p in sorted(out.glob("ground_truth_*.json")) + sorted(out.glob("planted_actions_*.json"))]
files = [out / n for n in names if (out / n).exists()]
work = case / "work"
acc = sorted(work.glob("E001-accuracy-[0-9][0-9][0-9].md"))
if acc:
    files += [acc[-1], acc[-1].with_suffix(".json")]
files += [p for p in (work / "timeline-001.csv", case / "reports" / "R0001" / "report.html") if p.exists()]
changed = []
for f in files:
    b = f.read_bytes()
    nb = b.replace(home, b"~")
    (dest / f.name).write_bytes(nb)
    if nb != b:
        changed.append(f"{f.name}: original SHA-256 {hashlib.sha256(b).hexdigest()}")
(dest / "HOME_REPLACED.txt").write_text("The VM home folder was replaced by ~ in these copies.\n" + "\n".join(changed)
                                        + "\n", encoding="utf-8")
print(f"{len(files)} files copied to {dest}; {len(changed)} with the home folder replaced")
