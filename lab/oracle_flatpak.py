"""LAB ONLY (vx-14): our flatpak list against `flatpak list` on the same installations.
    python3 lab/oracle_flatpak.py SYSTEM FLATPAK-LIST.tsv
SYSTEM: the top folder (var/lib/flatpak and home/*/.local/share/flatpak below it);
FLATPAK-LIST.tsv: flatpak list --all --columns=application,name,version,branch,arch,origin,installation,active (one file per installation joined)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import flatpaks  # noqa: E402

rows, notes = flatpaks.read(Path(sys.argv[1]))
ours = sorted((r["id"], r["version"], r["branch"], r["arch"], r["origin"], "system" if r["installation"] == "system" else "user", r["commit"][:12]) for r in rows)
theirs = []
for line in Path(sys.argv[2]).read_text().splitlines():
    p = line.split("\t")
    if len(p) >= 8:
        theirs.append((p[0], p[2], p[3], p[4], p[5], p[6], p[7]))
theirs.sort()
names = {(r["id"], r["branch"], "system" if r["installation"] == "system" else "user"): r["name"] for r in rows}
equal = sum(1 for t in theirs if t in ours)
print(f"{equal} of {len(theirs)} refs of flatpak list equal (id, version, branch, arch, origin, installation, commit); ours {len(ours)}")
for t in theirs:
    print("equal    " if t in ours else "DIFFERENT", t)
for o in ours:
    if o not in theirs:
        print("ONLY OURS", o)
for line in Path(sys.argv[2]).read_text().splitlines():
    p = line.split("\t")
    if len(p) >= 8:
        mine = names.get((p[0], p[3], p[6]), None)
        print(f"name: flatpak {p[1]!r:20} ours {mine!r}")
print("notes:", notes)
