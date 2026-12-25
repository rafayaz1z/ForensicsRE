"""LAB ONLY (re-34, in the VM): old ZIP methods, xz and Zstandard in ZIP, Swap in 7z, LZX cabinets, compiled help and Inno Setup files against 7z, cabextract and innoextract.
python3 lab/oracle_more_archives.py FILE...   Equal means: the same bytes as the other tool wrote."""
import hashlib
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import archives, installers  # noqa: E402
from forensicsre.engines.image import detect  # noqa: E402

TOOLS = {"cab": ["cabextract", "-q", "-d"], "exe": ["innoextract", "-s", "-e", "-d"]}
total = Counter()
for path in map(Path, sys.argv[1:]):
    data, kind = path.read_bytes(), path.suffix[1:].lower()
    folder = Path(tempfile.mkdtemp(prefix="re34-"))
    cmd = [*TOOLS[kind], str(folder), str(path)] if kind in TOOLS else ["7z", "x", "-y", "-bd", f"-o{folder}", str(path)]
    done = subprocess.run(cmd, capture_output=True, text=True)
    theirs = Counter(hashlib.sha256(p.read_bytes()).hexdigest() for p in folder.rglob("*") if p.is_file())
    if kind == "exe":
        rows = [(n, b, None) for n, b in installers.inno(data)["members"]]
    else:
        assert detect.detect(data) == kind, path
        rows = [(e["name"], b, w) for e, b, w in archives.members(data, archives.read(data, kind), 1 << 28)]
    ours, why = Counter(hashlib.sha256(b).hexdigest() for _, b, _ in rows if b is not None), Counter(w for *_, w in rows if w)
    both = sum((ours & theirs).values())
    total.update(equal=both, only_ours=sum((ours - theirs).values()), only_theirs=sum((theirs - ours).values()))
    print(f"{path.name}: {cmd[0]} exit {done.returncode}, its files {sum(theirs.values())}, ours {sum(ours.values())}, equal {both}", dict(why) or "", (done.stderr.strip().splitlines() or [""])[0][:120])
    if both < max(sum(theirs.values()), sum(ours.values())):
        print("   only ours:", [n for n, b, _ in rows if b is not None and hashlib.sha256(b).hexdigest() not in theirs][:8])
print("total:", dict(total))
