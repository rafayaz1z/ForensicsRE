"""LAB ONLY (G14, rx-31): files found inside the samples of lab/nested_more_samples.sh against 7z, which unpacks layer by layer
(programs, pictures and archives of every kind our reader opens). Nothing is run.
    python3 lab/oracle_nested_more.py SAMPLEDIR        (needs 7z)"""
import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import capabilities, nested, pe, resources  # noqa: E402

STARTS = (b"MZ", b"\x7fELF", b"PK\x03\x04", b"\x89PNG", b"7z\xbc\xaf\x27\x1c", b"MSCF", b"Rar!", b"\x1f\x8b", b"\xfd7zXZ", b"BZh")
OPEN = (b"MZ", b"PK\x03\x04", b"7z\xbc\xaf\x27\x1c", b"MSCF", b"Rar!", b"\x1f\x8b", b"\xfd7zXZ", b"BZh")


def interesting(data):
    return data.startswith(STARTS) or data[257:262] == b"ustar"


def by_7z(path, depth=0):
    out = set()
    data = path.read_bytes()
    kind = ["-tPE"] if data[:2] == b"MZ" else []                       # without it 7z goes into a lone inner file by itself
    with tempfile.TemporaryDirectory() as tmp:
        r = subprocess.run(["7z", "x", "-y", *kind, f"-o{tmp}", str(path)], capture_output=True, text=True)
        if r.returncode:
            print("7z exit", r.returncode, path.name, r.stdout[-200:])
        for f in Path(tmp).rglob("*"):
            inner = f.read_bytes() if f.is_file() else b""
            if interesting(inner):
                out.add(hashlib.sha256(inner).hexdigest())
                if (inner.startswith(OPEN) or inner[257:262] == b"ustar") and depth < 6:
                    out |= by_7z(f, depth + 1)
    return out


rules, bad, total = capabilities.load_rule_packs(capabilities.project_root()), 0, 0
for path in sorted(Path(sys.argv[1]).glob("t?.exe")):
    data = path.read_bytes()
    p = pe.parse(data)
    r = nested.examine(data, p, resources.examine(data, p), rules)
    ours, theirs = {n["sha256"] for _d, n in nested.walk(r["nodes"])}, by_7z(path)
    total += len(theirs)
    bad += ours != theirs
    print("equal " if ours == theirs else "DIFFERENT", path.name, "ours", len(ours), "7z", len(theirs),
          [(n["kind"], n.get("headline", "")[:50]) for _d, n in nested.walk(r["nodes"])], r["notes"][:3],
          "" if ours == theirs else f"only ours {len(ours - theirs)}, only 7z {len(theirs - ours)}")
print(f"{total} files by 7z; samples that differ: {bad}")
