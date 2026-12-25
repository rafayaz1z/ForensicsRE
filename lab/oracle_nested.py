"""LAB ONLY (G14, re-08): files found inside the samples of lab/nested_samples.sh against 7z, which unpacks layer by layer.
    python3 lab/oracle_nested.py SAMPLEDIR        (needs 7z)"""
import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import capabilities, nested, pe, resources  # noqa: E402

STARTS = (b"MZ", b"\x7fELF", b"PK\x03\x04", b"\x89PNG")


def by_7z(path, depth=0):
    """SHA-256 of every program, ZIP and PNG that 7z gets out, layer by layer."""
    out = set()
    kind = "-tPE" if path.read_bytes()[:2] == b"MZ" else "-tzip"      # without it 7z goes into a lone inner file by itself
    with tempfile.TemporaryDirectory() as tmp:
        r = subprocess.run(["7z", "x", "-y", kind, f"-o{tmp}", str(path)], capture_output=True, text=True)
        if r.returncode:
            print("7z exit", r.returncode, path.name, r.stdout[-200:], r.stderr[-200:])
        for f in Path(tmp).rglob("*"):
            data = f.read_bytes() if f.is_file() else b""
            if data.startswith(STARTS):
                out.add(hashlib.sha256(data).hexdigest())
                if data.startswith((b"MZ", b"PK")) and depth < 6:
                    out |= by_7z(f, depth + 1)
    return out


rules, bad, total = capabilities.load_rule_packs(capabilities.project_root()), 0, 0
for path in sorted(Path(sys.argv[1]).glob("s?.exe")):
    data = path.read_bytes()
    p = pe.parse(data)
    r = nested.examine(data, p, resources.examine(data, p), rules)
    ours, theirs = {n["sha256"] for _d, n in nested.walk(r["nodes"])}, by_7z(path)
    total += len(theirs)
    bad += ours != theirs
    print("equal " if ours == theirs else "DIFFERENT", path.name, "ours", len(ours), "7z", len(theirs), r["notes"])
print(f"{total} files by 7z; samples that differ: {bad}")
