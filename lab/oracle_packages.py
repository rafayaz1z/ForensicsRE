"""LAB ONLY (G4, re-23, in the VM): our package reader against PyInstaller's own reader, gzip and makeself's own --tar.
    ~/pyi-venv/bin/python lab/oracle_packages.py FOLDER"""
import gzip
import io
import lzma
import subprocess
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from PyInstaller.archive.readers import CArchiveReader  # noqa: E402
from forensicsre.engines.binary import elf, packages, pe  # noqa: E402

box = Path(sys.argv[1])
for path in [box / "dist" / "hello", box / "hello-win.exe"]:
    if not path.exists():
        continue
    data = path.read_bytes()
    parsed = pe.parse(data) if data[:2] == b"MZ" else elf.parse(data)
    ours, theirs = packages.read(data, parsed), CArchiveReader(str(path))
    mine = dict(ours["members"])
    same = sum(1 for name in theirs.toc if theirs.toc[name][4] == "o" or mine.get(name) == theirs.extract(name))
    pyz = theirs.open_embedded_archive(next(n for n, e in theirs.toc.items() if e[4] == "z"))
    print(path.name, data[:2], ours["about"], f"entries {len(ours['entries'])}/{len(theirs.toc)}, same content {same}, module names equal:",
          sorted(ours["modules"]) == sorted(pyz.toc), len(pyz.toc), ours["notes"])
r = packages.read((box / "tool.gzexe").read_bytes(), None)
print("gzexe", gzip.decompress(r["members"][0][1]) == (box / "tool.orig").read_bytes())
for k in ("gzip", "xz", "nocomp"):
    p = box / f"mk-{k}.run"
    blob = packages.read(p.read_bytes(), None)["members"][0][1]
    blob = gzip.decompress(blob) if k == "gzip" else lzma.decompress(blob) if k == "xz" else blob
    theirs = subprocess.run(["sh", str(p), "--list"], capture_output=True, text=True)
    names = [m.name + ("/" if m.isdir() else "") for m in tarfile.open(fileobj=io.BytesIO(blob))]
    check = tarfile.open(fileobj=io.BytesIO(blob)).extractfile("./tool").read() == (box / "tool").read_bytes()
    print("makeself", k, "names equal:", sorted(n.rstrip("/") for n in names) == sorted(n.rstrip("/") for n in (x.split()[-1] for x in theirs.stdout.splitlines() if x[:1] in "d-")), "content equal:", check, theirs.stderr[:200])
data = (box / "setup23.exe").read_bytes()
print("NSIS", packages.read(data, pe.parse(data))["kind"], packages.read(data, pe.parse(data))["about"])
