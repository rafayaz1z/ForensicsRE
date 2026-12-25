"""LAB ONLY (G8, re-09): macro source by our reader against olevba.   OLE_PY lab/oracle_vba.py FILE..."""
import io
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from oletools.olevba import VBA_Parser  # noqa: E402

from forensicsre.engines.document import ole, vba  # noqa: E402

total = bad = chars = 0
for path in map(Path, sys.argv[1:]):
    data = path.read_bytes()
    parts = [data]
    if data[:2] == b"PK":
        z = zipfile.ZipFile(io.BytesIO(data))
        parts = [z.read(n) for n in z.namelist() if n.lower().endswith("vbaproject.bin")]
    ours = {}
    for part in parts:
        r = vba.read(ole.Ole(part))
        for m in r["modules"] if r else ():
            ours[m["name"]] = m["code"]
    theirs = {}
    for _f, _stream, name, code in VBA_Parser(str(path)).extract_macros():
        code = code if isinstance(code, str) else code.decode("latin-1")
        if code.strip():
            theirs[name.rsplit(".", 1)[0]] = code.replace("\r\n", "\n")
    diff = [n for n in set(ours) | set(theirs) if ours.get(n, "").rstrip("\0\n ") != theirs.get(n, "").rstrip("\0\n ")]
    total, bad, chars = total + len(theirs), bad + len(diff), chars + sum(map(len, theirs.values()))
    print(f"{path.name}: modules {len(ours)} / olevba {len(theirs)}, different {len(diff)} {diff[:4]}")
print(f"TOTAL {total} modules, {chars} characters, different: {bad}")
