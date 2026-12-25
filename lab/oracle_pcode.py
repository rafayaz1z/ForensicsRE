"""LAB ONLY (re-25): our P-code reader on documents: how many lines are read, and are all names and texts in the source line?   py -3.14 lab/oracle_pcode.py FILE..."""
import collections
import io
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.document import ole, pcode, vba  # noqa: E402

total = collections.Counter()
for path in map(Path, sys.argv[1:]):
    data = path.read_bytes()
    parts = [data]
    if data[:2] == b"PK":
        z = zipfile.ZipFile(io.BytesIO(data))
        parts = [z.read(n) for n in z.namelist() if n.lower().endswith("vbaproject.bin")]
    for part in parts:
        try:
            res = vba.read(ole.Ole(part))
        except ValueError as exc:
            print(path.name, "not read:", exc)
            continue
        for m in res["modules"] if res else ():
            p = m["compiled"]
            total["modules"] += 1
            if p is None:
                total["without"] += 1
                print(path.name, m["name"], "no compiled form:", m["compiled_problem"])
                continue
            more = pcode.only_compiled(p, m["code"])
            total.update(lines=sum(bool(x) for x in p["steps"]), unread=p["unread"], names=len(p["names"]), texts=len(p["texts"]), not_in_source=len(more))
            if p["unread"] or more:
                print(path.name, m["name"], "unread", p["unread"], p["reasons"][:3], "not in source", more[:6])
print(dict(total))
