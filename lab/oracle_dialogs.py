"""LAB ONLY (reva-final-10, G14, Ubuntu VM): the texts of dialogs, ours against GNU windres.   python3 lab/oracle_dialogs.py FOLDER"""
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import pe, restext  # noqa: E402

QUOTED = r'L?"((?:[^"\\]|\\.|"")*)"'


def plain(t: str) -> str:
    t = t.replace('""', '"')
    return re.sub(r"\\(x[0-9a-fA-F]+|[0-7]{1,3}|.)", lambda m: chr(int(m[1][1:], 16)) if m[1][0] == "x" and len(m[1]) > 1 else chr(int(m[1], 8)) if m[1].isdigit() else {"n": "\n", "t": "\t", "r": "\r", "a": '"' if False else "\a"}.get(m[1], m[1]), t)


same = Counter()
for f in sorted(Path(sys.argv[1]).iterdir()):
    data = f.read_bytes()
    rc = subprocess.run(["x86_64-w64-mingw32-windres", "-J", "coff", "-O", "rc", str(f)], capture_output=True).stdout.decode("utf-8", "replace")
    theirs = []
    for block in re.findall(r"(?ms)^\S+ DIALOG(?:EX)? .*?^END$", rc):
        texts = [plain(m[1]) for line in block.split("\n") if (m := re.match(r"(?:CAPTION|  [A-Z0-9]+(?: -?\d+,)?)\s+" + QUOTED, line))]
        theirs.append(sorted(t for t in texts if t))
    ours = [sorted(restext.read(data[x["offset"]:x["offset"] + x["size"]], "DIALOG")[1]) for x in pe.parse(data, 20)["resources"] if x["type"] == "DIALOG"]
    if not theirs and ours:
        same["windres read nothing"] += len(ours)
        continue
    a, b = Counter(map(tuple, ours)), Counter(map(tuple, theirs))
    same["same"] += sum((a & b).values())
    same["different"] += sum((a - b).values())
    for x, y in list(zip((a - b), (b - a)))[:1]:
        print(f.name, [t for t in x if t not in y][:3], [t for t in y if t not in x][:3])
print(dict(same))
