"""LAB ONLY (re-28, in the VM): manifest and resources of .apk files against aapt.   python3 lab/oracle_android.py FILE.apk..."""
import re
import struct
import subprocess
import sys
import zipfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import android  # noqa: E402

total = Counter()


def number(text):
    """aapt writes (type 0x10)0x23; ours is the value in words"""
    m = re.match(r"\(type (0x\w+)\)(0x\w+)", text)
    if m:
        return android.value(int(m[1], 16), int(m[2], 16), [])
    m = re.match(r'"(.*)" \(Raw: "', text, re.S)
    if text == "@0x00000000":                                           # the same thing, written differently
        return "@null"
    return m[1] if m else text if text.startswith(("@", "?")) else text.strip('"')


for path in sys.argv[1:]:
    with zipfile.ZipFile(path) as box:
        names = [n for n in box.namelist() if n.endswith(".xml")][:400]
        same = attributes = wrong = 0
        for n in names:
            raw = box.read(n)
            if raw[:2] != b"\3\0":
                continue
            rows = android.xml(raw)
            ours = [(name, sorted(re.sub(r"^\w+:", "", k) + "=" + v.replace("\n", " ") for k, v in row.items())) for _, name, row, _ in rows if name != "#text"]
            text = subprocess.run(["aapt", "dump", "xmltree", path, n], capture_output=True).stdout.decode("utf-8", "replace")
            theirs = []
            for line in text.split("\n"):
                if m := re.match(r"\s*E: (\S+) \(line", line):
                    theirs.append((m[1], []))
                elif m := re.match(r"\s*A: (?:[^=]*?:(?!//))?([^=(]*)(?:\(0x\w+\))?=(.*)", line):
                    theirs[-1][1].append(m[1] + "=" + number(m[2]))
            theirs = [(a, sorted(b)) for a, b in theirs]
            good = ours == theirs
            same += good
            wrong += not good
            attributes += sum(len(b) for _, b in ours)
            if not good and wrong < 3:
                print("DIFFERENT", n, next(((a, b) for a, b in zip(ours, theirs) if a != b), (len(ours), len(theirs))))
        table = android.resources(box.read("resources.arsc"))
    text = subprocess.run(["aapt", "dump", "--values", "resources", path], capture_output=True).stdout.decode("utf-8", "replace")
    theirs = Counter((int(a, 16), b) for a, b in re.findall(r"^\s+resource (0x\w+) [^:]+:(\S+): ", text, re.M))
    ours = Counter((n, name) for n, name, _, _, _ in table["items"])
    texts = Counter(re.findall(r'\(string(?:8|16)\) "(.*)"$', text, re.M))
    print(f"{Path(path).name}: XML files equal {same}, different {wrong}, {attributes} attributes; resources {sum(ours.values())} ours, {sum(theirs.values())} aapt, equal {sum((ours & theirs).values())}; "
          f"facts {({k: v for k, v in android.read(Path(path).read_bytes())['facts'].items() if k not in ('parts',)})}"[:600])
    total.update({"XML equal": same, "XML different": wrong, "attributes": attributes, "resources equal": sum((ours & theirs).values()), "only ours": sum((ours - theirs).values()), "only aapt": sum((theirs - ours).values())})
print(dict(total))
