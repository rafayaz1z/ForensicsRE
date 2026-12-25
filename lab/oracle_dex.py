"""LAB ONLY (1b, re-17, in the VM): our DEX listing against dexdump -d, instruction by instruction and method by method.
    python3 lab/oracle_dex.py FILE.dex ..."""
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import dex  # noqa: E402



def plain(x: str) -> str:
    """The number as int, float or double is the reader's choice (the hex digits are compared); dexdump keeps some letters as they are."""
    x = re.sub(r"#(?:int|long|float|double) \S+ (?=// #)", "", x).replace("nop // spacer", "nop")
    return re.sub(r"\\u([0-9a-f]{4})", lambda m: chr(int(m[1], 16)), x)


for path in sys.argv[1:]:
    theirs, heads = [], []
    text = subprocess.run(["dexdump", "-d", path], capture_output=True).stdout.decode("utf-8", "replace")
    for line in re.split(r"\n", text):
        m = re.match(r"[0-9a-f]+: .*?\|([0-9a-f]{4,}): (.*)$", line)
        if m:
            theirs.append((int(m[1], 16), plain(m[2].strip())))
        elif re.match(r"[0-9a-f]+: +\|\[", line):
            heads.append(line.split("] ")[1])
    d = dex.Dex(Path(path).read_bytes())
    ours, methods, catches = [], [], 0
    for c in d.classes():
        if type(c) is str:
            print("PROBLEM", c)
            continue
        for m in c["methods"]:
            if m["code"]:
                methods.append(f"{dex.java_name(c['name'])}.{m['name']}:{m['type']}")
                body = d.code(m["code"])
                catches += len(body["catches"])
                ours += [(at, plain(f"{n} {t}".strip())) for at, n, t, _ in d.instructions(body["units"])]
    same, wrong, shown = 0, Counter(), {}
    for a, b in zip(ours, theirs):
        if a == b:
            same += 1
        else:
            key = b[1].split(" ")[0]
            wrong[key] += 1
            shown.setdefault(key, (a, b))
    print(f"{path}: version {d.version}, checks {d.checks}; instructions ({len({t.split()[0] for _, t in ours})} kinds) {len(ours)} ours, {len(theirs)} dexdump, equal {same}; methods {len(methods)}/{len(heads)}, "
          f"names equal {sum(a == b for a, b in zip(methods, heads))}; try entries {catches}/{len(re.findall(r'^ {10}\S+ -> 0x', text, re.M))}")
    for key, n in wrong.most_common(14):
        print(f"  {n:6} ours {shown[key][0]}\n         dump {shown[key][1]}")
