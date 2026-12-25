"""LAB ONLY (rx-17): our ARM64 reader against GNU objdump on SVE and SVE2 words (bits 28:25 = 0010), word by word.

In the Ubuntu VM:  bash sve_run.sh   (200,000 random SVE words in sve.bin, objdump -D -b binary -m aarch64 > sve.txt; and
                   auto-vectorised loops built with clang -march=armv8.2-a+sve and armv9-a+sve2, objdump -d > loops-*.txt)
Here:              py -3.14 lab/oracle_sve.py sve.txt [loops-....txt ...]
Only SVE words are judged (bits 28:25 = 0010); in the loops files the other instructions have their own checks (rx-05).
"""
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import arm64  # noqa: E402

LINE = re.compile(r"\s*([0-9a-f]+):\t([0-9a-f]{8}) \t(\S+)(?:\t(.*))?$")


def compare(path: str, show: int = 15) -> tuple:
    same = diff = ours_only = theirs_only = 0
    unread, kinds, shown = Counter(), Counter(), 0
    for line in Path(path).read_text().splitlines():
        m = LINE.match(line)
        if not m:
            continue
        at, w = int(m[1], 16), int(m[2], 16)
        if w >> 25 & 15 != 2:
            continue
        obj = None if m[3] in (".inst", "udf") else (m[3] + (" " + m[4] if m[4] else "")).strip()
        if obj:
            obj = re.sub(r"\s*//.*$", "", obj)
            obj = re.sub(r" <[^>]*>$", "", obj)
            obj = re.sub(r"(\s|,)([0-9a-f]{3,})$", lambda x: x[1] + "0x" + x[2], obj) if m[3].startswith(("b", "adr")) else obj
        one = arm64.decode(w.to_bytes(4, "little"), 0, at)
        ours = None if one.name == "(bad)" else one.text
        if ours is None and obj is None:
            continue
        if ours is None:
            theirs_only += 1
            unread[obj.split()[0]] += 1
        elif obj is None:
            ours_only += 1
            print("  only ours:", m[2], ours) if shown < show else None
            shown += 1
        elif ours == obj:
            same += 1
            kinds[obj.split()[0]] += 1
        else:
            diff += 1
            print("  different:", m[2], ours, "|", obj) if shown < show else None
            shown += 1
    total = same + diff + theirs_only
    print(f"{path}: equal {same}, different {diff}, only ours {ours_only}, read by objdump only {theirs_only} "
          f"({100 * same / total if total else 0:.1f} % of the words objdump reads; most not read: "
          f"{', '.join(f'{k} {v}' for k, v in unread.most_common(14))})")
    return same, diff, ours_only, theirs_only


if __name__ == "__main__":
    for p in sys.argv[1:]:
        compare(p)
