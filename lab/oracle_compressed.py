"""LAB ONLY (rx-16): our microMIPS and MIPS16e readers against GNU objdump, word by word.

In the Ubuntu VM:  python3 mm_words.py micromips N SEED; python3 mm_words.py mips16 N SEED   (big-endian 16-bit units)
                   mips-linux-gnu-objdump -D -b binary -m mips:micromips -EB mm-short.bin > mm-short.txt   (and mm-long)
                   mips-linux-gnu-objdump -D -b binary -m mips:16 -EB m16-short.bin > m16-short.txt         (and m16-ext, m16-jal)
Here:              py -3.14 lab/oracle_compressed.py micromips mm-short.txt mm-long.txt
                   py -3.14 lab/oracle_compressed.py mips16 m16-short.txt m16-ext.txt m16-jal.txt
objdump writes the address of a jump or branch into compressed code with its lowest bit set (the "ISA bit"); ours without it,
so an odd last number of objdump's text is made even before the two are compared.
"""
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import micromips, mips16  # noqa: E402

LINE = re.compile(r"\s*([0-9a-f]+):\t([0-9a-f]{4})(?: ([0-9a-f]{4}))? \s*\t(\S+)(?:\t(.*))?$")


def compare(kind: str, path: str, show: int = 12) -> tuple:
    reader = micromips if kind == "micromips" else mips16
    same = diff = ours_only = theirs_only = 0
    unread, shown = Counter(), 0
    lines = Path(path).read_text().splitlines()
    rows = [m for m in map(LINE.match, lines) if m]
    for n, m in enumerate(rows):
        at, first, second, name, ops = int(m[1], 16), m[2], m[3], m[4], m[5] or ""
        if name == "extend" and kind == "mips16":                          # objdump could not join it to the next word
            nxt = rows[n + 1] if n + 1 < len(rows) else None
            data = bytes.fromhex(first + (nxt[2] if nxt else ""))
        else:
            data = bytes.fromhex(first + (second or ""))
        obj = None if name in (".short", ".word", "extend") else (name + (" " + ops if ops else "")).strip()
        if obj and "<" in obj:                                             # an ELF object: "1004 <f+0x1004>"
            obj = re.sub(r" <[^>]*>$", "", obj)
            obj = re.sub(r"([ ,])([0-9a-f]+)$", lambda x: x[1] + "0x" + x[2], obj)
        if obj:
            obj = re.sub(r"0x([0-9a-f]+)$", lambda x: hex(int(x[1], 16) & ~1) if name.startswith(("b", "j")) and name != "break" else x[0], obj)
        one = reader.decode(data, 0, at, True, 64 if kind == "micromips" or path.endswith("-64.txt") else 32)
        ours = None if one.name == "(bad)" else one.text
        if name == "extend":
            if ours is not None and one.size == 4:
                ours_only += 1
                print("  only ours:", first, ours) if shown < show else None
                shown += 1
            continue
        if ours is None and obj is None:
            continue
        if ours is None:
            theirs_only += 1
            unread[obj.split()[0]] += 1
        elif obj is None:
            ours_only += 1
            print("  only ours:", first, second or "", ours) if shown < show else None
            shown += 1
        elif ours == obj and one.size == len(data):
            same += 1
        else:
            diff += 1
            print("  different:", first, second or "", ours, "|", obj) if shown < show else None
            shown += 1
    print(f"{path} ({kind}): equal {same}, different {diff}, only ours {ours_only}, read by objdump only {theirs_only} "
          f"(most: {', '.join(f'{k} {v}' for k, v in unread.most_common(12))})")
    return same, diff, ours_only, theirs_only


if __name__ == "__main__":
    for p in sys.argv[2:]:
        compare(sys.argv[1], p)
