"""LAB ONLY (rx-14): our MIPS reader against GNU objdump -M msa on random MSA words (major opcode 30), word by word.

In the Ubuntu VM:  python3 msa_words.py N SEED   (writes msa.bin, little-endian words)
                   mips-linux-gnu-objdump -D -b binary -m mips:isa32r5 -M msa -EL msa.bin > msa-el.txt   (and -EB on the same bytes,
                   mips64-linux-gnuabi64-objdump -m mips:isa64r5 for 64 bits)
Here:              py -3.14 lab/oracle_msa.py msa-el.txt 32 little  [msa-eb.txt 32 big] [msa-64.txt 64 big]
"""
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import mips  # noqa: E402


def compare(path: str, bits: int, big: bool) -> None:
    same = diff = ours_only = theirs_only = 0
    unread, shown = Counter(), 0
    for line in Path(path).read_text().splitlines():
        m = re.match(r"\s*([0-9a-f]+):\t([0-9a-f]{8}) \t(\S+)(?:\t(.*))?$", line)
        if not m:
            continue
        w, at = int(m[2], 16), int(m[1], 16)
        if w >> 26 != 30 and not (w >> 26 == 17 and w >> 21 & 31 in mips.MSA_BRANCH):     # only MSA words (and, rx-16, MSA branches)
            continue
        obj = None if m[3] == ".word" else (m[3] + (" " + m[4] if m[4] else "")).strip()
        text = mips.decode(w.to_bytes(4, "big" if big else "little"), 0, at, bits, big).text
        ours = None if text.startswith(".word") else text
        if ours is None and obj is None:
            continue
        if ours is None:
            theirs_only += 1
            unread[obj.split()[0].split(".")[0]] += 1
        elif obj is None:
            ours_only += 1
            print("  only ours:", m[2], ours) if shown < 5 else None
            shown += 1
        elif ours == obj:
            same += 1
        else:
            diff += 1
            print("  different:", m[2], ours, "|", obj) if shown < 10 else None
            shown += 1
    print(f"{path} ({bits} bits, {'big' if big else 'little'} end): equal {same}, different {diff}, only ours {ours_only}, "
          f"read by objdump only {theirs_only} (most: {', '.join(f'{k} {v}' for k, v in unread.most_common(8))})")


if __name__ == "__main__":
    a = sys.argv[1:]
    for i in range(0, len(a), 3):
        compare(a[i], int(a[i + 1]), a[i + 2] == "big")
