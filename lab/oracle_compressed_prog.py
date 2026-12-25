"""LAB ONLY (rx-16): the product's own listing of MIPS16e and microMIPS functions against GNU objdump -d, address by address.

In the Ubuntu VM: bash prog_run.sh (builds lab/demo_files/mips16/m16prog.s and mmprog.c, writes m16prog.txt and mmprog.txt).
Here:             py -3.14 lab/oracle_compressed_prog.py PROGRAM OBJDUMP.txt
Only the functions marked MIPS16 or microMIPS are compared; ordinary MIPS functions have their own checks (rx-05).
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, native  # noqa: E402


def main(program: str, listing: str) -> None:
    data = Path(program).read_bytes()
    prog = native.read(data, elf.parse(data))
    ours = {}
    lines = list(prog.listing())
    for line in lines:
        m = re.match(r"    ([0-9a-f]+)  (.*)$", line)
        if m:
            ours[int(m[1], 16)] = m[2]
    short = set(prog.short_starts)
    print("functions in MIPS16e or microMIPS:", {hex(a): prog.short_isa[a] for a in sorted(short)})
    same = diff = missing = 0
    inside = False
    for line in Path(listing).read_text().splitlines():
        head = re.match(r"([0-9a-f]+) <([^>]+)>:", line)
        if head:
            inside = int(head[1], 16) in short
            continue
        m = re.match(r"\s*([0-9a-f]+):\t[0-9a-f ]+\t(\S+)(?:\t(.*))?$", line)
        if not m or not inside:
            continue
        at, text = int(m[1], 16), (m[2] + (" " + m[3] if m[3] else "")).strip()
        text = re.sub(r" <[^>]*>$", "", text)
        text = re.sub(r"([ ,])([0-9a-f]{5,})$", lambda x: x[1] + "0x" + x[2], text)
        if at not in ours:
            missing += 1
            print("  missing in ours:", hex(at), text)
        elif ours[at] == text:
            same += 1
        else:
            diff += 1
            print("  different:", hex(at), ours[at], "|", text)
    print(f"{program}: equal {same}, different {diff}, missing in ours {missing}; not decoded by us: {prog.counts['not_decoded']}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
