"""LAB ONLY (Level 3, re-15, in the VM): our disassembler against objdump -d -M intel, instruction by instruction.
    python3 lab/oracle_disasm.py MAX-PER-FILE FILE ...
Both read the same bytes at the same address, so one difference does not shift the rest."""
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import disasm  # noqa: E402

LINE = re.compile(r"^ *([0-9a-f]+):\t((?:[0-9a-f]{2} )+) *\t(.*)$")
limit = int(sys.argv[1])
total = equal = sizes = 0
names, shown = Counter(), {}
kinds = set()
for path in sys.argv[2:]:
    run = subprocess.Popen(["objdump", "-d", "-w", "-M", "intel", path], stdout=subprocess.PIPE, text=True, errors="replace")
    bits, n, good = 64, 0, 0
    for line in run.stdout:
        if "file format" in line:
            bits = 64 if "64" in line.split("file format")[1] and "i386" not in line.replace("x86-64", "") else 32
            continue
        m = LINE.match(line.rstrip("\n"))
        if not m:
            continue
        raw = bytes.fromhex(m[2])
        want = re.sub(r"\s+", " ", re.sub(r"\s*<.*?>(?=$| *#)|\s+#.*$", "", m[3])).strip()
        want = re.sub(r"\b((?:j\w+|call\w*|loop\w*|xbegin)(?:,p[nt])?) (?=[0-9a-f]+$)", r"\1 0x", want)     # objdump leaves 0x out when there are symbols
        one = disasm.decode(raw + (b"\x40" if re.fullmatch(r"rex(\.\w+)?", want) else b"\x90") * 16 if "(bad)" not in want else raw, 0, int(m[1], 16), bits)
        n += 1
        kinds.add(want.split(" ")[0])
        got = re.sub(r"\s+", " ", one.text)
        if got == want:
            good += 1
        else:
            sizes += one.size != len(raw)
            key = want.split(" ")[0] + (" | " + got.split(" ")[0] if got.split(" ")[0] != want.split(" ")[0] else "")
            names[key] += 1
            shown.setdefault(key, f"{m[2]} want {want!r} got {got!r} ({bits})")
        if n >= limit:
            run.terminate()
            break
    run.stdout.close()
    run.wait()
    total, equal = total + n, equal + good
    print(f"{Path(path).name} ({bits}): {good} of {n}")
print(f"TOTAL {equal} of {total} ({100 * equal / max(1, total):.4f}%), other length {sizes}, {len(kinds)} different words")
for key, count in names.most_common(45):
    print(f"{count:7} {shown[key]}")
