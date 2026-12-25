"""LAB ONLY (re-15, in the VM): test data for tests/test_disasm.py, all texts written by objdump, AMD's XOP (not covered) left out (one line per name and kind of operands).
    python3 lab/disasm_golden.py OUTFILE FILE ..."""
import json
import re
import subprocess
import sys

LINE = re.compile(r"^ *([0-9a-f]+):\t((?:[0-9a-f]{2} )+) *\t(.*)$")
out = {}
for path in sys.argv[2:]:
    run = subprocess.Popen(["objdump", "-d", "-w", "-M", "intel", path], stdout=subprocess.PIPE, text=True, errors="replace")
    bits = 64
    for n, line in enumerate(run.stdout):
        if "file format" in line:
            bits = 64 if "x86-64" in line else 32
        m = LINE.match(line.rstrip("\n"))
        if not m or "(bad)" in m[3] or n > 900_000:
            continue
        text = re.sub(r"\s+", " ", re.sub(r"\s*<.*?>(?=$| *#)|\s+#.*$", "", m[3])).strip()
        text = re.sub(r"\b((?:j\w+|call\w*|loop\w*|xbegin)(?:,p[nt])?) (?=[0-9a-f]+$)", r"\1 0x", text)
        shape = re.sub(r"0x[0-9a-f]+", "N", re.sub(r"[xyz]mm\d+", "V", re.sub(r"\[.*?\]", "[]", text)))
        shape = re.sub(r"\br\d+([dwb]?)\b", r"R\1", re.sub(r"\b[re]?(ax|bx|cx|dx|si|di|bp|sp)\b", "R", shape))
        if not re.match(r"vprot|rex|fwait|fst|fcl|fini|\.byte|(?:lock|[c-g]s|ss|data16|repn?z|addr\d\d)$", text):
            out.setdefault((bits, shape), [bits, m[2].replace(" ", ""), m[1], text])
rows = [out[k] for k in sorted(out)]
open(sys.argv[1], "w", newline="\n").write("[\n" + ",\n".join(json.dumps(r) for r in rows) + "\n]\n")
print(len(rows), len({r[3].split()[0] for r in rows}))
