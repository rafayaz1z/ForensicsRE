"""LAB ONLY (reva-more-04, in the VM): MIPS words made by chance in the groups of the DSP words, read by us, by GNU objdump (the teacher of the table) and by LLVM (the independent judge).
    python3 lab/oracle_mips_words.py [WORDS] [SEED]"""
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import mips  # noqa: E402

n, r = int(sys.argv[1]) if len(sys.argv) > 1 else 150000, random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 4)
words = []
rows = [tuple(int(x, 16) for x in line.split("|")[:2]) for line in (Path(__file__).resolve().parent.parent / "forensicsre/data/mips_words.txt").read_text().splitlines()]
for i in range(n):
    x = r.getrandbits(32)
    if i % 2:
        mask, value = rows[i // 2 % len(rows)]
        w = x & ~mask & 0xFFFFFFFF | value
        words.append(w ^ (1 << r.randrange(32) if i % 8 == 1 else 0))
    else:
        words.append((31 << 26 | x & 0x3FFFFFF, x & 0x19FF, 28 << 26 | x & 0x3FF1FFF, 0x041C0000 | x & 0xFFFF, x & 0x63F81B)[i // 2 % 5])


def plain(t: str) -> str:
    t = re.sub(r"\$(\d+)\b", lambda m: "$" + mips.O32[int(m[1])], t)
    t = re.sub(r"\s*[#;<].*", "", t) if "$" not in t else re.sub(r"\s*<.*", "", t)
    t = re.sub(r"0x[0-9a-f]+", lambda m: str(int(m[0], 16)), t.replace("$ac", "@ac").replace("$", "").replace("@ac0,", "").replace("s8", "fp"))
    return re.sub(r"\s+", " ", t).strip().replace(", ", ",")


with tempfile.NamedTemporaryFile(suffix=".bin") as f:
    f.write(b"".join(w.to_bytes(4, "little") for w in words))
    f.flush()
    out = subprocess.run(["mipsel-linux-gnu-objdump", "-D", "-w", "-z", "-b", "binary", "-m", "mips:isa32r5", "-EL", "-M", "dsp,dspr2,eva", f.name], capture_output=True, text=True, check=True).stdout
gnu = [m[1] for x in out.splitlines() if (m := re.match(r" *[0-9a-f]+:\t[0-9a-f]{8} \t(.*)", x))]
text = "".join("".join(f"0x{b:02x} " for b in w.to_bytes(4, "little")) + "\n" for w in words)
llvm = subprocess.run(["llvm-mc-21", "--disassemble", "--triple=mipsel-linux-gnu", "--mcpu=mips32r5", "--mattr=+dspr2,+eva,+msa,+fp64", "--output-asm-variant=0", "--show-encoding"], input=text, capture_output=True, text=True)
bad = {int(x) - 1 for x in re.findall(r"^<stdin>:(\d+):\d+: warning: invalid", llvm.stderr, re.M)}
theirs = iter(re.findall(r"^\t(\S.*?)\s*# encoding:", llvm.stdout, re.M))
said = [None if i in bad else next(theirs) for i in range(len(words))]
assert len(gnu) == len(words) and next(theirs, None) is None
dsp = {line.split("|")[2] for line in (Path(__file__).resolve().parent.parent / "forensicsre/data/mips_words.txt").read_text().splitlines()} | {"bposge32"}
for judge, all_ in (("objdump", gnu), ("LLVM", said)):
    count, shown = Counter(), {}
    for i, (w, want) in enumerate(zip(words, all_)):
        one = mips.decode(w.to_bytes(4, "little"), 0, 4 * i, 32, False)
        a, b = None if one.name == "(bad)" else plain(one.text), None if not want or want.startswith((".word", "0x")) else plain(want)
        if judge == "LLVM" and b and a and "bposge32" in b:
            b = a if one.name == "bposge32" else b
        if a is None and b is None:
            continue
        kind = "same" if a == b else "only theirs" if a is None else "only ours" if b is None else "other text"
        group = "table" if (a or b).split(" ")[0] in dsp or "@ac" in (a or b) else "others"
        count[group, kind] += 1
        if kind != "same":
            shown.setdefault((group, kind, (b or a).split(" ")[0]), [0, f"{w:08x}", a, b])[0] += 1
    print(judge, dict(sorted(count.items())))
    for key, v in sorted(shown.items(), key=lambda x: (x[0][0] != "table", -x[1][0]))[:40]:
        print("   ", key, v)
