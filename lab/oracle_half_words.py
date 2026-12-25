"""LAB ONLY (reva-more-04, in the VM): the half-size and bfloat16 words of 32-bit ARM against GNU objdump and LLVM: words made by chance inside those groups.
    python3 lab/oracle_half_words.py [EACH] [SEED]"""
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from forensicsre.engines.binary import arm32  # noqa: E402
from oracle_arm_disasm import clean, spelling  # noqa: E402

each, r = int(sys.argv[1]) if len(sys.argv) > 1 else 20000, random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 5)
words = []
for _ in range(each):
    x = r.getrandbits(32)
    words += [0xEE000900 | x & 0x00FFF0FF, 0xED000900 | x & 0x00FFF0FF, 0xFE000900 | x & 0x00FFF0FF, 0xFC000800 | x & 0x00FFF5FF, 0xFE000800 | x & 0x00FFF5FF, 0xF2000000 | x & 0x01FFFFFF]
words.append(0xFEB00A60)
text = "\n".join(" ".join(f"0x{b:02x}" for b in w.to_bytes(4, "little")) for w in words)
with tempfile.NamedTemporaryFile(suffix=".bin") as f:
    f.write(b"".join(w.to_bytes(4, "little") for w in words))
    f.flush()
    gnu = [re.sub(r"^[^\t]*\t[^\t]*\t", "", x) for x in subprocess.run(["arm-linux-gnueabihf-objdump", "-D", "-w", "-b", "binary", "-marm", f.name], capture_output=True, text=True, check=True).stdout.splitlines() if re.match(r" *[0-9a-f]+:\t", x)]
assert len(gnu) == len(words)
count, shown = Counter(), {}
HALF = re.compile(r"16")
for w, want in zip(words, gnu):
    mine = arm32.decode(w.to_bytes(4, "little"), 0, 0)
    a, b = spelling(clean(mine.text)), spelling(clean(want))
    a, b = (re.sub(r"#(-?)0x([0-9a-f]+)", lambda m: f"#{m[1]}{int(m[2], 16)}", x) for x in (a, b))
    b = "?" if ".inst" in b or "undefined" in b.lower() or "UNDEFINED" in want or "illegal reg" in want or not b or "?" in b or "unpredictable" in want.lower() else b
    a = "?" if mine.name == "(bad)" else a
    kind = "same" if a == b else "only theirs" if a == "?" else "only ours" if b == "?" else "other text"
    half = "half-size" if ".f16" in a + b or ".bf16" in a + b or re.search(r"^v\S*\.16 s", a + b) else "others"
    count[half, kind] += 1
    if kind != "same":
        key = half, kind, b.split(" ")[0], a.split(" ")[0]
        shown.setdefault(key, [0, f"{w:08x}", a, want])[0] += 1
print(dict(sorted(count.items())))
for k, v in sorted(shown.items(), key=lambda x: (x[0][0], -x[1][0]))[:60]:
    print(k, v)
