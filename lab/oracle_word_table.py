"""LAB ONLY (reva-more-04): our whole ARM64 reader against GNU objdump (the teacher of the table) and against llvm-objdump (other authors) on new random words.
    python3 lab/oracle_word_table.py [WORDS PER TOP BYTE] [SEED] [WORKERS]"""
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import arm64  # noqa: E402

GNU = ["aarch64-linux-gnu-objdump", "-D", "-z", "-b", "binary", "-m", "aarch64"]


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout


def gnu(words):
    with tempfile.NamedTemporaryFile(suffix=".bin") as f:
        f.write(b"".join(w.to_bytes(4, "little") for w in words))
        f.flush()
        out = [None] * len(words)
        for line in run([*GNU, f.name]).splitlines():
            m = re.match(r"\s*([0-9a-f]+):\t[0-9a-f]{8} \t(.*)$", line)
            if m and not m[2].startswith((".inst", "udf")):
                t = re.sub(r" <[^>]*>$", "", re.sub(r"\s*//.*$", "", m[2]).replace("\t", " ").strip())
                out[int(m[1], 16) // 4] = t
        return out


def llvm(words):
    with tempfile.TemporaryDirectory() as d:
        Path(d, "a.s").write_text(".text\n" + "".join(f".inst {w:#x}\n" for w in words))
        run(["clang", "--target=aarch64-linux-gnu", "-c", f"{d}/a.s", "-o", f"{d}/a.o"])
        out = [None] * len(words)
        for line in run(["llvm-objdump-21", "-d", "-z", "--mattr=+all", "--no-print-imm-hex", f"{d}/a.o"]).splitlines():
            m = re.match(r"\s*([0-9a-f]+): [0-9a-f]{8}\s+(.*)$", line)
            if m and "<unknown>" not in m[2]:
                out[int(m[1], 16) // 4] = re.sub(r"\s*//.*$", "", re.sub(r" <[^>]*>$", "", m[2].replace("\t", " "))).strip()
        return out


def plain(t):
    """The same text, whatever the spelling of a number, a list or a blank."""
    t = re.sub(r"\{([^}]*)\}", lambda m: "{" + spread(m[1]) + "}", t.lower())
    t = re.sub(r"0x[0-9a-f]+", lambda m: str(int(m[0], 16)), t)
    t = re.sub(r"(?<=[ .])hs\b", "cs", re.sub(r"(?<=[ .])lo\b", "cc", t))
    t = re.sub(r"-?\d+\.\d+(e[+-]\d+)?", lambda m: str(float(m[0])), t)
    return re.sub(r"[\s#]", "", t)


def number(t):
    """mov z1.h, #0xdfff and mov z1.h, #-8193 say the same."""
    m = re.match(r"(?:mov|dupm) ([zxw]\d+)(?:\.([bhsd]))?, #(-?(?:0x)?[0-9a-f]+)$", t)
    return m and (m[1], m[2], int(m[3], 0) & (1 << {"b": 8, "h": 16, "s": 32}.get(m[2], 32 if t.startswith("mov w") else 64)) - 1)


def spread(inside):
    m = re.match(r"\s*([zvp])(\d+)(\.\w+)\s*-\s*[zvp](\d+)", inside)
    if not m:
        return inside
    top = 16 if m[1] == "p" else 32
    n = (int(m[4]) - int(m[2])) % top + 1
    return ",".join(f"{m[1]}{(int(m[2]) + i) % top}{m[3]}" for i in range(n))


def one(job):
    top, each, seed = job
    rng = random.Random(seed * 1000 + top)
    words = [top << 24 | rng.getrandbits(24) for _ in range(each)]
    c, shown = Counter(), {}
    for i, (w, g, l) in enumerate(zip(words, gnu(words), llvm(words))):
        x = arm64.decode(w.to_bytes(4, "little"), 0, 4 * i)
        ours = None if x.name in ("(bad)", "udf") else x.text
        for who, theirs in (("objdump", g), ("LLVM", l)):
            if who == "objdump" and theirs and theirs.startswith(("b", "cb", "tb", "adr", "ldr")):
                theirs = re.sub(r"(?<=[ ,])([0-9a-f]+)$", r"0x\1", theirs)
            if ours is None and theirs is None:
                continue
            kind = "only theirs" if ours is None else "only ours" if theirs is None else "same" if ours == theirs or plain(ours) == plain(theirs) or number(ours) and number(ours) == number(theirs) else "other text"
            c[who, kind] += 1
            if kind != "same":
                shown.setdefault((who, kind, (theirs or ours).split()[0], (ours or "?").split()[0]), []).append((f"{w:08x}", ours, theirs))
    return c, shown


if __name__ == "__main__":
    a = [int(x) for x in sys.argv[1:]] + [0, 0, 0]
    each, seed, workers = a[0] or 1000, a[1] or 7, a[2] or 4
    total, kinds = Counter(), {}
    with ProcessPoolExecutor(workers) as pool:
        for c, shown in pool.map(one, [(t, each, seed) for t in range(256)]):
            total.update(c)
            for k, v in shown.items():
                kinds.setdefault(k, []).extend(v)
    for k, n in sorted(total.items()):
        print(*k, n)
    for k, v in sorted(kinds.items(), key=lambda r: (r[0][0] != "objdump", -len(r[1])))[:int((sys.argv + [60])[4]) if len(sys.argv) > 4 else 60]:
        print(k, len(v), *v[:1])
