"""LAB ONLY (Level 3, re-15, in the VM): every opcode in many forms, our disassembler against objdump.
    python3 lab/disasm_all.py 64|32 one|two|three|vex|evex|amd OUTFILE SHOW        (OUTFILE: the bytes made here, 16 per case)"""
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import disasm  # noqa: E402

bits, what, out, show = int(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])
TAIL = bytes.fromhex("0512345678015a")
cases = []
MODS = [(3, 1, b""), (3, 6, b""), (0, 3, b""), (1, 5, b""), (2, 4, b"\x8b"), (0, 5, b""), (0, 4, b"\x25")]


def add(head: bytes, regs=range(8), mods=MODS):
    for reg in regs:
        for mod, rm, sib in mods:
            cases.append(head + bytes([mod << 6 | reg << 3 | rm]) + sib + TAIL)


PRE = [b"", b"\x66", b"\xf3", b"\xf2"] + ([b"\x48", b"\x45", b"\x66\x4c", b"\xf3\x48", b"\xf2\x48", b"\x67"] if bits == 64 else [b"\x67"])
if what == "one":
    for op in range(256):
        if op not in (0x0F, 0xC4, 0xC5, 0x62, 0x66, 0x67, 0xF2, 0xF3, 0xF0, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65) and not (bits == 64 and 0x40 <= op < 0x50):
            for pre in PRE:
                add(pre + bytes([op]))
elif what == "two":
    for op in range(256):
        if op not in (0x38, 0x3A, 0x0F):
            for pre in PRE:
                add(pre + bytes([0x0F, op]), mods=MODS if op not in (0x01, 0xAE, 0xC7) else MODS + [(3, i, b"") for i in (0, 2, 3, 4, 5, 7)])
elif what == "three":
    for op in range(512):
        for pre in PRE:
            add(pre + bytes([0x0F, 0x38 if op < 256 else 0x3A, op & 255]), regs=(0, 1, 5))
elif what == "amd":
    for op in range(256):
        cases.append(bytes([0x0F, 0x0F, 0xCE, op]) + TAIL)
        cases.append(bytes([0x0F, 0x0F, 0x4D, 0x12, op]) + TAIL)
    for op in range(768):
        for w in (0, 0x80):
            for length in (0, 4):
                for v in (0x78, 0x68):
                    for imm in (b"\x05", b"\x35") if op < 256 else (b"\x44",):
                        for mod in (b"\xce", b"\x13", b"\x55\x12", b"\x0b", b"\x23", b"\x2b", b"\x33", b"\x3b", b"\xc1", b"\xc9"):
                            cases.append(bytes([0x8F, 0xE0 | 8 + op // 256, w | v | length, op & 255]) + mod + imm + TAIL)
elif what == "vex":
    for op in range(768):
        for pp in range(4):
            for w in (0, 0x80):
                for length in (0, 4):
                    for v in (0x78, 0x68):
                        add(bytes([0xC4, 0xE0 | 1 + op // 256, w | v | length | pp, op & 255]), regs=range(8) if op in (0x71, 0x72, 0x73, 0xAE, 0x1F3) else (1, 6),
                            mods=MODS[:1] + MODS[2:5])
else:
    for op in range(768):
        m = 1 + op // 256
        for pp in range(4):
            for w in (0, 0x80):
                for ll, b, mod, k in ((0, 0, 0xC0, 0), (1, 0, 0xC0, 1), (2, 0, 0xC0, 0x83), (2, 0, 0x40, 0), (0, 0, 0x44, 1), (1, 1, 0x40, 2), (2, 1, 0x40, 0),
                                      (2, 1, 0xC0, 0), (1, 1, 0xC0, 1)):
                    for reg in range(8) if m == 1 and 0x71 <= op <= 0x73 else (1,):
                        for v in (2, 0):
                            cases.append(bytes([0x62, 0xF0 | m, w | (15 - v) << 3 | 4 | pp, k & 0x80 | ll << 5 | b << 4 | 8 | k & 7, op & 255,
                                                mod | reg << 3 | (3 if mod != 0x44 else 4)]) + (b"\x8b" if mod == 0x44 else b"") + (b"\x02" if mod in (0x40, 0x44) else b"") + b"\x05")
data = b"".join((c[:15] + b"\x90" * 16)[:16] for c in cases)
Path(out).write_bytes(data)
text = subprocess.run(["objdump", "-D", "-w", "-b", "binary", "-m", "i386:x86-64" if bits == 64 else "i386", "-M", "intel", out], capture_output=True, text=True).stdout
want = {}


def plain(x: str) -> str:
    """Without prefixes that change nothing, and without the 0x that objdump only puts before targets in a file with no symbols."""
    x = re.sub(r"^(?:(?:rex(?:\.\w+)?|data16|addr32|addr16|repz|repnz|bnd|xacquire|xrelease|[c-g]s|ss) )+(?=.)", "", x)
    return re.sub(r"^((?:j\w+|call\w*|loop\w*|xbegin)(?:,p[nt])?) 0x(?=[0-9a-f]+$)", r"\1 ", x)


for line in text.splitlines():
    m = re.match(r"^ *([0-9a-f]+):\t((?:[0-9a-f]{2} )+) *\t(.*)$", line)
    if m:
        want[int(m[1], 16)] = re.sub(r"\s+", " ", re.sub(r"\s+#.*$", "", m[3])).strip().removeprefix("{evex} ")
equal = both = refused = lost = 0
wrong, extra, missing, sample = Counter(), Counter(), Counter(), {}
for at in range(0, len(data), 16):
    theirs = want.get(at)
    if theirs is None:
        lost += 1
        continue
    theirs = plain(theirs)
    if "(bad" in theirs or "{ba" in theirs or "bad}" in theirs:
        theirs = "(bad)"
    ours = plain(re.sub(r"\s+", " ", disasm.decode(data, at, at, bits).text))
    ours = "(bad)" if "(bad)" in ours else ours
    if ours == theirs:
        equal += ours != "(bad)"
        refused += ours == "(bad)"
        continue
    kind, key = (missing, theirs.split()[0]) if ours == "(bad)" else (extra, ours.split()[0]) if theirs == "(bad)" else (wrong, theirs.split()[0])
    kind[key] += 1
    sample.setdefault((id(kind), key), f"{data[at:at + 11].hex(' ')} want {theirs!r} got {ours!r}")
print(f"{bits} {what}: {len(cases)} cases, equal {equal}, both refuse {refused}, WRONG {sum(wrong.values())}, we refuse {sum(missing.values())}, "
      f"only objdump refuses {sum(extra.values())}, lost {lost}")
for label, kind in (("WRONG", wrong), ("we refuse", missing), ("only objdump refuses", extra)):
    print(label, len(kind), " ".join(sorted(kind))[:1500] if kind is not wrong else "")
    for key, count in kind.most_common(show if kind is wrong else show // 3):
        print(f"  {count:5} {sample[(id(kind), key)]}")
