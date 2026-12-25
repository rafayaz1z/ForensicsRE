"""LAB ONLY (rx-05): our listing line by line against GNU objdump.   python3 lab/oracle_arm_disasm.py arm64|arm|mips FILE... [--show N] [--random N]
Only the code sections are compared, at the addresses objdump prints. --random: words made by chance."""
import json
import os
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
TOOL = {"arm64": "aarch64-linux-gnu-objdump", "arm": "arm-linux-gnueabihf-objdump", "mips": "mips-linux-gnu-objdump"}


def clean(text: str) -> str:
    text = re.sub(r"\s*<[^>]*>", "", text)
    text = re.sub(r"\s*(//|;|@).*", "", text) if not text.startswith(".inst") else ".inst"
    return re.sub(r"\s+", " ", text).strip()


def rows(kind, path, extra=()):
    out = subprocess.run([TOOL[kind], "-d", "-w", *extra, path], capture_output=True, text=True).stdout
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\t([0-9a-f ]+?)\s*\t(.*)", line)
        if m:
            yield int(m[1], 16), m[2], m[3]


def arm_words(raw: str) -> tuple:
    """(bytes, is it Thumb?) from the way objdump groups the digits."""
    parts = raw.split()
    if len(parts) == 1 and len(parts[0]) == 8:
        return bytes.fromhex(parts[0])[::-1], False
    return b"".join(bytes.fromhex(p)[::-1] for p in parts), True


def spelling(t: str) -> str:
    """Two ways objdump writes the same 32-bit ARM instruction become one."""
    t = re.sub(r", #-?0\]", "]", t)
    t = re.sub(r"^stmdb(\w*) sp!, ", r"push\1 ", t)
    t = re.sub(r"^ldmia(\w*) sp!, ", r"pop\1 ", t)
    t = re.sub(r"^(svc\w*|bkpt|hlt) (?:0x)?([0-9a-f]+)$", lambda m: f"{m[1]} #{int(m[2], 16)}", t) if "#" not in t else t
    t = re.sub(r"^((?:ld|st)m)ia", r"\1", t)
    t = re.sub(r"^ldr(\w*) (\w+), \[sp\], #4$", r"pop\1 {\2}", t)
    t = re.sub(r"^nop \{(\d+)\}", r"hint #\1", t)
    t = re.sub(r"(?<=\]),(?=d\d)|(?<=\d),(?=d\d)", ", ", t)
    t = re.sub(r"^(mrc2?.*), pc, (?=cr)", r"\1, APSR_nzcv, ", t)
    t = re.sub(r"#(-?)0x([0-9a-f]+)", lambda m: f"#{m[1]}{int(m[2], 16)}", t)
    t = re.sub(r"#(\d{10,})\b", lambda m: f"#{int(m[1]) - (1 << 32)}" if 1 << 31 <= int(m[1]) < 1 << 32 else m[0], t)
    t = re.sub(r"^mov(s?)(\w*) (\w+), (\w+), (lsl|lsr|asr|ror|rrx)(.*)", lambda m: f"{m[5]}{m[1]}{m[2]} {m[3]}, {m[4]}" + (f",{m[6]}" if m[6] else ""), t)
    t = re.sub(r"^((?:ldr|str)d\w* \w+, )\w+, (?=\[)", r"\1", t)        # the second register of a pair is always the next one in ARM words
    return t.replace("ROR", "ror")


def one(job):
    kind, path, extra = job
    golden = {}
    from forensicsre.engines.binary import arm32, arm64, mips
    ways = ()
    head = open(path, "rb").read(20)
    bits, big = (64 if head[4] == 2 else 32, head[5] == 2) if head[:4] == b"\x7fELF" else (64 if "64" in path else 32, True)
    good, bad, shown, unknown = 0, Counter(), [], 0
    for address, raw, want in rows(kind, path, extra):
        if kind == "arm64":
            word = bytes.fromhex(raw)[::-1]
            mine = arm64.decode(word, 0, address)
        elif kind == "arm":
            if want.startswith((".word", ".short", ".byte")):             # data, as the symbols say
                continue
            word, thumb = arm_words(raw)
            mine = arm32.decode(word, 0, address, thumb, ways)
            ways = arm32.following(mine, ways) if thumb else ()
        elif kind == "mips":
            mine = mips.decode(bytes.fromhex(raw), 0, address, bits, True)     # objdump shows the digits as one number
            if want.startswith(("0x", ".word")):
                want = ".inst"
        want, got = clean(want), clean(mine.text if mine.name != "(bad)" else ".inst")
        if kind == "arm":                                                 # the size marks .n and .w are not shown by us
            want = re.sub(r"^([a-z0-9]+)\.[nw]\b", r"\1", want)
            want = ".inst" if not want.strip() or "undefined" in want.lower() or "illegal" in want or want.startswith(".inst") else want
        if kind == "arm":
            want = re.sub(r"^(svc\w*) ([0-9]+)$", r"\1 #\2", want)           # ten-digits in Thumb, 0x... in ARM
            want, got = spelling(want), spelling(got)
        want, got = (re.sub(r"(?<![#-])\b0x", "", t) for t in (want, got))
        if got == want or want == ".inst" and got == ".inst":
            good += 1
            form = mine.name, *(type(o).__name__ + re.sub(r"[0-9a-fx#-]+", "", str(o)) for o in mine.operands)
            if form not in golden and not ways and mine.name != "(bad)" and (kind != "arm" or arm32.decode(word, 0, address, thumb).text == mine.text):
                golden[form] = [(word if kind != "mips" else bytes.fromhex(raw)).hex(), address, bits if kind != "arm" else int(thumb), mine.text]
        else:
            unknown += got == ".inst"
            bad[want.split(" ")[0] + (" (not known to us)" if got == ".inst" else " (objdump: unknown, ours: " + got.split(" ")[0] + ")" if want == ".inst" else "")] += 1
            if len(shown) < 400:
                shown.append(f"{raw}  ours: {got:50} objdump: {want}")
    return path, good, bad, shown, unknown, golden


if __name__ == "__main__":
    extra_quiet = "--random" in sys.argv
    kind, args, show, extra = sys.argv[1], sys.argv[2:], 20, ()
    if "--show" in args:
        i = args.index("--show")
        show = int(args[i + 1])
        del args[i:i + 2]
    keep = args.pop(args.index("--keep") + 1) if "--keep" in args else ""
    args = [a for a in args if a != "--keep"]
    if "--random" in args:
        i = args.index("--random")
        n, args = int(args[i + 1]), args[:i]
        r, jobs = random.Random(6), []
        folder = Path(tempfile.mkdtemp())
        for part in range(8):
            f = folder / f"r{part}{'_64' if part % 2 else ''}.bin"
            f.write_bytes(r.randbytes(n // 8 * 4))
            jobs.append((kind, str(f), ("-D", "-b", "binary", "-m", {"arm64": "aarch64", "arm": "arm", "mips": "mips:isa64r2" if part % 2 else "mips:isa32r2"}[kind], *(("-EB", "-M", "gpr-names=64" if part % 2 else "gpr-names=32") if kind == "mips" else ()), *(("-M", "force-thumb") if kind == "arm" and part % 2 else ()))))
    else:
        jobs = [(kind, f, extra) for f in args]
    good, bad, lines, unknown, golden = 0, Counter(), [], 0, {}
    with ProcessPoolExecutor(min(6, os.cpu_count() or 2)) as pool:
        for path, g, b, s, u, found in pool.map(one, jobs):
            good, unknown = good + g, unknown + u
            bad.update(b)
            lines += s
            golden = found | golden
    total = good + sum(bad.values())
    print(f"{len(jobs)} files, {total:,} instructions, same as objdump: {good:,} ({100 * good / max(total, 1):.3f} %), not known to us: {unknown:,}, other differences: {total - good - unknown:,}")
    print([x for x in bad.most_common(400) if "known to us" not in x[0] or not extra_quiet][:60])
    if keep:                                                              # one word of every form where both say the same
        Path(keep).write_text(json.dumps(list(golden.values()), separators=(",", ":")).replace("],[", "],\n["), encoding="utf-8")
    seen = Counter()
    for line in lines:
        word = line.split("objdump: ")[1].split(" ")[0]
        seen[word] += 1
        if seen[word] <= 2 and show and not (extra_quiet and 'ours: .inst' in line):
            show -= 1
            print("  ", line)
