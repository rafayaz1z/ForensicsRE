"""LAB ONLY (reva-more-04, in the VM): is the pseudo-C of MIPS DSP and MSA instructions right? lab/pseudo_mips.py writes one function per instruction; pseudo-C is made from the machine code, compiled again
for the same processor WITHOUT these instructions, and both get the same random numbers under qemu-user.     python3 lab/oracle_pseudo_mips.py FOLDER MIPSROOTS"""
import re
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, native  # noqa: E402

HERE, OUT, ROOTS = Path(__file__).parent, Path(sys.argv[1]), Path(sys.argv[2]).resolve()
KINDS = {"dsp": (["-march=mips32r2", "-mdspr2"], ["-march=mips32r2"], "74Kf"), "msa": (["-march=mips32r5", "-mmsa", "-mfp64"], ["-march=mips32r5", "-mfp64"], "P5600")}


def build(job):
    kind, a, level = job
    triple, gcc = {"mips": ("mips-linux-gnu", 8), "mipsel": ("mipsel-linux-gnu", 12)}[a]
    folder, root = OUT / f"{kind}-{a}{level}", ROOTS / f"root_{a}"
    folder.mkdir(parents=True, exist_ok=True)
    lib = root / "usr/lib" / ("gcc/" + triple) / str(gcc)
    base = ["clang", f"--target={triple}", "-fuse-ld=lld", f"--sysroot={root}", f"-B{lib}", f"-L{lib}", "-std=gnu17", "-w", "-ffp-contract=off"]
    source, program = folder / "test.c", folder / "program"
    source.write_text(subprocess.run([sys.executable, HERE / "pseudo_mips.py", kind], capture_output=True, text=True, check=True).stdout)
    full, plain, cpu = KINDS[kind]
    made = subprocess.run([*base, *full, level, "-no-pie", "-fno-pie", "-o", program, source, *next(root.glob("lib/*/libdl.so.2")).parent.glob("lib[dm]*.so.[26]"), "-Wl,-z,execstack"], capture_output=True, text=True)
    if made.returncode:
        return job, "NOT BUILT " + "\n".join(re.findall(r".*error.*", made.stderr)[:9])[:1500]
    data = program.read_bytes()
    p = native.read(data, elf.parse(data))
    list(p.listing())
    text = "\n".join(p.pseudo())
    (folder / "all.c").write_text(text)
    parts, good, asm, no = re.split(r"(?m)^(?=// )", text), [], Counter(), []
    for part in parts[1:]:
        m = re.search(r"^\w+ (n_\w+)\(", part, re.M)
        if re.match(r"// n_\w+ at .*not rebuilt:", part):
            no.append(part.split("\n")[0][3:])
        elif m and (why := re.search(r'ASM\("(\S+)|(flag_\w+)|AFTER\(|not followed', part)):
            asm[why[1] or why[0]] += 1
        elif m:
            good.append(part)
    body = re.sub(r"\*\(([uf])(\d\d) \*\)", r"*(\1\2_x *)", re.sub(r"\b(n_\w+)(?= ?\()", r"p_\1", "\n".join(good)))
    kinds = "".join(f"typedef {t} {t}_x __attribute__((aligned(1), may_alias));\n" for t in ("u16", "u32", "u64", "f32", "f64"))
    head = re.sub(r"\*\(([uf])(\d\d) \*\)", r"*(\1\2_x *)", parts[0])
    (folder / "rebuilt.c").write_text(head + "\ntypedef double f64; typedef float f32;\n" + kinds + "f64 fma(f64, f64, f64); f32 fmaf(f32, f32, f32);\n" + body)
    made = subprocess.run([*base, *plain, "-O1", "-fno-builtin", "-fwrapv", "-fno-strict-aliasing", "-shared", "-fPIC", "-o", folder / "rebuilt.so", folder / "rebuilt.c", *next(root.glob("lib/*/libdl.so.2")).parent.glob("libm*.so.6"), "-Wl,-z,execstack,-z,notext"], capture_output=True, text=True)
    first = f"{len(good)} functions rebuilt; with ASM lines {sum(asm.values())}: {' '.join(f'{k}:{n}' for k, n in asm.most_common(12))}; not: {no[:5] or '-'}\n"
    if made.returncode:
        return job, first + "NOT COMPILED\n" + "\n".join(re.findall(r".*(?:error|undefined).*", made.stderr)[:12])[:2500]
    if kind == "msa":                                                     # qemu's P5600 starts only files marked "newer form of no-number"; the C library has the older one: only the mark is set
        b = bytearray(data)
        b[36 + (2 if a == "mips" else 1)] |= 4
        program = folder / "marked"
        program.write_bytes(b)
        program.chmod(0o755)
    run = subprocess.run(["timeout", "100", f"qemu-{a}", "-cpu", cpu, "-L", root, program, (folder / "rebuilt.so").resolve()], capture_output=True, text=True)
    return job, first + "\n".join(x[:300] for x in run.stdout.splitlines() if not x.startswith("NOT THERE")) + (f"\nSTOPPED (exit {run.returncode}) in {run.stderr[-200:].split()}" if run.returncode else "")


if __name__ == "__main__":
    tested = right = 0
    jobs = [(k, a, o) for k in KINDS for a in ("mips", "mipsel") for o in ("-O2", "-O0", "-Os") if not sys.argv[3:] or sys.argv[3] in k + a + o]
    with ThreadPoolExecutor(4) as pool:
        for job, out in pool.map(build, jobs):
            print(*job, out)
            if m := re.search(r"functions (\d+), all 1500 results equal in (\d+)", out):
                tested, right = tested + int(m[1]), right + int(m[2])
    print(f"TOTAL {right} of {tested} rebuilt functions give the same results")
