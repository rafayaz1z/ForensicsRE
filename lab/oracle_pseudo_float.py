"""LAB ONLY (re-29, in the VM): is the pseudo-C of floating point and vector code right? lab/pseudo_floats.c is compiled, pseudo-C is made from
the machine code, compiled again as a library, and both versions get the same 2,000 random inputs per function.
    python3 lab/oracle_pseudo_float.py FOLDER [32|64|x87|512]    32: programs of 32 bit with the x87 unit and with SSE; x87: 64-bit programs made to use x87;
        512: programs with AVX-512. This computer can not run those, so the rebuilt code is compared with the same source compiled without AVX-512."""
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, native  # noqa: E402

SOURCE = Path(__file__).with_name("pseudo_floats.c")
OPTIONS = ["-O0", "-O1", "-O2", "-O3", "-Os", "-O2 -fno-tree-vectorize", "-O3 -msse4.1", "-O3 -mavx2 -mfma", "-O2 -fno-math-errno -fno-trapping-math"]
OLD = ["-O0", "-O1", "-O2", "-O3", "-Os", "-O2 -march=i386", "-Os -march=i386", "-O2 -fno-tree-vectorize -fomit-frame-pointer"]
WHICH = sys.argv[2] if len(sys.argv) > 2 else "64"
WIDE = ["-O3 -march=x86-64-v4", "-O3 -march=x86-64-v4 -mprefer-vector-width=512", "-O2 -march=x86-64-v4 -mprefer-vector-width=512", "-O3 -mavx512f -mprefer-vector-width=512",
        "-O3 -march=x86-64-v4 -mprefer-vector-width=128"]
BUILDS = [["gcc", "-ffp-contract=off", *o.split()] if WHICH == "512" else ["gcc", *o.split()] for o in (OPTIONS if WHICH == "64" else WIDE if WHICH == "512" else [f"-mfpmath=387 {o}" for o in OPTIONS[:5]] if WHICH == "x87" else
                                        [f"-m32 -fno-pic {o}" for o in OLD] + [f"-m32 -fno-pic -msse2 -mfpmath=sse {o}" for o in OLD[:5]] + ["-m32 -fno-pic -mavx2 -mfma -mfpmath=sse -O3"])]
SMALL = ["-m32", "-msse2", "-mfpmath=sse"]


def build(options):
    folder = Path(sys.argv[1]) / "-".join(options).replace("=", "-")
    folder.mkdir(parents=True, exist_ok=True)
    program = folder / "program"
    subprocess.run([*options, "-std=gnu17", "-w", "-no-pie", "-o", program, SOURCE, "-ldl", "-lm"], check=True)
    data = program.read_bytes()
    p = native.Program(data, elf.parse(data))
    list(p.listing())
    lines = list(p.pseudo())
    (folder / "all.c").write_text("\n".join(lines), encoding="utf-8")
    parts = re.split(r"(?m)^(?=// )", "\n".join(lines))
    good, asm, no = [], [], []
    for part in parts[1:]:
        m = re.search(r"^\w+ ([dfilv]_\w+)\((.*)\)$", part, re.M)
        if "not rebuilt:" in part.split("\n")[0]:
            no += re.findall(r"^// [dfilv]_\w+ at .*", part)
        elif m and ("ASM(" in part or "flag_" in part):
            asm.append(m[1])
        elif m:
            good.append(part)
    heads = re.findall(r"^(\w+) ([dfilv]_\w+)\((.*)\)$", "\n".join(good), re.M)
    body = re.sub(r"\b([dfilv]_[a-z]\w*)\(", r"p_\1(", "\n".join(good)).replace("gs_base" if "-m32" in options else "fs_base", "((unsigned long)__builtin_thread_pointer())")
    source = folder / "rebuilt.c"
    source.write_text(parts[0] + "\ntypedef double f64; typedef float f32; f64 sqrt(f64), pow(f64, f64), floor(f64), fma(f64, f64, f64); f32 sqrtf(f32), fmaf(f32, f32, f32); " + ("u32" if "-m32" in options else "u64") + " memcpy(), memset(), __stack_chk_fail();\n"
                      + "".join(f"{t} p_{n}({a});\n" for t, n, a in heads) + body, encoding="utf-8")
    made = subprocess.run(["gcc", *(SMALL if "-m32" in options else []), "-O1", "-std=gnu17", "-w", "-fno-builtin", "-fwrapv", "-fno-strict-aliasing", "-ffp-contract=off", "-shared", "-fPIC", "-Wl,-z,lazy", "-o",
                           folder / "rebuilt.so", source, "-lm"], capture_output=True, text=True)
    if made.returncode:
        return options, len(good), asm, no, "NOT COMPILED\n" + made.stderr[:1500]
    if WHICH == "512":
        program = folder / "judge"
        subprocess.run(["gcc", "-O1", "-ffp-contract=off", "-std=gnu17", "-w", "-o", program, SOURCE, "-ldl", "-lm"], check=True)
    run = subprocess.run(["timeout", "12", program, folder / "rebuilt.so"], capture_output=True, text=True)
    return options, len(good), asm, no, run.stdout + (f"STOPPED (exit {run.returncode}) in {run.stderr.split()[-1:]}" if run.returncode else "")


tested = right = 0
with ThreadPoolExecutor(4) as pool:
    for options, good, asm, no, out in pool.map(build, BUILDS):
        m = re.search(r"functions (\d+), all 2000 results equal in (\d+)", out)
        tested, right = tested + int(m[1] if m else 0), right + int(m[2] if m else 0)
        print(f"{' '.join(options)}: {good} functions rebuilt; with ASM lines: {' '.join(asm) or 'none'}; not rebuilt: {no or 'none'}\n    " + out.strip().replace("\n", "\n    "))
print(f"TOTAL {right} of {tested} rebuilt functions give the same results")
