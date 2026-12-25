"""LAB ONLY (rx-05, in the VM): is the pseudo-C from ARM and MIPS code right? lab/pseudo_shapes.c and pseudo_floats.c are compiled for each
processor, pseudo-C is made from the machine code, compiled again FOR THE SAME PROCESSOR as a library, and both get the same random numbers
under qemu-user.     python3 lab/oracle_risc_pseudo.py FOLDER MIPSROOTS [name part of the builds to do]"""
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, native  # noqa: E402

HERE, OUT, ROOTS = Path(__file__).parent, Path(sys.argv[1]), Path(sys.argv[2]).resolve()
ONLY = sys.argv[3] if len(sys.argv) > 3 else ""
MIPS = {"mips": ("mips-linux-gnu", "mips32r2", 8, "mips"), "mipsel": ("mipsel-linux-gnu", "mips32r2", 12, "mipsel"), "mips64el": ("mips64el-linux-gnuabi64", "mips64r2", 12, "mips64el")}


def targets():
    for o in ("-O0", "-O1", "-O2", "-Os", "-O3"):
        yield f"arm64{o}", ["aarch64-linux-gnu-gcc", o], ["qemu-aarch64", "-L", "/usr/aarch64-linux-gnu"], 64
    yield "arm64-clang-O2", ["clang", "--target=aarch64-linux-gnu", "-fuse-ld=lld", "-O2"], ["qemu-aarch64", "-L", "/usr/aarch64-linux-gnu"], 64
    for m in ("-mthumb", "-marm"):
        for o in ("-O0", "-O1", "-O2", "-Os", "-O3"):
            yield f"arm{m}{o}", ["arm-linux-gnueabihf-gcc", m, o], ["qemu-arm", "-L", "/usr/arm-linux-gnueabihf"], 32
    yield "arm-v7ve-O2", ["arm-linux-gnueabihf-gcc", "-mcpu=cortex-a15", "-mfpu=neon-vfpv4", "-O2"], ["qemu-arm", "-cpu", "max", "-L", "/usr/arm-linux-gnueabihf"], 32
    for a, (triple, cpu, gcc, qemu) in MIPS.items():
        root = ROOTS / f"root_{a}"
        for o in ("-O0", "-O1", "-O2", "-Os"):
            lib = root / "usr/lib" / ("gcc/" + triple) / str(gcc)
            yield f"{a}{o}", ["clang", f"--target={triple}", f"-march={cpu}", "-fuse-ld=lld", f"--sysroot={root}", f"-B{lib}", f"-L{lib}", *(["-mabi=64"] if "64" in a else []), o], [f"qemu-{qemu}", "-L", str(root)], 64 if "64" in a else 32


def build(job):
    (name, compiler, runner, bits), source = job
    folder = OUT / f"{name}-{source}"
    folder.mkdir(parents=True, exist_ok=True)
    program, small = folder / "program", bits == 32
    made = subprocess.run([*compiler, "-std=gnu17", "-w", "-no-pie", "-fno-pie", *(["-DSMALL"] if small else []), "-o", program, HERE / f"pseudo_{source}.c", *(["-lm", "-ldl"] if "--sysroot" not in str(compiler) else [*next(Path(compiler[4][10:]).glob("lib/*/libdl.so.2")).parent.glob("lib[dm]*.so.[26]"), "-Wl,-z,execstack", "-Wl,-z," + ("now" if source == "floats" else "lazy")])], capture_output=True, text=True)
    if made.returncode:
        return name, source, None, "NOT BUILT " + made.stderr[:700]
    data = program.read_bytes()
    p = native.read(data, elf.parse(data))
    (folder / "listing.txt").write_text("\n".join(p.listing()), encoding="utf-8")
    lines = list(p.pseudo())
    (folder / "all.c").write_text("\n".join(lines), encoding="utf-8")
    parts = re.split(r"(?m)^(?=// )", "\n".join(lines))
    prefix = "f_" if source == "shapes" else "[dfilv]_"
    head, good, counts = parts[0], [], {"rebuilt": 0, "asm": [], "not": [], "tables": (p.counts["jump_tables"], p.counts["computed_jumps"])}
    for part in parts[1:]:
        m = re.search(rf"^[uf]\d\d ({prefix}\w+)\((.*)\)$", part, re.M)
        if "not rebuilt:" in part.split("\n")[0]:
            if re.match(rf"// {prefix}\w+ at", part):
                counts["not"].append(part.split("\n")[0][3:])
        elif m and re.search(r"ASM\(|flag_|AFTER\(|not followed", part):
            counts["asm"].append(m[1])
        elif m:
            good.append(part)
            counts["rebuilt"] += 1
    body = "\n".join(good)
    ours = re.findall(rf"^([uf]\d\d) ({prefix}\w+)\((.*)\)$", body, re.M)
    have = {n for _, n, _ in ours}
    body = re.sub(rf"(?<!\w)({prefix}\w+)(?= ?\()", lambda m: "p_" + m[1] if m[1] in have else m[1], body)
    body = re.sub(r"\btp_base\b", "((unsigned long)__builtin_thread_pointer())", body)
    if "mips" in name:
        body = re.sub(r"\*\(([uf])(\d\d) \*\)", r"*(\1\2_x *)", body)      # the text reads from any address; this processor wants to be told
    word = "u64" if bits == 64 else "u32"
    names = set(re.findall(rf"(?<!\w)({prefix}\w+)\(", body))
    outside = "".join(f"{'f64' if n[0] in 'df' and source == 'floats' else word} {n}();\n" for n in sorted(names))
    text = head + f"\ntypedef double f64; typedef float f32;\n" + "".join(f"typedef {t} {t}_x __attribute__((aligned(1), may_alias));\n" for t in ("u16", "u32", "u64", "f32", "f64")) + f"{word} strlen(), memcpy(), memset(), __stack_chk_fail();\nf64 pow(f64, f64), floor(f64), fma(f64, f64, f64), sqrt(f64), fabs(f64); f32 fmaf(f32, f32, f32);\n" + outside + "".join(f"{t} p_{n}({a});\n" for t, n, a in ours) + body
    (folder / "rebuilt.c").write_text(text, encoding="utf-8")
    made = subprocess.run([*compiler[:-1], "-O1", "-std=gnu17", "-w", "-fno-builtin", "-fwrapv", "-fno-strict-aliasing", "-ffp-contract=off", "-shared", "-fPIC", "-Wl,-z,lazy", "-o", folder / "rebuilt.so", folder / "rebuilt.c", *(["-lm"] if "--sysroot" not in str(compiler) else ["-Wl,-z,execstack", "-Wl,-z," + ("now" if source == "floats" else "lazy")])], capture_output=True, text=True)
    if made.returncode:
        return name, source, counts, "NOT COMPILED\n" + made.stderr[:900]
    try:
        run = subprocess.run([*runner, program, (folder / "rebuilt.so").resolve()], capture_output=True, text=True, timeout=90)
    except subprocess.TimeoutExpired:
        return name, source, counts, "TIME LIMIT"
    return name, source, counts, run.stdout + (f"exit {run.returncode} {run.stderr[-200:]}" if run.returncode else "")


if __name__ == "__main__":
    total = same = whole = 0
    jobs = [(t, s) for t in targets() if ONLY in t[0] for s in ("shapes", "floats")]
    with ThreadPoolExecutor(os.cpu_count() * 2) as pool:
        for name, source, counts, out in pool.map(build, jobs):
            if counts is None:
                print(name, source, out)
                continue
            good = len(re.findall("^same", out, re.M)) if source == "shapes" else int((re.search(r"equal in (\d+)", out) or [0, 0])[1])
            total, same, whole = total + counts["rebuilt"], same + good, whole + counts["rebuilt"] + len(counts["asm"]) + len(counts["not"])
            print(f"{name} {source}: rebuilt {counts['rebuilt']}, same results {good}; with ASM: {' '.join(counts['asm']) or '-'}; not: {counts['not'] or '-'}; tables {counts['tables']}")
            for line in out.splitlines():
                if not line.startswith(("same", "missing", "functions")):
                    print("   ", line[:300])
    print(f"TOTAL {same} of {total} rebuilt functions give the same results; {whole} functions in all")
