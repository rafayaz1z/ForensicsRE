"""LAB ONLY (Ubuntu VM, reva-more-05): static programs with the libraries of lab/get_libcs_cross.py: with names (the answer key) and stripped twins. Nothing is run.
    python3 lab/functions_samples_cross.py NEWFOLDER LIBS TOOLCHAINS LIBGCC       TOOLCHAINS: folder(s) of Bootlin toolchains, joined by ":"; LIBGCC: folder with libgcc.a for each processor: LIBGCC/ARCH/libgcc.a (MIPS)"""
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

out, libs, tools, libgcc = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3].split(":"), Path(sys.argv[4])
out.mkdir()
(out / "stripped").mkdir()
text = (Path(__file__).with_name("functions_samples_tc.sh")).read_text()
for name in "ab":
    (out / f"{name}.c").write_text(re.search(rf"cat > {name}\.c <<'C'\n(.*?)\nC\n", text, re.S)[1] + "\n")


def tool(name):
    return str(next(p for t in tools for p in sorted(Path(t).glob(f"{name}/bin/*-linux-gcc"))))


GCC = {"powerpc": ("powerpc-440fp--glibc*", []), "ppc64": ("powerpc64-power8--glibc*", ["-mcpu=power4", "-mabi=elfv1"]), "ppc64el": ("powerpc64le-power8--glibc*", []), "ppc64le": ("powerpc64le-power8--musl*", []), "riscv64": ("riscv64-lp64d--glibc*", [])}
MIPS = {"mips": ("mips-linux-gnu", "mips32r2", "mips-linux-gnu", "elf32btsmip"), "mipsel": ("mipsel-linux-gnu", "mips32r2", "mipsel-linux-gnu", "elf32ltsmip"),
        "mips64": ("mips64-linux-gnuabi64", "mips64r2", "mips64-linux-gnuabi64", "elf64btsmip"), "mips64el": ("mips64el-linux-gnuabi64", "mips64r2", "mips64el-linux-gnuabi64", "elf64ltsmip")}


def make(job):
    lib, source, level = job
    arch = lib.name.rsplit("-", 1)[1]
    name = f"{source}-{level}-{lib.name}"
    o, f = out / f"{name}.o", out / name
    group = ["-Wl,--start-group"] + [str(p) for p in sorted(lib.glob("*.a"))]
    if arch in GCC:
        pattern, more = GCC[arch]
        cc = tool(pattern)
        strip = cc[:-3] + "strip"
        steps = [[cc, *more, f"-{level}", "-w", "-fno-builtin", "-fno-stack-protector", "-fno-pie", "-no-pie", "-static", "-nostdlib", "-o", f, lib / "crt1.o", lib / "crti.o", out / f"{source}.c", *group, "-lgcc", "-lgcc_eh", "-Wl,--end-group", lib / "crtn.o"]]
    else:
        triple, cpu, prefix, emulation = MIPS[arch]
        strip = f"{prefix}-strip"
        steps = [["clang", f"--target={triple}", f"-march={cpu}", f"-{level}", "-w", "-fno-builtin", "-fno-pie", "-c", "-o", o, out / f"{source}.c"],
                 [f"{prefix}-ld", "-m", emulation, "-static", "-o", f, lib / "crt1.o", lib / "crti.o", o, "--start-group", *group[1:], *sorted((libgcc / arch).glob("*.a")), "--end-group", lib / "crtn.o"]]
    for step in [*steps, [strip, "-o", out / "stripped" / name, f]]:
        r = subprocess.run(step, capture_output=True, text=True)
        if r.returncode:
            return f"FAILED {name}: {r.stderr[-260:]}"


with ThreadPoolExecutor(4) as pool:
    said = [x for x in pool.map(make, [(d, s, o) for d in sorted(libs.iterdir()) for s, o in (("a", "O2"), ("b", "Os"))]) if x]
print("\n".join(said[:12]), f"\nmade {len(list((out / 'stripped').iterdir()))}, failed {len(said)}")
