"""LAB ONLY (rx-09, in the VM): is the pseudo-C of rarer ARM instructions right? lab/pseudo_neon.py writes one function per instruction; pseudo-C is made from the machine code, compiled again for the
same processor, and both get the same random numbers under qemu-user.     python3 lab/oracle_pseudo_neon.py FOLDER [name part of the builds, or more: the last forms (reva-final-08), or new: reva-more-04]"""
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, native  # noqa: E402

A64, A32 = "-march=armv8.2-a+crypto+dotprod+fp16", "-march=armv8.2-a+crypto+dotprod -mfpu=crypto-neon-fp-armv8 -mfloat-abi=hard -mfp16-format=ieee"
BUILDS = {"arm64-O2": (64, "aarch64-linux-gnu-gcc -O2 " + A64), "arm64-O1-lse": (64, "aarch64-linux-gnu-gcc -O1 -march=armv8.2-a+crypto+dotprod+lse -mno-outline-atomics"),
          "arm64-O1-ll": (64, "aarch64-linux-gnu-gcc -O1 -march=armv8-a+crypto+dotprod+crc -mno-outline-atomics"), "arm64-O0": (64, "aarch64-linux-gnu-gcc -O0 " + A64),
          "arm64-clang": (64, "clang --target=aarch64-linux-gnu -fuse-ld=lld -O2 " + A64), "arm32-thumb": (32, f"arm-linux-gnueabihf-gcc -mthumb -O2 {A32}"), "arm32-arm": (32, f"arm-linux-gnueabihf-gcc -marm -O1 {A32}")}
MORE = sys.argv[2:3] in (["more"], ["new"])
if MORE:
    A64, A32 = "-march=armv8.6-a+sha3+sm4+fp16+i8mm", "-march=armv8.6-a+i8mm+simd -mfpu=auto -mfloat-abi=hard"
    BUILDS = {"arm64-O2": (64, "aarch64-linux-gnu-gcc -O2 " + A64), "arm64-O0": (64, "aarch64-linux-gnu-gcc -O0 " + A64), "arm64-clang": (64, "clang --target=aarch64-linux-gnu -fuse-ld=lld -O2 " + A64),
              "arm32-thumb": (32, f"arm-linux-gnueabihf-gcc -mthumb -O2 {A32}"), "arm32-arm": (32, f"arm-linux-gnueabihf-gcc -marm -O1 {A32}")}
if sys.argv[2:3] == ["new"]:                                               # reva-more-04
    A64, A32 = "-march=armv8.6-a+bf16+fp16+fp16fml+memtag+sve+cssc", "-march=armv8.6-a+fp16+simd -mfpu=auto -mfloat-abi=hard"
    BUILDS = {"arm64-O2": (64, "aarch64-linux-gnu-gcc -O2 " + A64), "arm64-O0": (64, "aarch64-linux-gnu-gcc -O0 " + A64), "arm64-clang": (64, "clang --target=aarch64-linux-gnu -fuse-ld=lld -O2 " + A64),
              "arm32-thumb": (32, f"arm-linux-gnueabihf-gcc -mthumb -O2 {A32}"), "arm32-arm": (32, f"arm-linux-gnueabihf-gcc -marm -O1 {A32}")}
tested = right = 0
for name, (bits, compiler) in BUILDS.items():
    if len(sys.argv) > 2 and not MORE and sys.argv[2] not in name:
        continue
    folder = Path(sys.argv[1]) / f"neon-{name}"
    folder.mkdir(parents=True, exist_ok=True)
    source, program = folder / "test.c", folder / "program"
    source.write_text(subprocess.run([sys.executable, Path(__file__).with_name("pseudo_neon.py"), str(bits), *sys.argv[2:3] * MORE], capture_output=True, text=True, check=True).stdout)
    made = subprocess.run([*compiler.split(), "-std=gnu17", "-w", "-ffp-contract=off", "-no-pie", "-fno-pie", "-o", program, source, "-ldl", "-lm"], capture_output=True, text=True)
    if made.returncode:
        print(name, "NOT BUILT", "\n".join(re.findall(r".*error.*", made.stderr)[:9])[:1300])
        continue
    data = program.read_bytes()
    p = native.read(data, elf.parse(data))
    list(p.listing())
    text = "\n".join(p.pseudo())
    (folder / "all.c").write_text(text)
    parts = re.split(r"(?m)^(?=// )", text)
    good, asm, no = [], Counter(), []
    for part in parts[1:]:
        m = re.search(r"^\w+ (n_\w+)\(", part, re.M)
        if re.match(r"// n_\w+ at .*not rebuilt:", part):
            no.append(part.split("\n")[0][3:])
        elif m and (why := re.search(r'ASM\("(\S+)|(flag_\w+)|AFTER\(|not followed', part)):
            asm[(why[1] or why[0])] += 1
        elif m:
            good.append(part)
    body = re.sub(r"\btp_base\b", "((unsigned long)__builtin_thread_pointer())", re.sub(r"\b(n_\w+)(?= ?\()", r"p_\1", "\n".join(good)))
    word = "u64" if bits == 64 else "u32"
    rebuilt = folder / "rebuilt.c"
    rebuilt.write_text(parts[0] + f"\ntypedef double f64; typedef float f32; {word} memcpy(), memset(), syscall(), getpid(), fesetround(), feclearexcept(), fetestexcept(), __stack_chk_fail(); double fma(double, double, double); float fmaf(float, float, float);\n" + body)
    made = subprocess.run([*compiler.replace("-O0", "-O1").replace("-O2", "-O1").split(), "-std=gnu17", "-w", "-fno-builtin", "-fwrapv", "-fno-strict-aliasing", "-ffp-contract=off", "-ftrivial-auto-var-init=zero", "-shared", "-fPIC",
                           "-Wl,-z,lazy", "-o", folder / "rebuilt.so", rebuilt, "-lm"], capture_output=True, text=True)
    if made.returncode:
        out = "NOT COMPILED\n" + "\n".join(re.findall(r".*(?:error|undefined).*", made.stderr)[:12])[:2500]
    else:
        run = subprocess.run(["timeout", "240", "qemu-aarch64" if bits == 64 else "qemu-arm", "-cpu", "max", "-L", "/usr/aarch64-linux-gnu" if bits == 64 else "/usr/arm-linux-gnueabihf", program, (folder / "rebuilt.so").resolve()], capture_output=True, text=True)
        out = run.stdout + (f"STOPPED (exit {run.returncode}) in {run.stderr.split()[-1:]}" if run.returncode else "")
    m = re.search(r"functions (\d+), all 1500 results equal in (\d+)", out)
    tested, right = tested + int(m[1] if m else 0), right + int(m[2] if m else 0)
    print(f"{name}: {len(good)} functions rebuilt; with ASM lines {sum(asm.values())}: {' '.join(f'{k}:{n}' for k, n in asm.most_common())}; not: {no or '-'}")
    print("    " + "\n    ".join(x[:260] for x in out.strip().split("\n") if not x.startswith("NOT THERE")))
print(f"TOTAL {right} of {tested} rebuilt functions give the same results")
