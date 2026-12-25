"""LAB ONLY (rx-09, in the VM): is the pseudo-C of the rarer instructions right? lab/pseudo_rare.c has one small function for each of them. It is compiled,
pseudo-C is made from the machine code, compiled again as a library (without any of those instructions), and both get the same 2,000 random inputs.
    python3 lab/oracle_pseudo_rare.py FOLDER [512]
512: AVX-512, which no computer of the lab can run; the judge is plain C written from the description of each instruction (lab/pseudo_rare_wide.h)."""
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, native  # noqa: E402

SOURCE = Path(__file__).with_name("pseudo_rare.c")
MORE = "-msse4.2 -maes -mpclmul -msha -mgfni -mcx16"
BUILDS = [f"gcc -O2 {MORE}", f"gcc -O1 {MORE} -fno-omit-frame-pointer", f"gcc -O0 {MORE}", f"gcc -O2 {MORE} -mavx2 -mfma -mf16c -mbmi -mbmi2 -mavxvnni -mvaes -mvpclmulqdq",
          f"clang -O2 {MORE}", f"clang -O2 {MORE} -mavx2 -mfma -mf16c -mbmi -mbmi2 -mavxvnni -mvaes -mvpclmulqdq"]
WIDE = len(sys.argv) > 2
V = " ".join(f"-mavx512{x}" for x in "f bw dq vl cd ifma vbmi vbmi2 vnni bitalg vpopcntdq".split()) + " -mgfni -mfma -mf16c -DWIDE_ONLY"
BUILDS = [f"gcc -O2 {V}", f"gcc -O0 {V}", f"clang -O2 {V}"] if WIDE else BUILDS
tested = right = 0
for number, options in enumerate(BUILDS):
    folder = Path(sys.argv[1]) / f"rare{"w" * WIDE}{number}"
    folder.mkdir(parents=True, exist_ok=True)
    program = folder / "program"
    subprocess.run([*options.split(), "-std=gnu17", "-w", "-no-pie", "-o", program, SOURCE, "-ldl", "-lm"], check=True)
    data = program.read_bytes()
    p = native.Program(data, elf.parse(data))
    list(p.listing())
    text = "\n".join(p.pseudo())
    (folder / "all.c").write_text(text, encoding="utf-8")
    parts = re.split(r"(?m)^(?=// )", text)
    good, asm = [], []
    no = [m[0] for part in parts[1:] if "not rebuilt:" in part.split("\n")[0] and (m := re.match(r"// [ifd]_\w+ at .*", part))]
    for part in parts[1:]:
        m = re.search(r"^\w+ ([ifd]_\w+)\((.*)\)$", part, re.M)
        if m and ("ASM(" in part or "flag_" in part):
            asm.append(m[1] + ": " + (re.search(r'ASM\("(\S+)|(flag_\w+)', part) or [""])[0])
        elif m:
            good.append(part)
    heads = re.findall(r"^(\w+) ([ifd]_\w+)\((.*)\)$", "\n".join(good), re.M)
    body = re.sub(r"\b([ifd]_[a-z]\w*)\(", r"p_\1(", "\n".join(good)).replace("fs_base", "((unsigned long)__builtin_thread_pointer())")
    source = folder / "rebuilt.c"
    source.write_text(parts[0] + "\nf64 sqrt(f64), floor(f64), ceil(f64), trunc(f64), fma(f64, f64, f64); f32 sqrtf(f32), floorf(f32), ceilf(f32), truncf(f32), fmaf(f32, f32, f32);\nu64 memcpy(), memset(), __stack_chk_fail();\n"
                      + "".join(f"{t} p_{n}({a});\n" for t, n, a in heads) + body, encoding="utf-8")
    made = subprocess.run(["gcc", "-O1", "-std=gnu17", "-w", "-fno-builtin", "-fwrapv", "-fno-strict-aliasing", "-ffp-contract=off", "-ftrivial-auto-var-init=zero", "-shared", "-fPIC", "-Wl,-z,lazy", "-o", folder / "rebuilt.so", source, "-lm"],
                          capture_output=True, text=True)
    if WIDE:
        program = folder / "judge"
        subprocess.run(["gcc", "-O1", "-mfma", "-mf16c", "-ffp-contract=off", "-fno-strict-aliasing", "-fwrapv", "-DWIDE_ONLY", "-std=gnu17", "-w", "-o", program, SOURCE, "-ldl", "-lm"], check=True)
    if made.returncode:
        out = "NOT COMPILED\n" + made.stderr[:3000]
    else:
        run = subprocess.run(["timeout", "60", program, folder / "rebuilt.so"], capture_output=True, text=True)
        out = run.stdout + (f"STOPPED (exit {run.returncode}) in {run.stderr.split()[-1:]}" if run.returncode else "")
    m = re.search(r"functions (\d+), all 2000 results equal in (\d+)", out)
    tested, right = tested + int(m[1] if m else 0), right + int(m[2] if m else 0)
    print(f"{options}: {len(good)} functions rebuilt\n  with ASM lines: {'; '.join(asm) or 'none'}\n  not rebuilt: {no or 'none'}\n    " + out.strip().replace("\n", "\n    "))
print(f"TOTAL {right} of {tested} rebuilt functions give the same results")
