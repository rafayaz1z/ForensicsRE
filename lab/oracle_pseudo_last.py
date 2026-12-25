"""LAB ONLY (reva-final-08, in the VM): is the pseudo-C of the last vector instructions right? lab/pseudo_last.c has one small function for each form (XOP,
AVX-512, 3DNow!). It is compiled with the instructions, pseudo-C is made from the machine code and compiled again as a library; the judge is plain C from the
makers' manuals (XOP, AVX-512: no computer of the lab has them, WEAKER) or the instruction itself under qemu (3DNow!).
    python3 lab/oracle_pseudo_last.py FOLDER"""
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, native  # noqa: E402

SOURCE = Path(__file__).with_name("pseudo_last.c")
XOP = "-mavx2 -mxop -DREAL -mavx512f -mavx512vl -mavx512bw -mavx512dq -mavx512vp2intersect"
BUILDS = [f"{c} {o} {m}" for m in (XOP, "-DOLD -mno-avx -m3dnow -DREAL -mavx512f -mavx512vl -mavx512bw -mavx512dq -mavx512vp2intersect -mxop") for c, o in (("gcc", "-O2"), ("gcc", "-O0"), ("gcc", "-O1 -fno-omit-frame-pointer"), ("gcc", "-O3"))]
BUILDS[4:] = [f"{c} {o} -DOLD" for c, o in (("gcc", "-O2"), ("gcc", "-O0"), ("clang", "-O2"))]
tested = right = 0
for number, options in list(enumerate(BUILDS))[int(sys.argv[2]) if len(sys.argv) > 2 else 0:]:
    folder = Path(sys.argv[1]) / f"last{number}"
    folder.mkdir(parents=True, exist_ok=True)
    program = folder / "program"
    subprocess.run([*options.split(), "-std=gnu17", "-w", "-fno-stack-protector", "-no-pie", "-o", program, SOURCE, "-ldl", "-lm"], check=True)
    data = program.read_bytes()
    p = native.Program(data, elf.parse(data))
    list(p.listing())
    text = "\n".join(p.pseudo())
    (folder / "all.c").write_text(text, encoding="utf-8")
    parts = re.split(r"(?m)^(?=// )", text)
    good, asm = [], []
    for part in parts[1:]:
        m = re.search(r"^\w+ (i_\w+)\((.*)\)$", part, re.M)
        if m and ("ASM(" in part or "flag_" in part):
            asm.append(m[1] + ": " + (re.search(r'ASM\("([^"]+)|(flag_\w+)', part) or [""])[0])
        elif m:
            good.append(part)
    heads = re.findall(r"^(\w+) (i_\w+)\((.*)\)$", "\n".join(good), re.M)
    body = re.sub(r"\b(i_[a-z]\w*)\(", r"p_\1(", "\n".join(good))
    source = folder / "rebuilt.c"
    source.write_text(parts[0] + "\nu64 memcpy(), memset(), __stack_chk_fail(); double trunc(double); float truncf(float);\n" + "".join(f"{t} p_{n}({a});\n" for t, n, a in heads) + body, encoding="utf-8")
    made = subprocess.run(["gcc", "-O1", "-std=gnu17", "-w", "-fno-builtin", "-fwrapv", "-fno-strict-aliasing", "-shared", "-fPIC", "-o", folder / "rebuilt.so", source, "-lm"],
                          capture_output=True, text=True)
    judge = folder / "judge"
    subprocess.run(["gcc", "-O1", *(["-DOLD"] if "OLD" in options else []), "-fwrapv", "-std=gnu17", "-w", "-o", judge, SOURCE, "-ldl", "-lm"], check=True)
    if made.returncode:
        out = "NOT COMPILED\n" + made.stderr[:3000]
    else:
        run = subprocess.run(["timeout", "100", *(["qemu-x86_64", "-cpu", "max,+3dnow,+3dnowext"] if "OLD" in options else []), judge, folder / "rebuilt.so"], capture_output=True, text=True)
        out = run.stdout + (f"STOPPED (exit {run.returncode}) in {run.stderr.split()[-1:]}" if run.returncode else "")
    m = re.search(r"functions (\d+), all 4000 results equal in (\d+)", out)
    tested, right = tested + int(m[1] if m else 0), right + int(m[2] if m else 0)
    print(f"{options}: {len(good)} functions rebuilt\n  with ASM lines: {'; '.join(asm) or 'none'}\n    " + out.strip().replace("\n", "\n    "))
print(f"TOTAL {right} of {tested} rebuilt functions give the same results")
