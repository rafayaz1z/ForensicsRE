"""LAB ONLY (rx-09, in the VM): is the pseudo-C of the rarer x87 instructions, of long double arguments and of the SSE4.2 string compares right? Like oracle_pseudo_rare.py, with
lab/pseudo_old_unit.c, for 64 and 32 bits.
    python3 lab/oracle_pseudo_old.py FOLDER"""
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, native  # noqa: E402

SOURCE = Path(__file__).with_name("pseudo_old_unit.c")
NAME = r"(?:g|strings|lengths|masks|long|round)_[a-z0-9]\w*"
tested = right = 0
for number, options in enumerate(("-O2 -msse4.2", "-O1 -msse4.2", "-O0 -msse4.2", "-O2 -mavx2", "-m32 -fno-pic -O2 -msse4.2", "-m32 -fno-pic -O0 -msse4.2")):
    folder = Path(sys.argv[1]) / f"old{number}"
    folder.mkdir(parents=True, exist_ok=True)
    program = folder / "program"
    subprocess.run(["gcc", *options.split(), "-std=gnu17", "-w", "-no-pie", "-o", program, SOURCE, "-ldl", "-lm"], check=True)
    data = program.read_bytes()
    p = native.Program(data, elf.parse(data))
    list(p.listing())
    text = "\n".join(p.pseudo())
    (folder / "all.c").write_text(text, encoding="utf-8")
    parts = re.split(r"(?m)^(?=// )", text)
    mine = [part for part in parts[1:] if re.search(rf"^\w+ ({NAME}|fill)\(", part, re.M)]
    good = [part for part in mine if "ASM(" not in part and "flag_" not in part]
    asm = [re.search(rf"^\w+ (\w+)\(", part, re.M)[1] + ": " + (re.search(r'ASM\("(\S+)|(flag_\w+)', part) or [""])[0] for part in mine if part not in good]
    no = [m[0] for part in parts[1:] if "not rebuilt:" in part.split("\n")[0] and (m := re.match(rf"// (?:{NAME}|fill) at .*", part))]
    heads = re.findall(rf"^(\w+) ({NAME}|fill)\((.*)\)$", "\n".join(good), re.M)
    body = re.sub(rf"\b({NAME}|fill)\(", r"p_\1(", "\n".join(good)).replace("gs_base" if "-m32" in options else "fs_base", "((unsigned long)__builtin_thread_pointer())")
    source = folder / "rebuilt.c"
    u = "u32" if "-m32" in options else "u64"
    source.write_text(parts[0] + f"\ntypedef double f64; typedef float f32; f64 sqrt(f64), floor(f64), rint(f64);\n{u} memcpy(), memset(), __stack_chk_fail(){", __umoddi3()" if u == "u32" else ""};\n" + "".join(f"{t} p_{n}({a});\n" for t, n, a in heads) + body, encoding="utf-8")
    made = subprocess.run(["gcc", *(["-m32", "-msse2", "-mfpmath=sse"] if "-m32" in options else []), "-O1", "-std=gnu17", "-w", "-fno-builtin", "-fwrapv", "-fno-strict-aliasing", "-ffp-contract=off", "-ftrivial-auto-var-init=zero",
                           "-shared", "-fPIC", "-Wl,-z,lazy", "-o", folder / "rebuilt.so", source, "-lm"], capture_output=True, text=True)
    if made.returncode:
        out = "NOT COMPILED\n" + made.stderr[:2500]
    else:
        run = subprocess.run(["timeout", "60", program, folder / "rebuilt.so"], capture_output=True, text=True)
        out = run.stdout + (f"STOPPED (exit {run.returncode}) in {run.stderr.split()[-1:]}" if run.returncode else "")
    m = re.search(r"functions (\d+), all 2000 results equal in (\d+)", out)
    tested, right = tested + int(m[1] if m else 0), right + int(m[2] if m else 0)
    print(f"{options}: {len(good)} functions rebuilt\n  with ASM lines: {'; '.join(asm) or 'none'}\n  not rebuilt: {no or 'none'}\n    " + out.strip().replace("\n", "\n    "))
print(f"TOTAL {right} of {tested} rebuilt functions give the same results")
