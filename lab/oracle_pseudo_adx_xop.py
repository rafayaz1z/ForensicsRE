"""LAB ONLY (rx-18, in the VM): is the pseudo-C of adcx, adox and AMD's XOP right? lab/pseudo_adx_xop.c has one small function for each form. It is
compiled with -mxop, pseudo-C is made from the machine code and compiled again as a library; the judge is the same file built without -mxop (adcx and
adox: the real instructions; XOP: plain C written from AMD's description, because no computer of the lab has XOP; WEAKER for XOP).
    python3 lab/oracle_pseudo_adx_xop.py FOLDER"""
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, native  # noqa: E402

SOURCE = Path(__file__).with_name("pseudo_adx_xop.c")
MORE = "-madx -mbmi2 -mavx2 -mxop"
BUILDS = [f"gcc -O2 {MORE}", f"gcc -O0 {MORE}", f"gcc -O1 {MORE} -fno-omit-frame-pointer", f"clang -O2 {MORE}"]
tested = right = 0
for number, options in enumerate(BUILDS):
    folder = Path(sys.argv[1]) / f"adxxop{number}"
    folder.mkdir(parents=True, exist_ok=True)
    program = folder / "program"
    subprocess.run([*options.split(), "-std=gnu17", "-w", "-no-pie", "-o", program, SOURCE, "-ldl"], check=True)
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
    source.write_text(parts[0] + "\nu64 memcpy(), memset(), __stack_chk_fail();\n" + "".join(f"{t} p_{n}({a});\n" for t, n, a in heads) + body, encoding="utf-8")
    made = subprocess.run(["gcc", "-O1", "-std=gnu17", "-w", "-fno-builtin", "-fwrapv", "-fno-strict-aliasing", "-shared", "-fPIC", "-o", folder / "rebuilt.so", source],
                          capture_output=True, text=True)
    judge = folder / "judge"
    subprocess.run(["gcc", "-O1", "-madx", "-mbmi2", "-fwrapv", "-std=gnu17", "-w", "-o", judge, SOURCE, "-ldl"], check=True)
    if made.returncode:
        out = "NOT COMPILED\n" + made.stderr[:3000]
    else:
        run = subprocess.run(["timeout", "60", judge, folder / "rebuilt.so"], capture_output=True, text=True)
        out = run.stdout + (f"STOPPED (exit {run.returncode}) in {run.stderr.split()[-1:]}" if run.returncode else "")
    m = re.search(r"functions (\d+), all 4000 results equal in (\d+)", out)
    tested, right = tested + int(m[1] if m else 0), right + int(m[2] if m else 0)
    print(f"{options}: {len(good)} functions rebuilt\n  with ASM lines: {'; '.join(asm) or 'none'}\n    " + out.strip().replace("\n", "\n    "))
print(f"TOTAL {right} of {tested} rebuilt functions give the same results")
