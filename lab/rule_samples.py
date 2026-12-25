"""LAB ONLY (G10, re-11): one small compiled program for each rule example of tests/test_stage1_capabilities.py that consists of
texts and imported functions. The program only names them: it returns 3 and calls nothing. It is never run, only read.
    python3 lab/rule_samples.py OUTDIR [RULE-ID-PART ...]       (in the VM: gcc and mingw)"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from test_stage1_capabilities import EXAMPLES  # noqa: E402

from forensicsre.engines.binary import capabilities, elf, pe, strings  # noqa: E402

LIBS = "-ladvapi32 -lnetapi32 -lmpr -lwinmm -lcrypt32 -luser32 -lgdi32 -lwininet -lwinhttp -lws2_32 -lurlmon".split()
out = Path(sys.argv[1])
out.mkdir(exist_ok=True)
rules = capabilities.load_rule_packs(ROOT)
good = total = 0
for rule, (scope, data, features) in EXAMPLES.items():
    if len(sys.argv) > 2 and not any(p in rule for p in sys.argv[2:]) or set(features) - {"import", "export"}:
        continue
    names = features.get("import", [])
    code = "const char t[] = {" + ",".join(str(b) for b in data + b"\0") + "};\n"
    code += "".join(f"extern int {'__stdcall ' if scope != 'elf' else ''}{n}();\n" for n in names)
    code += "void * volatile p[] = {(void *)t" + "".join(f", (void *){n}" for n in names) + "};\nint main(void) { return p[0] ? 3 : 4; }\n"
    src, exe = out / f"{rule}.c", out / (rule + (".elf" if scope == "elf" else ".exe"))
    src.write_text(code)
    run = subprocess.run((["gcc", "-w", "-o", exe, src] if scope == "elf" else ["x86_64-w64-mingw32-gcc", "-w", "-o", exe, src, *LIBS]),
                         capture_output=True, text=True)
    if run.returncode:
        print("NOT COMPILED", rule, run.stderr.strip().splitlines()[-2:])
        continue
    blob = exe.read_bytes()
    parsed = (elf if scope == "elf" else pe).parse(blob)
    ids = {c["id"] for c in capabilities.analyze(blob, parsed, strings.extract(blob), ruleset=rules)["capabilities"]}
    good, total = good + (rule in ids), total + 1
    if rule not in ids:
        print("NOT FOUND", rule, sorted(ids))
print(f"{good} of {total} compiled programs give their rule")
