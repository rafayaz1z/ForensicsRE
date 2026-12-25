"""LAB ONLY (re-16, in the VM): is the pseudo-C right? Our own functions (lab/pseudo_shapes.c) are compiled, pseudo-C is made from the
machine code, compiled again as a library and both versions get the same 3,000 random inputs each.
    python3 lab/oracle_pseudo.py FOLDER [compiler options of one build ...]"""
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, native  # noqa: E402

SOURCE = Path(__file__).with_name("pseudo_shapes.c")
BUILDS = [sys.argv[2:]] if len(sys.argv) > 2 else [[c, *o.split()] for c, o in (
    ("gcc", "-O0"), ("gcc", "-O1"), ("gcc", "-O2"), ("gcc", "-Os"), ("gcc", "-O3"), ("gcc", "-O2 -fno-tree-vectorize -fno-jump-tables"),
    ("gcc", "-O2 -fcf-protection=none -fno-tree-vectorize"), ("gcc", "-O0 -fomit-frame-pointer"),
    *(("gcc", f"-m32 -DSMALL -fno-pic {o}") for o in ("-O0", "-O1", "-O2 -fno-tree-vectorize", "-Os")))]


def build(options):
    folder = Path(sys.argv[1]) / "-".join(options).replace("=", "-")
    folder.mkdir(parents=True, exist_ok=True)
    program = folder / "program"
    subprocess.run([*options, "-std=gnu17", "-w", "-no-pie", "-o", program, SOURCE, "-ldl"], check=True)
    data = program.read_bytes()
    p = native.Program(data, elf.parse(data))
    list(p.listing())
    lines = list(p.pseudo())
    (folder / "all.c").write_text("\n".join(lines), encoding="utf-8")
    # one block of text per function; those with assembly lines or not rebuilt are counted, not compiled
    parts = re.split(r"(?m)^(?=// )", "\n".join(lines))
    head, good, counts = parts[0], [], {"rebuilt": 0, "with assembly": [], "not": []}
    for part in parts[1:]:
        m = re.search(r"^u\d\d (f_\w+)\((.*)\)$", part, re.M)
        if "not rebuilt:" in part.split("\n")[0]:
            if "// f_" in part:
                counts["not"].append(part.split("\n")[0])
        elif m and ("ASM(" in part or "flag_" in part):
            counts["with assembly"].append(m[1])
        elif m:
            good.append(part)
            counts["rebuilt"] += 1
    body = "\n".join(good)
    ours = re.findall(r"^u\d\d (f_\w+)\((.*)\)$", body, re.M)
    body = re.sub(r"\bf_(\w+)", r"p_f_\1", body).replace("fs_base", "gs_base").replace("gs_base", "((unsigned long)__builtin_thread_pointer())")
    ours += [(n, "") for n in set(re.findall(r"\bp_(f_\w+)\(", body)) - {n for n, _ in ours}]
    source, word = folder / "rebuilt.c", "u32" if "-m32" in options else "u64"
    source.write_text(head + f"\n{word} strlen(), memcpy(), memset(), __stack_chk_fail();\n" + "".join(f"{word} p_{n}({a});\n" for n, a in ours) + body, encoding="utf-8")
    counts["jumps"] = p.counts["jump_tables"], p.counts["computed_jumps"]
    made = subprocess.run(["gcc", *(["-m32"] if "-m32" in options else []), "-O1", "-std=gnu17", "-w", "-fno-builtin", "-fwrapv", "-fno-strict-aliasing", "-shared", "-fPIC", "-Wl,-z,lazy", "-o", folder / "rebuilt.so", source],
                          capture_output=True, text=True)
    if made.returncode:
        return options, counts, "NOT COMPILED\n" + made.stderr[:500]
    run = subprocess.run([program, folder / "rebuilt.so"], capture_output=True, text=True, timeout=60)
    return options, counts, run.stdout + (f"exit {run.returncode} {run.stderr}" if run.returncode else "")


total = same = 0
with ThreadPoolExecutor(4) as pool:
    for options, counts, out in pool.map(build, BUILDS):
        good = len(re.findall("^same", out, re.M))
        total, same = total + counts["rebuilt"], same + good
        print(f"{' '.join(options)}: {counts['rebuilt']} functions rebuilt, {good} give the same results; with assembly lines: "
              f"{' '.join(counts['with assembly']) or 'none'}; not rebuilt: {counts['not'] or 'none'}; jump tables read, not read: {counts['jumps']}")
        for line in out.splitlines():
            if not line.startswith(("same", "missing")):
                print("   ", line)
print(f"TOTAL {same} of {total} rebuilt functions give the same results")
