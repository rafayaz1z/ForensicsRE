"""LAB ONLY (1b, re-14, in the VM): our bytecode listing against javap -c -p for a folder of class files.
    python3 lab/oracle_java.py FOLDER COUNT SEED"""
import random
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import java  # noqa: E402

files = sorted(Path(sys.argv[1]).rglob("*.class"))
random.Random(int(sys.argv[3])).shuffle(files)
files = files[:int(sys.argv[2])]
norm = lambda s: re.sub(r"\s+", " ", s).strip()  # noqa: E731
total = equal = bad_files = methods = members = 0
for start in range(0, len(files), 100):
    part = files[start:start + 100]
    text = subprocess.run(["javap", "-c", "-p", *map(str, part)], capture_output=True, text=True, errors="replace").stdout
    blocks = re.split(r"(?m)^Compiled from .*\n|(?m:^)(?=(?:[\w ]+ )?(?:class|interface|enum) )", text) if False else text.split("\n}\n")
    for path, block in zip(part, blocks):
        theirs, heads, switch = [], 0, None
        for line in block.splitlines():
            if switch is not None:
                if line.strip() == "}":
                    theirs.append(switch[:-2] + " }")
                    switch = None
                else:
                    switch += norm(line) + "; "
                continue
            m = re.match(r"\s+(\d+): (\w+)\s*(.*)", line)
            if m and m[2].endswith("switch"):
                switch = f"{m[1]} {m[2]} {{ "
            elif m:
                theirs.append(norm(f"{m[1]} {m[2]} {m[3].split('//')[0]}"))
            heads += bool(re.match(r"  \S.*;$", line))
        c = java.JavaClass(path.read_bytes())
        ours = []
        for m in c.methods:
            body = c.code(m)
            for at, name, value in c.instructions(body["code"]) if body else ():
                shown = java.operand(c, name, value).split("    //")[0]
                if name in ("invokedynamic",):
                    shown += ", 0"
                if name in ("anewarray", "newarray"):
                    shown = shown.strip()
                ours.append(norm(f"{at} {name} {shown}"))
        methods += len(c.methods)
        members += heads == len(c.methods) + len(c.fields)
        if heads != len(c.methods) + len(c.fields):
            print("MEMBERS", path, heads, len(c.methods), len(c.fields))
        total += len(theirs)
        same = sum(a == b for a, b in zip(ours, theirs)) if len(ours) == len(theirs) else 0
        equal += same
        if same != len(theirs) or len(ours) != len(theirs):
            bad_files += 1
            if bad_files <= 4:
                print("DIFFERENT", path, len(ours), len(theirs), [(a, b) for a, b in zip(ours, theirs) if a != b][:3])
print(f"{len(files)} classes, {methods} methods; instructions equal to javap: {equal} of {total}; classes with a difference: {bad_files}; "
      f"number of fields and methods equal: {members}")
