"""LAB ONLY (1b, re-14, in the VM): our own program -> javac -> source rebuilt by our tool -> javac -> same output?
    python3 lab/java_roundtrip.py OUTDIR [CLASS-FOLDER COUNT]     (with a folder: how many methods of real classes are rebuilt)"""
import random
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.binary import java, java_source  # noqa: E402

out = Path(sys.argv[1])
NAMES = ("JavaRound", "JavaRound2")
for name, options in ((n, o) for n in NAMES for o in (["-g"], ["-g:none"], ["-g", "--release", "11"])):
    tag = name[4:] + "-" + "".join(options).replace("-", "").replace(":", "")
    first, second = out / f"{tag}1", out / f"{tag}2"
    second.mkdir(parents=True, exist_ok=True)
    subprocess.run(["javac", *options, "-d", first, ROOT / "lab" / f"{name}.java"], check=True, capture_output=True)
    numbers = {}
    text = "\n".join(java_source.source([java.JavaClass((first / f"{name}.class").read_bytes())], numbers))
    (second / f"{name}.java").write_text(text, encoding="utf-8")
    r = subprocess.run(["javac", "-d", second, second / f"{name}.java"], capture_output=True, text=True)
    same = False
    if r.returncode:
        print(r.stderr[:2500])
    else:
        a, b = (subprocess.run(["java", "-cp", d, name], capture_output=True).stdout for d in (first, second))
        same = a == b and bool(a)
    print(tag, numbers, "SAME OUTPUT" if same else "DIFFERENT OR NOT COMPILED")
if len(sys.argv) > 2:
    files = sorted(Path(sys.argv[2]).rglob("*.class"))
    random.Random(14).shuffle(files)
    begin, numbers = time.time(), {}
    for _ in java_source.source([java.JavaClass(f.read_bytes()) for f in files[:int(sys.argv[3])]], numbers):
        pass
    print(f"{sys.argv[3]} real classes, {time.time() - begin:.0f} s, rebuilt {numbers['methods']}, not {numbers['not_rebuilt']}", numbers["reasons"])
