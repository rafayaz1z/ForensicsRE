"""LAB ONLY (G55, rx-08): our own harmless programs with lambdas, iterators, async, filters and pointers -> compiled -> source rebuilt by our tool -> compiled
again -> same output?   py -3.14 lab/dotnet_roundtrip2.py [state|unsafe]      (Windows; compilers of the .NET Framework and of the .NET SDK)"""
import glob
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.binary import dotnet, dotnet_source, pe  # noqa: E402

OUT = ROOT / "lab" / "out" / "rt8"
OUT.mkdir(parents=True, exist_ok=True)
FW = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
OLD = [FW + r"\csc.exe"]
NEW = [r"C:\Program Files\dotnet\dotnet.exe", "exec", sorted(glob.glob(r"C:\Program Files\dotnet\sdk\*\Roslyn\bincore\csc.dll"))[-1], "-nostdlib", rf"-r:{FW}\mscorlib.dll", "-langversion:7.3"]


def build(compiler, src, exe):
    again = exe.name.endswith("-2.exe")
    r = subprocess.run([*(x for x in compiler if not again or "langversion" not in x), "-nologo", "-warn:0", "-unsafe", *(["-optimize+"] if again else []), f"-out:{exe}", str(src)],
                       capture_output=True, text=True, errors="replace")
    if r.returncode:
        print(f"{exe.name}: NOT COMPILED\n" + "\n".join(re.sub(r"^.*\\", "", x) for x in (r.stdout + r.stderr).splitlines()[:int(sys.argv[2]) if len(sys.argv) > 2 else 12]))
    return r.returncode == 0


good = tried = 0
for name in sys.argv[1:2] or ("state", "unsafe"):
    for tag, compiler in (("framework", OLD), ("roslyn", NEW)) if name == "state" else (("roslyn", NEW),):
        for option in ("-optimize+", "-optimize-"):
            stem = f"{name}-{tag}{'-opt' if option[-1] == '+' else '-debug'}"
            first, second = OUT / f"{stem}-1.exe", OUT / f"{stem}-2.exe"
            tried += 1
            if not build([*compiler, option], ROOT / "lab" / f"roundtrip_{name}.cs", first):
                continue
            data = first.read_bytes()
            program = dotnet.read(data, pe.parse(data))
            text = "\n".join(dotnet_source.source(program))
            (OUT / f"{stem}.cs").write_text(text, encoding="utf-8")
            same = build(NEW, OUT / f"{stem}.cs", second) and \
                subprocess.run([first], capture_output=True).stdout == subprocess.run([second], capture_output=True).stdout
            good += same
            print(f"{stem}: {program.rebuilt}, names made by the compiler left: {len(dotnet_source.undo.LEFT.findall(text))}, same output after the round trip: {bool(same)}")
print(f"{good} of {tried} the same")
