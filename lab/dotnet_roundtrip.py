"""LAB ONLY (G55, re-13): our own harmless program -> compiled -> source rebuilt by our tool -> compiled again -> same output?
    py -3.14 lab/dotnet_roundtrip.py      (Windows; .NET Framework compiler and the compiler of the .NET SDK)"""
import glob
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.binary import dotnet, dotnet_source, pe  # noqa: E402

OUT = ROOT / "lab" / "out" / "roundtrip"
OUT.mkdir(parents=True, exist_ok=True)
FW = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
OLD = [FW + r"\csc.exe"]
NEW = [r"C:\Program Files\dotnet\dotnet.exe", "exec", sorted(glob.glob(r"C:\Program Files\dotnet\sdk\*\Roslyn\bincore\csc.dll"))[-1], "-nostdlib", rf"-r:{FW}\mscorlib.dll", "-langversion:7.3"]


def build(compiler, src, exe, *options):
    r = subprocess.run([*compiler, "-nologo", "-warn:0", *options, f"-out:{exe}", str(src)], capture_output=True, text=True, errors="replace")
    if r.returncode:
        print(f"{exe.name}: NOT COMPILED\n" + "\n".join((r.stdout + r.stderr).splitlines()[:25]))
    return r.returncode == 0


good = 0
for name, compiler in (("framework", OLD), ("roslyn", NEW)):
    for option in ("-optimize+", "-optimize-"):
        tag = f"{name}{option[-1].replace('+', '-opt').replace('-', '-debug', 1) if option[-1] == '-' else '-opt'}"
        first, second = OUT / f"{tag}-1.exe", OUT / f"{tag}-2.exe"
        if not build(compiler, ROOT / "lab" / "roundtrip.cs", first, option):
            continue
        data = first.read_bytes()
        program = dotnet.read(data, pe.parse(data))
        text = "\n".join(dotnet_source.source(program))
        (OUT / f"{tag}.cs").write_text(text, encoding="utf-8")
        same = build(NEW, OUT / f"{tag}.cs", second, "-optimize+") and \
            subprocess.run([first], capture_output=True).stdout == subprocess.run([second], capture_output=True).stdout
        good += same
        print(tag, program.rebuilt, "SAME OUTPUT" if same else "DIFFERENT OR NOT COMPILED")
print(f"{good} of 4")
