"""LAB ONLY (G55, rx-21, in the Ubuntu VM with the .NET SDK): own harmless program with attributes, events and async iterators -> compiled
(release and debug) -> source rebuilt by our tool -> compiled again -> the same output? The program prints what reflection sees of its own
attributes and events, so a lost attribute or a changed event shows up as a different output.
    python3 lab/dotnet_roundtrip3.py WORKDIR [SOURCE.cs]   (WORKDIR holds rt.csproj; NUGET_PACKAGES and DOTNET_CLI_HOME may point to /tmp;
                                                           SOURCE.cs: lab/roundtrip_attrs.cs, or lab/roundtrip_attrs2.cs since rx-26)"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.binary import dotnet, dotnet_source, pe  # noqa: E402

work = Path(sys.argv[1])
SOURCE = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else ROOT / "lab" / "roundtrip_attrs.cs"
STEM = SOURCE.stem.replace("roundtrip_", "")


def build(src: Path, name: str, optimize: bool) -> Path | None:
    out = work / name
    r = subprocess.run(["dotnet", "build", str(work / "rt.csproj"), "-c", "Release" if optimize else "Debug", f"-p:Src={src}", f"-p:AssemblyName={name}",
                        f"-p:Optimize={str(optimize).lower()}", "-o", str(out), "-nologo", "-v", "q"], capture_output=True, text=True)
    if r.returncode:
        print(f"{name}: NOT COMPILED\n" + "\n".join(x for x in r.stdout.splitlines() if "error" in x)[:3000])
        return None
    return out / f"{name}.dll"


def run(dll: Path) -> str:
    return subprocess.run(["dotnet", str(dll)], capture_output=True, text=True, timeout=120).stdout


good = tried = 0
for optimize in (True, False):
    tag = "opt" if optimize else "debug"
    tried += 1
    first = build(SOURCE, f"{STEM}-{tag}-1", optimize)
    if not first:
        continue
    data = first.read_bytes()
    program = dotnet.read(data, pe.parse(data))
    text = "\n".join(dotnet_source.source(program))
    rebuilt = work / f"{STEM}-{tag}.cs"
    rebuilt.write_text(text, encoding="utf-8")
    second = build(rebuilt, f"{STEM}-{tag}-2", True)
    same = bool(second) and run(first) == run(second)
    good += same
    print(f"{STEM}-{tag}: {program.rebuilt}, names made by the compiler left: {len(dotnet_source.undo.LEFT.findall(text))}, same output after the round trip: {same}")
print(f"{good} of {tried} the same")
