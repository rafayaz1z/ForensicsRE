"""LAB ONLY (reva-final-02, in the Ubuntu VM with the .NET SDK): is the rebuilt text of ordinary .NET libraries C# for Microsoft's own compiler?
    python3 lab/oracle_csharp_parse.py WORKDIR LIST [FROM TO]     LIST: paths of .dll files, a space or a new line between them
csc first reads the text; mistakes of the grammar (CS1xxx of the parser) are reported before anything else. Names of other files are not looked for."""
import re
import subprocess
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
work = Path(sys.argv[1])
CSC = sorted(Path("/usr/lib/dotnet/sdk").glob("*/Roslyn/bincore/csc.dll"))[-1]
GRAMMAR = re.compile(r"\((\d+),(\d+)\): error (CS\d+): (.*)")
PARSER = {"CS1001", "CS1002", "CS1003", "CS1009", "CS1010", "CS1012", "CS1013", "CS1014", "CS1022", "CS1026", "CS1031", "CS1035", "CS1039", "CS1040", "CS1041", "CS1056", "CS1513",
          "CS1514", "CS1519", "CS1520", "CS1524", "CS1525", "CS1528", "CS1529", "CS1585", "CS1646", "CS0116", "CS1073", "CS8124", "CS8180", "CS8803", "CS0065", "CS1055", "CS1057", "CS0071",
          "CS1534", "CS1535", "CS0106", "CS1547", "CS1552", "CS1575", "CS1597", "CS1609", "CS1611", "CS1618", "CS8635", "CS8641", "CS0443", "CS0820", "CS1023", "CS0079"}


def one(path):
    from forensicsre.engines.binary import dotnet, dotnet_source, pe
    data = Path(path).read_bytes()
    program = dotnet.read(data, pe.parse(data))
    text = "\n".join(dotnet_source.source(program))
    out = work / (Path(path).stem + ".cs")
    out.write_text(text, encoding="utf-8")
    run = subprocess.run(["dotnet", str(CSC), "-nologo", "-t:library", "-unsafe", "-langversion:preview", "-nostdlib", "-warn:0", f"-out:{out}.dll", str(out)], capture_output=True, text=True)
    lines, bad = text.split("\n"), []
    for m in map(GRAMMAR.search, run.stdout.splitlines()):
        if m and m[3] in PARSER:
            bad.append((m[3], m[4][:70], lines[int(m[1]) - 1].strip()[:150] if int(m[1]) <= len(lines) else ""))
    return Path(path).name, program.rebuilt["methods"], len(lines), bad


if __name__ == "__main__":
    paths = Path(sys.argv[2]).read_text().split()
    if len(sys.argv) > 4:
        paths = paths[int(sys.argv[3]):int(sys.argv[4])]
    total, clean, kinds, shown = 0, 0, Counter(), {}
    with ProcessPoolExecutor(2) as ex:
        for name, methods, count, bad in ex.map(one, paths):
            total, clean = total + 1, clean + (not bad)
            for code, words, line in bad:
                kinds[code, words] += 1
                shown.setdefault((code, words), []).append(f"{name}: {line}")
    print(f"{clean} of {total} libraries without a mistake of the grammar")
    for key, n in kinds.most_common(25):
        print(n, *key)
        for x in shown[key][:3]:
            print("      ", x)
