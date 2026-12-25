"""LAB ONLY (Ubuntu VM, reva-more-05): forensicsre/data/libc_patterns_cross.json.gz from the libraries of lab/get_libcs_cross.py.
    python3 lab/libc_patterns_cross.py OUT.json.gz LIBS RISCV-GCC [MORE=LIBC.a ...]
Each processor is done by a run of make_libc_patterns.py of its own (they share nothing), then the results are joined. RISC-V: its linker makes code shorter, so the whole library is linked first."""
import gzip
import json
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

out, libs, gcc, more = sys.argv[1], Path(sys.argv[2]), sys.argv[3], sys.argv[4:]
work = Path(tempfile.mkdtemp())
groups = {}
for d in sorted(libs.iterdir()):
    m = re.fullmatch(r"(glibc|musl)-([\d.]+)(-r\d+-v[\d.]+)?-(\w+)", d.name)
    files = [d / n for n in ("libc.a", "libm.a", "libpthread.a") if (d / n).exists() and (d / n).stat().st_size > 3000]
    files += sorted(d.glob("libm-*.a"))
    files = [f for f in files if f.read_bytes()[:8] == b"!<arch>\n"]       # libm.a of glibc can be a small text for the linker
    label = f"{m[1]} {m[2]} {m[4]}{' n64' if m[4].startswith('mips64') else ''} ({'Alpine ' + m[3].split('-')[2] if m[3] else 'Debian'})"
    groups.setdefault(m[4], []).append((label, files))
for item in more:
    label, file = item.split("=")
    groups.setdefault(label.split()[2], []).append((label, [Path(file)]))


def do(arch):
    items = []
    for label, files in groups[arch]:
        if arch.startswith("riscv"):
            o = work / (label.replace(" ", "-") + ".elf")
            r = subprocess.run([gcc, "-march=rv64gc", "-mabi=lp64d", "-nostdlib", "-nostartfiles", "-static", "-o", o, "-Wl,--whole-archive", *files, "-Wl,-z,muldefs", "-Wl,--unresolved-symbols=ignore-all", "-Wl,--no-gc-sections",
                                *(f"-Wl,--defsym={n}=0" for n in ("_DYNAMIC", "_start", "main"))], capture_output=True, text=True)
            if r.returncode:
                print("NOT LINKED", label, r.stderr[-300:])
                continue
            files = [o]
        items.append(f"{label}={','.join(map(str, files))}")
    r = subprocess.run([sys.executable, Path(__file__).with_name("make_libc_patterns.py"), "--strict", work / f"{arch}.json", *items], capture_output=True, text=True)
    return arch, r.stdout.strip() + r.stderr[-500:], json.loads((work / f"{arch}.json").read_text()) if not r.returncode else None


done = {"format": "forensicsre-code-patterns/1", "made_by": "lab/make_libc_patterns.py", "libraries": [], "patterns": {}}
with ThreadPoolExecutor(3) as pool:
    for arch, said, one in pool.map(do, sorted(groups, key=lambda a: -len(groups[a]))):
        print(arch, len(groups[arch]), said, flush=True)
        if one:
            before = len(done["libraries"])
            done["libraries"] += one["libraries"]
            for kind, rows in one["patterns"].items():
                done["patterns"].setdefault(kind, []).extend(f"{r.rsplit('|', 1)[0]}|{','.join(str(before + int(x)) for x in r.rsplit('|', 1)[1].split(','))}" for r in rows)
Path(out).write_bytes(gzip.compress((json.dumps(done, indent=0) + "\n").encode(), 9, mtime=0))
