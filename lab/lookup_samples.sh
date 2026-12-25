#!/bin/bash
# LAB ONLY (Ubuntu VM): harmless programs that look functions up by name, and some that only hold number tables. Nothing is run.
#   bash lab/lookup_samples.sh NEWFOLDER
set -euo pipefail
[ $# -eq 1 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name"; exit 2; }
run() { local log rc=0; log=$("$@" 2>&1) || rc=$?; if [ $rc -ne 0 ]; then echo "FAILED (exit $rc): $*"; printf '%s\n' "$log"; exit $rc; fi; }
root=$(cd "$(dirname "$0")/.." && pwd); mkdir "$1"; cd "$1"
python3 - "$root" <<'P'
import random, sys
sys.path.insert(0, sys.argv[1])
from forensicsre.engines.binary import lookups
r, truth = random.Random(5), open("truth.tsv", "w")
W = ["Sleep", "GetTickCount64", "CreateFileW", "VirtualProtect", "RegOpenKeyExA", "InternetOpenA", "SetThreadpoolTimer", "IsWow64Process", "NtQuerySystemInformation", "LabOnlyFunction"]
L = ["puts", "getrandom", "memfd_create", "ssl_connect_lab", "pthread_create", "cos", "execve", "gettid", "lab_only_function", "strlcpy"]
for i in range(8):
    n = r.sample(W, 5)
    body = " ".join(f'f[{k}] = (void*)GetProcAddress(m, "{x}");' for k, x in enumerate(n))
    open(f"w{i}.c", "w").write(f'#include <windows.h>\n#include <stdio.h>\nvolatile void *f[9];\nint main(void) {{ HMODULE m = LoadLibraryA("kernel32.dll"); {body} printf("%p\\n", f[1]); return 0; }}\n')
    truth.write(f"w{i}\tcalled\t{','.join(sorted(n))}\n")
    n = r.sample(L, 5)
    body = " ".join(f'f[{k}] = dlsym(m, "{x}");' for k, x in enumerate(n))
    open(f"l{i}.c", "w").write(f'#include <dlfcn.h>\n#include <stdio.h>\nvolatile void *f[9];\nint main(void) {{ void *m = dlopen(0, 1); {body} printf("%p\\n", f[1]); return 0; }}\n')
    truth.write(f"l{i}\tcalled\t{','.join(sorted(n))}\n")
for i, way in enumerate(lookups.HASHES):
    n = r.sample(W[:9], 6)
    t = ",".join(f"0x{lookups.HASHES[way](x.encode()):x}u" for x in n)
    body = f"const volatile unsigned t[] = {{{t}}};" if i % 2 else ""
    main = "for (int i = 0; i < 6; i++) printf(\"%u\", t[i]);" if i % 2 else " ".join(f"look(0x{lookups.HASHES[way](x.encode()):x}u);" for x in n)
    open(f"h{i}.c", "w").write(f"#include <stdio.h>\n{body}\n__attribute__((noinline)) void look(unsigned a) {{ printf(\"%u\", a); }}\nint main(void) {{ {main} return 0; }}\n")
    truth.write(f"h{i}\t{way}\t{','.join(sorted(n))}\n")
P
for c in *.c; do b=${c%.c}; for o in 0 1 2; do
  case $b in l*) run gcc -O$o -s -o $b-O$o-64.prog $c -ldl; run gcc -m32 -O$o -s -o $b-O$o-32.prog $c -ldl; run gcc -m32 -no-pie -fno-pic -O$o -s -o $b-O$o-32nopie.prog $c -ldl;;
  *) run x86_64-w64-mingw32-gcc -O$o -s -o $b-O$o-64.prog $c; run i686-w64-mingw32-gcc -O$o -s -o $b-O$o-32.prog $c;; esac; done; done
ls ./*.prog | wc -l
