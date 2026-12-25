#!/bin/bash
# LAB ONLY (rx-03, Ubuntu VM): harmless programs whose function names are hidden as numbers with an own start value. Nothing is run.
#   bash lab/seedhash_samples.sh NEWFOLDER        (needs clang, lld, mingw-w64, gcc for arm and aarch64)
set -euo pipefail
[ $# -eq 1 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name"; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd); mkdir "$1"; cd "$1"
python3 - "$root" <<'P'
import random, sys
sys.path.insert(0, sys.argv[1])
from forensicsre.engines.binary import seedhash as s
r, truth = random.Random(17), open("truth.tsv", "w")
# each recipe once more, written in C: the compiler works out the numbers, not our Python code
C = {"ROR-13": "h = (h >> 13 | h << 19) + c;", "ROR-8 with XOR": "h = (h >> 8 | h << 24) ^ c;", "ROL-7 with XOR": "h = (h << 7 | h >> 25) ^ c;", "ROL-5": "h = (h << 5 | h >> 27) + c;",
     "djb2": "h = h * 33 + c;", "djb2 with XOR": "h = h * 33 ^ c;", "sdbm": "h = h * 65599 + c;", "FNV-1a": "h = (h ^ c) * 0x01000193u;", "FNV-1": "h = h * 0x01000193u ^ c;", "times 131": "h = h * 131 + c;",
     "CRC-32": "h ^= c; for (int k = 0; k < 8; k++) h = h >> 1 ^ (h & 1 ? 0xEDB88320u : 0);", "one-at-a-time (Jenkins)": "h += c; h += h << 10; h ^= h >> 6;"}
END = {"CRC-32": "h = ~h;", "one-at-a-time (Jenkins)": "h += h << 3; h ^= h >> 11; h += h << 15;"}
every = [n for n in s.COMMON]
for i in range(48):
    way = list(C)[i % 12]
    for kind, pool in (("w", every), ("l", s.LIBC)):
        names, seed, end = r.sample(pool, r.randrange(5, 10)), r.getrandbits(32), r.getrandbits(32) if i % 3 == 2 else 0
        start = {"djb2": 5381, "djb2 with XOR": 5381, "FNV-1": 0x811C9DC5, "FNV-1a": 0x811C9DC5, "CRC-32": 0xFFFFFFFF}.get(way, 0) if end else seed
        u = "constexpr unsigned H(const char *t) { unsigned h = %#xu; while (*t) { unsigned c = (unsigned char)*t++; %s } %s return h ^ %#xu; }\n" % (start, C[way], END.get(way, ""), end)
        body = "\n".join(f'  {{ constexpr unsigned v = H("{n}"); p = find(v); if (p) p({k}); }}' for k, n in enumerate(names))
        src = u + """typedef void (*F)(int);
extern "C" int table_size; extern "C" const char *const *table;
int table_size; const char *const *table;
__attribute__((noinline)) F find(unsigned want) { for (int i = 0; i < table_size; i++) if (H(table[i]) == want) return (F)table[i]; return 0; }
extern "C" int start_here(void) { F p;
""" + body + "\n  return 0; }\n" + ("int main() { return start_here(); }\n" if kind == "l" else "")
        open(f"{kind}{i:02d}.cc", "w").write(src)
        truth.write(f"{kind}{i:02d}\t{way}\t{start:#x}\t{end:#x}\t{','.join(sorted(names))}\n")
P
one() { local b=$1 O=$2 x; shift 2
  case $b in
  w*) for x in x86_64 i686 aarch64 thumbv7; do clang++ --target=$x-pc-windows-msvc -$O -std=c++17 -fno-stack-protector -fno-exceptions -c -o $b-$O-$x.obj $b.cc && lld-link /nologo /subsystem:console /entry:start_here /nodefaultlib $([ $x = i686 ] && echo /safeseh:no) /out:$b-$O-$x.prog $b-$O-$x.obj; done;;
  l*) for x in aarch64-linux-gnu arm-linux-gnueabihf; do clang++ --target=$x -$O -std=c++17 -fno-exceptions -c -o $b-$O-$x.o $b.cc && $x-gcc -s -o $b-$O-$x.prog $b-$O-$x.o; done; g++ -$O -std=c++17 -s -o $b-$O-x86_64.prog $b.cc;;
  esac; }
export -f one
for c in *.cc; do for O in O1 Os; do echo ${c%.cc} $O; done; done | xargs -P 4 -L 1 bash -c 'one $0 $1' 2>&1 | sort | uniq -c | sort -rn | head -8
ls ./*.prog | wc -l
