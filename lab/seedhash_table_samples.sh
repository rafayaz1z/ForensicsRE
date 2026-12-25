#!/bin/bash
# LAB ONLY (reva-more-02, Ubuntu VM): like seedhash_own_samples.sh, with recipes that use a table: CRC with an own polynomial (as steps or as a table, both directions, 32 and 64 bits), an own table of 256 numbers, an own table of letters. Nothing is run.
#   bash lab/seedhash_table_samples.sh NEWFOLDER        (needs clang, lld, mingw-w64, gcc for arm and aarch64)
set -euo pipefail
[ $# -eq 1 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name"; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd); mkdir "$1"; cd "$1"
python3 - "$root" <<'P'
import random, sys
sys.path.insert(0, sys.argv[1])
from forensicsre.engines.binary import seedhash as s
r, truth = random.Random(77), open("truth.tsv", "w")
KINDS = ["crc steps", "crc table", "crc steps up", "crc table up", "turn table", "times table", "random crc", "letters djb2", "letters FNV-1a", "letters ROR-13", "crc64 table", "turn table 64"]
def crc(poly, up, bits):
    out, full = [], (1 << bits) - 1
    for i in range(256):
        v = i << bits - 8 if up else i
        for _ in range(8):
            v = ((v << 1) & full ^ (poly if v >> bits - 1 else 0)) if up else v >> 1 ^ (poly if v & 1 else 0)
        out.append(v)
    return out
for i in range(36):
    kind = KINDS[i % 12]
    long = "64" in kind
    bits, sfx = (64, "ull") if long else (32, "u")
    for letter, pool in (("w", s.COMMON), ("l", s.LIBC)):
        names, seed = r.sample(pool, r.randrange(6, 11)), r.choice((0, (1 << bits) - 1, r.getrandbits(bits))) if kind != "random crc" else r.choice((0, 0xFFFFFFFF, r.getrandbits(32)))
        poly = r.getrandbits(bits) | (1 if "up" in kind else 1 << bits - 1)
        turn, factor = r.choice((1, 3, 5, 7, 9, 13)), r.choice((33, 31, 37, 257, 65599, 0x01000193, r.getrandbits(32) | 0x80000001))
        table, own, step = [], "", ""
        if kind.startswith("crc steps"):
            step = f"h ^= c << 24; for (int j = 0; j < 8; j++) h = h >> 31 ? h << 1 ^ {poly:#x}u : h << 1;" if "up" in kind else f"h ^= c; for (int j = 0; j < 8; j++) h = h & 1 ? h >> 1 ^ {poly:#x}u : h >> 1;"
            own = f"polynomial {poly:#x}"
        elif kind.startswith("crc"):
            table = crc(poly, "up" in kind, bits)
            step = "h = h << 8 ^ T1[h >> 24 ^ c];" if "up" in kind else "h = h >> 8 ^ T1[(h ^ c) & 255];"
            own = f"polynomial {poly:#x}"
        elif kind.startswith("letters"):
            table = r.sample(range(256), 256)
            own = kind.split()[1]
            step = {"djb2": "h = h * 33 + T1[c];", "FNV-1a": "h = (h ^ T1[c]) * 16777619u;", "ROR-13": "h = (h >> 13 | h << 19) + T1[c];"}[own]
        else:
            table = [r.getrandbits(bits) for _ in range(256)]
            step = {"turn": f"h = (h << {turn} | h >> {bits - turn}) ^ T1[c];", "times": f"h = h * {factor}u ^ T1[c];", "random": "h = h >> 8 ^ T1[(h ^ c) & 255];"}[kind.split()[0]]
            own = {"turn": f"ROL-{turn}", "times": f"times {factor if factor < 65536 else hex(factor)}", "random": "table"}[kind.split()[0]]
        cell = "unsigned char" if kind.startswith("letters") else "T"
        tab = f"constexpr {cell} T1[256] = {{{', '.join(str(x) + ('' if kind.startswith('letters') else sfx) for x in table)}}};\n" if table else ""
        body = "T h = %#x; while (*t) { unsigned c = (unsigned char)*t++; %s } return h;" % (seed, step)
        u = "typedef unsigned long long U; typedef " + ("U" if long else "unsigned") + " T;\n" + tab + "constexpr T H(const char *t) { " + body + " }\n"
        calls = "\n".join(f'  {{ constexpr T v = H("{n}"); p = find(v); if (p) p({k}); }}' for k, n in enumerate(names))
        src = u + """typedef void (*F)(int);
extern "C" int table_size; extern "C" const char *const *table;
int table_size; const char *const *table;
extern "C" __SIZE_TYPE__ strlen(const char *p) { const volatile char *q = p; __SIZE_TYPE__ n = 0; while (q[n]) n++; return n; }
extern "C" void *memset(void *p, int c, __SIZE_TYPE__ n) { volatile char *q = (volatile char *)p; while (n--) *q++ = c; return p; }
extern "C" void *memcpy(void *p, const void *f, __SIZE_TYPE__ n) { volatile char *q = (volatile char *)p; const char *g = (const char *)f; while (n--) *q++ = *g++; return p; }
__attribute__((noinline)) F find(T want) { for (int i = 0; i < table_size; i++) if (H(table[i]) == want) return (F)table[i]; return 0; }
extern "C" int start_here(void) { F p;
""" + calls + "\n  return 0; }\n" + ("int main() { return start_here(); }\n" if letter == "l" else "")
        open(f"{letter}{i:02d}.cc", "w").write(src)
        truth.write(f"{letter}{i:02d}\t{own}\t{seed:#x}\t0x0\t{','.join(sorted(names))}\n")
P
one() { local b=$1 O=$2 x; shift 2
  case $b in
  w*) for x in x86_64 i686 aarch64 thumbv7; do clang++ --target=$x-pc-windows-msvc -$O -std=c++17 -fno-stack-protector -fno-exceptions -c -o $b-$O-$x.obj $b.cc && lld-link /nologo /subsystem:console /entry:start_here /nodefaultlib $([ $x = i686 ] && echo /safeseh:no) /out:$b-$O-$x.prog $b-$O-$x.obj; done;;
  l*) for x in aarch64-linux-gnu arm-linux-gnueabihf; do clang++ --target=$x -$O -std=c++17 -fno-exceptions -c -o $b-$O-$x.o $b.cc && $x-gcc -s -o $b-$O-$x.prog $b-$O-$x.o; done; g++ -$O -std=c++17 -s -o $b-$O-x86_64.prog $b.cc;;
  esac; }
export -f one
for c in *.cc; do for O in O1 Os; do echo ${c%.cc} $O; done; done | xargs -P ${WORKERS:-1} -L 1 bash -c 'one $0 $1' 2>&1 | sort | uniq -c | sort -rn | head -8
ls ./*.prog | wc -l
