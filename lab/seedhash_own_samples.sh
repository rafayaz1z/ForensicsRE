#!/bin/bash
# LAB ONLY (reva-final-06, Ubuntu VM): like seedhash_samples.sh, with recipes that have a number of their own: a multiplier, a number of turned bits, or xxHash and MurmurHash64A with a start value. Nothing is run.
#   bash lab/seedhash_own_samples.sh NEWFOLDER        (needs clang, lld, mingw-w64, gcc for arm and aarch64)
set -euo pipefail
[ $# -eq 1 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name"; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd); mkdir "$1"; cd "$1"
python3 - "$root" <<'P'
import random, sys
sys.path.insert(0, sys.argv[1])
from forensicsre.engines.binary import seedhash as s
r, truth = random.Random(23), open("truth.tsv", "w")
LEN = "unsigned n = 0; while (t[n]) n++; "
XX32 = LEN + """unsigned h = %(seed)#xu + 374761393u + n, i = 0;
 if (n >= 16) { unsigned v[4] = {%(seed)#xu + 2654435761u + 2246822519u, %(seed)#xu + 2246822519u, %(seed)#xu, %(seed)#xu - 2654435761u};
  while (i + 16 <= n) for (int k = 0; k < 4; k++, i += 4) { v[k] += W4(t + i) * 2246822519u; v[k] = R4(v[k], 13) * 2654435761u; }
  h = R4(v[0], 1) + R4(v[1], 7) + R4(v[2], 12) + R4(v[3], 18) + n; }
 for (; i + 4 <= n; i += 4) h = R4(h + W4(t + i) * 3266489917u, 17) * 668265263u;
 for (; i < n; i++) h = R4(h + (unsigned char)t[i] * 374761393u, 11) * 2654435761u;
 h ^= h >> 15; h *= 2246822519u; h ^= h >> 13; h *= 3266489917u; return h ^ h >> 16;"""
XX64 = LEN + """U a = 11400714785074694791ull, b = 14029467366897019727ull, c = 1609587929392839161ull, d = 9650029242287828579ull, e = 2870177450012600261ull, h = %(seed)#xull + e + n; unsigned i = 0;
 if (n >= 32) { U v[4] = {%(seed)#xull + a + b, %(seed)#xull + b, %(seed)#xull, %(seed)#xull - a}; while (i + 32 <= n) for (int k = 0; k < 4; k++, i += 8) v[k] = R8(v[k] + W8(t + i) * b, 31) * a;
  h = R8(v[0], 1) + R8(v[1], 7) + R8(v[2], 12) + R8(v[3], 18); for (int k = 0; k < 4; k++) h = (h ^ R8(v[k] * b, 31) * a) * a + d; h += n; }
 for (; i + 8 <= n; i += 8) h = R8(h ^ R8(W8(t + i) * b, 31) * a, 27) * a + d;
 if (i + 4 <= n) { h = R8(h ^ W4(t + i) * a, 23) * b + c; i += 4; }
 for (; i < n; i++) h = R8(h ^ (unsigned char)t[i] * e, 11) * a;
 h ^= h >> 33; h *= b; h ^= h >> 29; h *= c; return h ^ h >> 32;"""
M64 = LEN + """U m = 0xC6A4A7935BD1E995ull, h = %(seed)#xull ^ n * m; unsigned i = 0;
 for (; i + 8 <= n; i += 8) { U k = W8(t + i) * m; k ^= k >> 47; h = (h ^ k * m) * m; }
 if (i < n) { for (unsigned k = i; k < n; k++) h ^= (U)(unsigned char)t[k] << 8 * (k - i); h *= m; }
 h ^= h >> 47; h *= m; return h ^ h >> 47;"""
LOOP = "T h = %(seed)#x; while (*t) { unsigned c = (unsigned char)*t++; %(step)s } return h;"
KINDS = ["multiplier add", "multiplier xor", "xor multiplier", "turn add", "turn xor", "xxHash32", "xxHash64", "MurmurHash64A", "multiplier 64"]
for i in range(54):
    kind = KINDS[i % 9]
    for letter, pool in (("w", s.COMMON), ("l", s.LIBC)):
        long = kind in ("xxHash64", "MurmurHash64A", "multiplier 64")
        names, seed = r.sample(pool, r.randrange(6, 11)), r.getrandbits(64 if long else 32)
        factor = r.getrandbits(64) | 1 << 63 | 1 if long else r.choice((r.getrandbits(32) | 0x80000001, r.randrange(1001, 65535) | 1))
        turn = r.choice([n for n in range(3, 30) if n not in (8, 13, 27, 25, 7, 11, 15, 19)])
        step = {"multiplier add": f"h = h * {factor}u + c;", "multiplier xor": f"h = h * {factor}u ^ c;", "xor multiplier": f"h = (h ^ c) * {factor}u;", "turn add": f"h = (h >> {turn} | h << {32 - turn}) + c;",
                "turn xor": f"h = (h >> {turn} | h << {32 - turn}) ^ c;", "multiplier 64": f"h = (h ^ c) * {factor}ull;"}.get(kind, "")
        body = {"xxHash32": XX32, "xxHash64": XX64, "MurmurHash64A": M64}.get(kind, LOOP) % {"seed": seed, "step": step}
        u = "typedef unsigned long long U; typedef " + ("U" if long else "unsigned") + """ T;
constexpr unsigned W4(const char *p) { return (unsigned char)p[0] | (unsigned char)p[1] << 8 | (unsigned char)p[2] << 16 | (unsigned)(unsigned char)p[3] << 24; }
constexpr U W8(const char *p) { return W4(p) | (U)W4(p + 4) << 32; }
constexpr unsigned R4(unsigned v, int n) { return v << n | v >> (32 - n); }
constexpr U R8(U v, int n) { return v << n | v >> (64 - n); }
constexpr T H(const char *t) { """ + body + " }\n"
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
        own = {"multiplier 64": hex(factor), "turn add": f"ROR-{turn}", "turn xor": f"ROR-{turn} with XOR"}.get(kind, kind if long or kind == "xxHash32" else str(factor) if factor < 65536 else hex(factor))
        truth.write(f"{letter}{i:02d}\t{own}\t{seed:#x}\t0x0\t{','.join(sorted(names))}\n")
P
one() { local b=$1 O=$2 x; shift 2
  case $b in
  w*) for x in x86_64 i686 aarch64 thumbv7; do clang++ --target=$x-pc-windows-msvc -$O -std=c++17 -fno-stack-protector -fno-exceptions -c -o $b-$O-$x.obj $b.cc && lld-link /nologo /subsystem:console /entry:start_here /nodefaultlib $([ $x = i686 ] && echo /safeseh:no) /out:$b-$O-$x.prog $b-$O-$x.obj; done;;
  l*) for x in aarch64-linux-gnu arm-linux-gnueabihf; do clang++ --target=$x -$O -std=c++17 -fno-exceptions -c -o $b-$O-$x.o $b.cc && $x-gcc -s -o $b-$O-$x.prog $b-$O-$x.o; done; g++ -$O -std=c++17 -s -o $b-$O-x86_64.prog $b.cc;;
  esac; }
export -f one
for c in *.cc; do for O in O1 Os; do echo ${c%.cc} $O; done; done | xargs -P 4 -L 1 bash -c 'one $0 $1' 2>&1 | sort | uniq -c | sort -rn | head -8
ls ./*.prog | wc -l
