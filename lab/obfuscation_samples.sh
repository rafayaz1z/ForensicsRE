#!/bin/bash
# LAB ONLY (Ubuntu VM): harmless programs with planted obfuscation patterns, each with a plain twin. Nothing is run.
#   bash lab/obfuscation_samples.sh NEWFOLDER
set -euo pipefail
[ $# -eq 1 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name"; exit 2; }
run() { local log rc=0; log=$("$@" 2>&1) || rc=$?; if [ $rc -ne 0 ]; then echo "FAILED (exit $rc): $*"; printf '%s\n' "$log"; exit $rc; fi; }
mkdir "$1"; cd "$1"
python3 - <<'P'
import random
r = random.Random(1)
# 1 decoding loops: many texts, each with its own constant key
texts = ["harmless text number %d" % i for i in range(14)]
xs = "".join("static unsigned char t%d[] = {%s};\nvoid d%d(void) { for (int i = 0; i < %d; i++) t%d[i] ^= 0x%02x; puts((char*)t%d); }\n"
             % (i, ",".join(str(c ^ (0x31 + i)) for c in (t + "\0").encode()), i, len(t) + 1, i, 0x31 + i, i) for i, t in enumerate(texts))
main = "int main(void) { %s return 0; }\n"
open("xor.c", "w").write("#include <stdio.h>\n" + xs + main % "".join("d%d();" % i for i in range(14)))
open("xor-plain.c", "w").write("#include <stdio.h>\n" + "".join('void d%d(void) { puts("%s"); }\n' % (i, t) for i, t in enumerate(texts))
                               + main % "".join("d%d();" % i for i in range(14)))
# 2 flattened control flow: the state numbers are random, every block goes back to the switch
def flat(n):
    s = [r.randrange(1 << 24, 0xF0000000) for _ in range(n + 1)]
    body = "".join("    case 0x%xu: a = a * %d + %d; s = a %% 7 ? 0x%xu : 0x%xu; break;\n" % (s[i], i + 3, i, s[i + 1], s[(i + 5) % n])
                   for i in range(n))
    return "int work(int a) { volatile unsigned s = 0x%xu; for (;;) switch (s) {\n%s    default: return a; } }\n" % (s[0], body)
open("flat.c", "w").write("#include <stdio.h>\n" + flat(24) + 'int main(int c, char **v) { printf("%d\\n", work(c)); return 0; }\n')
open("flat-plain.c", "w").write("#include <stdio.h>\nint work(int a) {\n" + "".join("  a = a * %d + %d; if (a %% 7 == 0) a += 5;\n" % (i + 3, i) for i in range(24))
                                + '  return a; }\nint main(int c, char **v) { printf("%d\\n", work(c)); return 0; }\n')
# 3 opposite jumps to one place with a junk byte between
j = 'asm volatile("cmp %%eax, %%ecx; jz 1f; jnz 1f; .byte 0xe8; 1:" ::: "cc");'
open("opaque.c", "w").write("#include <stdio.h>\nint main(int c, char **v) { " + "".join("c = c * 3 + %d; %s " % (i, j) for i in range(12)) + 'printf("%d\\n", c); return 0; }\n')
open("opaque-plain.c", "w").write("#include <stdio.h>\nint main(int c, char **v) { " + "".join("c = c * 3 + %d; " % i for i in range(12)) + 'printf("%d\\n", c); return 0; }\n')
P
# 4 (Windows) names turned into numbers while the list of loaded libraries is walked; only the pattern, the result is printed
cat > hash.c <<'C'
#include <stdio.h>
#include <windows.h>
#include <intrin.h>
typedef struct L { struct L *next, *prev; } L;
__attribute__((noinline)) unsigned ror13(const char *s) { unsigned h = 0; while (*s) { h = (h >> 13) | (h << 19); h += (unsigned char)*s++; } return h; }
int main(void) {
#ifdef _WIN64
  char *peb = (char *)__readgsqword(0x60); L *head = (L *)(*(char **)(peb + 0x18) + 0x20);
#else
  char *peb = (char *)__readfsdword(0x30); L *head = (L *)(*(char **)(peb + 0x0c) + 0x14);
#endif
  int n = 0; for (L *p = head->next; p != head; p = p->next) n++;
  printf("%d libraries, %08x\n", n, ror13("ForensicsRE")); return 0; }
C
cat > hash-plain.c <<'C'
#include <stdio.h>
#include <windows.h>
int main(void) { printf("%p\n", (void *)GetModuleHandleA("kernel32.dll")); return 0; }
C
for s in xor flat opaque; do for k in "" -plain; do for o in -O1 -O2; do
  run x86_64-w64-mingw32-gcc $o -s -o $s$k$o-64.exe $s$k.c; run i686-w64-mingw32-gcc $o -s -o $s$k$o-32.exe $s$k.c
  run gcc $o -s -o $s$k$o-elf64 $s$k.c; run gcc -m32 $o -s -o $s$k$o-elf32 $s$k.c; done; done; done
for k in "" -plain; do for o in -O1 -O2; do run x86_64-w64-mingw32-gcc $o -s -o hash$k$o-64.exe hash$k.c; run i686-w64-mingw32-gcc $o -s -o hash$k$o-32.exe hash$k.c; done; done
ls | grep -cE 'exe$|elf'
