#!/bin/bash
# LAB ONLY (Ubuntu VM): build ELF files of kinds the readelf check never saw (gap G1) into OUT, then compare our ELF
# reader with readelf on them (lab/oracle_elf_check.py). The files are only built and read, never run.
#   bash lab/elf_kinds.sh OUT          (OUT must not exist yet)
set -euo pipefail
OUT=$1; SRC=$(cd "$(dirname "$0")/.." && pwd)
mkdir "$OUT"; cd "$OUT"
cat > hello.c <<'C'
#include <stdio.h>
int add(int a, int b) { return a + b; }
int main(void) { printf("hello %d\n", add(2, 3)); return 0; }
C
gcc -O1 -o dyn64-unstripped hello.c
gcc -O1 -m32 -o dyn32-unstripped hello.c
gcc -O1 -static -o static64-unstripped hello.c
gcc -O1 -m32 -static -o static32-unstripped hello.c
cp static64-unstripped static64-stripped && strip static64-stripped
gcc -O1 -no-pie -o nopie64 hello.c
gcc -O1 -c -o object64.o hello.c
gcc -O1 -m32 -c -o object32.o hello.c
gcc -O1 -shared -fPIC -o libhello64.so hello.c
cat > a64.s <<'S'
    .global _start
    .text
_start:
    mov x0, #0
    mov x8, #93
    svc #0
    .data
msg: .ascii "aarch64 sample\n"
S
aarch64-linux-gnu-as -o a64.o a64.s && aarch64-linux-gnu-ld -o aarch64-static a64.o
cat > mips.s <<'S'
    .global __start
    .text
__start:
    li $v0, 4001
    li $a0, 0
    syscall
    .data
msg: .ascii "mips big-endian sample\n"
S
mips-linux-gnu-as -o mips.o mips.s && mips-linux-gnu-ld -o mips-be-static mips.o
ls -l
sha256sum * > files.sha256
FILES=$(ls | grep -v '\.c$\|\.s$\|files.sha256')
cd "$SRC" && python3 lab/oracle_elf_check.py $(for f in $FILES; do echo "$OUT/$f"; done) > "$OUT/oracle.txt" 2>&1 || true
tail -3 "$OUT/oracle.txt"
