#!/bin/bash
# LAB ONLY (Ubuntu VM): compile small harmless programs (mingw PE 32/64, gcc ELF 64/32) and pack them with upx at
# several methods, for lab/oracle_upx.py. Nothing is run.
#   bash lab/upx_samples.sh lab/out/NAME     (a new folder directly below lab/out; every other place is refused)
# Every failed command is printed with its output, and the script stops there.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
refuse() { echo "REFUSED: $1. Use: bash lab/upx_samples.sh lab/out/NAME (a new folder)"; exit 2; }
[ $# -eq 1 ] && [ -n "$1" ] || refuse "exactly one output folder is needed"
[ -d "$here/out" ] || refuse "$here/out does not exist"
name=$(basename -- "$1")
case "$name" in .|..|/) refuse "'$1' is not a new folder name" ;; esac
[ -d "$(dirname -- "$1")" ] || refuse "the folder above '$1' does not exist"
[ "$(cd "$(dirname -- "$1")" && pwd -P)" = "$(cd "$here/out" && pwd -P)" ] || refuse "'$1' is not directly below lab/out"
OUT=$here/out/$name
[ ! -e "$OUT" ] && [ ! -L "$OUT" ] || refuse "$OUT exists already"

run() {   # run COMMAND...: quiet when it works; when it fails, print the command, its output and stop
    local log rc=0
    log=$("$@" 2>&1) || rc=$?
    if [ $rc -ne 0 ]; then echo "FAILED (exit $rc): $*"; printf '%s\n' "$log"; exit $rc; fi
}

mkdir "$OUT"; cd "$OUT"
cat > p.c <<'C'
#include <stdio.h>
#include <string.h>
static const char table[] = "ForensicsRE UPX sample: this text only makes the program large enough to compress.";
int main(int argc, char **argv) { char b[256]; strcpy(b, table); for (int i = 0; i < argc; i++) printf("%s %s\n", b, argv[i]); return 0; }
C
run x86_64-w64-mingw32-gcc -O1 -o pe64.exe p.c
run i686-w64-mingw32-gcc -O1 -o pe32.exe p.c
run gcc -O1 -static -o elf64 p.c
run gcc -O1 -m32 -static -o elf32 p.c
for f in pe64.exe pe32.exe elf64 elf32; do
  for m in "--nrv2b" "--nrv2d" "--nrv2e" "--lzma"; do
    run upx -q "$m" -o "upx${m}-$f" "$f"
  done
done
run upx -q --best -o upx-best-pe64.exe pe64.exe
sha256sum -- * > files.sha256
list=$(upx -l upx-* 2>&1) || { echo "FAILED: upx -l"; printf '%s\n' "$list"; exit 1; }
printf '%s\n' "$list" | tail -25
