#!/bin/bash
# LAB ONLY (G14, re-08): harmless Windows programs with other harmless files in their resources. Answers: lab/oracle_nested.py (7z).
#   bash nested_samples.sh OUTDIR
set -u
mkdir -p "$1" && cd "$1" || exit 1
CC=x86_64-w64-mingw32-gcc; RES=x86_64-w64-mingw32-windres
echo 'int main(void){return 3;}' > plain.c
printf '#include <stdio.h>\n#include <windows.h>\nint main(void){HRSRC r=FindResourceA(0,"DATA1",(LPCSTR)10);printf("%%p",(void*)r);return 0;}\n' > outer.c
$CC -s -o inner64.exe plain.c
i686-w64-mingw32-gcc -s -o inner32.exe plain.c
gcc -s -o inner.elf plain.c
echo 'hello' > note.txt
zip -q store.zip -0 inner64.exe note.txt
zip -q pack.zip inner32.exe inner.elf note.txt
zip -q outer.zip pack.zip note.txt
python3 - <<'PY'
import struct, zlib
def chunk(k, d): return struct.pack(">I", len(d)) + k + d + struct.pack(">I", zlib.crc32(k + d))
open("dot.png", "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 4, 4, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(bytes(52))) + chunk(b"IEND", b""))
PY
build() { out=$1; shift; : > "$out.rc"; n=1; for f in "$@"; do echo "DATA$n 10 \"$f\"" >> "$out.rc"; n=$((n+1)); done
          $RES "$out.rc" -O coff -o "$out.o" && $CC -s -o "$out.exe" outer.c "$out.o" || echo "FAILED $out"; }
build s1 inner64.exe; build s2 inner32.exe inner.elf; build s3 store.zip; build s4 pack.zip dot.png; build s5 outer.zip
build s6 s1.exe; build s7 s4.exe note.txt; build s8 dot.png note.txt
sha256sum *.exe *.elf *.zip *.png note.txt > answers.txt; ls
