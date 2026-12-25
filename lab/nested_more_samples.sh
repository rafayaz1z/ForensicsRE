#!/bin/bash
# LAB ONLY (G14, rx-31): harmless Windows programs whose resources hold archives other than ZIP (7z, CAB, RAR, tar.gz, xz, bzip2, and
# one archive inside another). Answers: lab/oracle_nested_more.py (7z, layer by layer). Nothing is run.
#   bash nested_more_samples.sh OUTDIR      (OUTDIR must not exist)
set -u
mkdir "$1" && cd "$1" || exit 1
CC=x86_64-w64-mingw32-gcc; RES=x86_64-w64-mingw32-windres
echo 'int main(void){return 3;}' > plain.c
printf '#include <stdio.h>\n#include <windows.h>\nint main(void){HRSRC r=FindResourceA(0,"DATA1",(LPCSTR)10);printf("%%p",(void*)r);return 0;}\n' > outer.c
$CC -s -o inner64.exe plain.c
i686-w64-mingw32-gcc -s -o inner32.exe plain.c
gcc -s -o inner.elf plain.c
echo 'hello' > note.txt
python3 - <<'PY'
import struct, zlib
def chunk(k, d): return struct.pack(">I", len(d)) + k + d + struct.pack(">I", zlib.crc32(k + d))
open("dot.png", "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 4, 4, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(bytes(52))) + chunk(b"IEND", b""))
PY
7z a -bd -y a.7z inner64.exe note.txt > /dev/null
gcab -c b.cab inner32.exe dot.png
rar a -inul c.rar inner.elf note.txt
tar czf d.tar.gz inner64.exe dot.png
cp inner64.exe e.exe && xz -k e.exe
cp inner.elf f.elf && bzip2 -k f.elf
7z a -bd -y g.7z b.cab > /dev/null
build() { out=$1; shift; : > "$out.rc"; n=1; for f in "$@"; do echo "DATA$n 10 \"$f\"" >> "$out.rc"; n=$((n+1)); done
          $RES "$out.rc" -O coff -o "$out.o" && $CC -s -o "$out.exe" outer.c "$out.o" || echo "FAILED $out"; }
build t1 a.7z; build t2 b.cab; build t3 c.rar; build t4 d.tar.gz; build t5 e.exe.xz f.elf.bz2; build t6 g.7z
sha256sum *.exe *.elf *.7z *.cab *.rar *.gz *.xz *.bz2 *.png > answers.txt; ls t?.exe
