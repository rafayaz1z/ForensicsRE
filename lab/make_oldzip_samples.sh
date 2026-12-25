#!/bin/bash
# LAB ONLY (re-34): ZIP files with the methods of 1989 to 1993, made with hwzip 2.4 (Hans Wennborg, public domain, https://www.hanshq.net/zip.html) inside the Ubuntu VM.
# bash make_oldzip_samples.sh HWZIP_SOURCE_FOLDER OUT_FOLDER
set -eu
src=$1; out=$2; mkdir -p "$out/src" "$out/build"
cp "$src"/*.c "$src"/*.h "$out/build/"
cd "$out/build"
gcc generate_tables.c -o gen && ./gen > tables.c
gcc -O2 -DNDEBUG -o hwzip crc32.c deflate.c huffman.c hwzip.c implode.c lz77.c reduce.c shrink.c tables.c zip.c
cd "$out/src"
cp "$src/hamlet.txt" . ; head -c 150000 /bin/ls > ls.bin; head -c 70000 /dev/zero > zero.bin; head -c 40000 /dev/urandom > noise.bin; printf x > one.txt
seq 1 40000 > numbers.txt; printf 'a\x90b\x90\x90c' > dle.bin
for m in shrink reduce implode; do ../build/hwzip create -m $m "../$m.zip" * > /dev/null; done
for m in shrink reduce implode; do ../build/hwzip create -m $m "../$m-text.zip" hamlet.txt numbers.txt dle.bin > /dev/null; done
cd ..; for f in *.zip; do 7z l -slt "$f" | grep -E '^Method' | sort | uniq -c | sed "s/^/$f /"; done
