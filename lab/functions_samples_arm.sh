#!/bin/bash
# LAB ONLY (Ubuntu VM): static ARM programs, and 32-bit x86 programs with the C libraries of Ubuntu releases, with symbol names (the answer key) and stripped twins. Nothing is run.
#   bash lab/functions_samples_arm.sh NEWFOLDER LIBS SOURCES      LIBS = folder of lab/get_libcs_arm.sh; SOURCES = folder of lab/functions_samples.sh (for a.c and b.c)
# installed for this: gcc-aarch64-linux-gnu, gcc-arm-linux-gnueabihf
set -euo pipefail
[ $# -eq 3 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name and the two folders"; exit 2; }
libs=$(cd "$2" && pwd); src=$(cd "$3" && pwd); mkdir "$1"; cd "$1"; mkdir stripped
run() { local log rc=0; log=$("$@" 2>&1) || rc=$?; if [ $rc -ne 0 ]; then echo "FAILED (exit $rc): $*"; printf '%s\n' "$log" | tail -4; fi; }
echo 'int _dl_find_object(void *a, void *b) { return -1; }' > old.c        # a stand-in: the new compiler asks glibc 2.31 and older for it
old() { case $1 in 2.27*|2.31*) echo "old.c -Wl,--allow-multiple-definition -Wl,--start-group -lpthread -lc -lgcc -lgcc_eh -Wl,--end-group";; esac; }
for p in a b; do for o in O0 O2 Os; do
  run aarch64-linux-gnu-gcc -static -$o -o $p-$o-arm64-ubuntu $src/$p.c; run arm-linux-gnueabihf-gcc -static -$o -o $p-$o-armhf-ubuntu $src/$p.c; run arm-linux-gnueabihf-gcc -static -marm -$o -o $p-$o-armhf-marm $src/$p.c
  for v in 2.31-9cross4 2.36-8cross1 2.41-11cross1 2.43-3cross8; do
    run aarch64-linux-gnu-gcc -static -$o -L"$libs/arm64-$v/usr/aarch64-linux-gnu/lib" -B"$libs/arm64-$v/usr/aarch64-linux-gnu/lib/" -o $p-$o-arm64-deb${v%%-*} $src/$p.c $(old $v)
    run arm-linux-gnueabihf-gcc -static -$o -L"$libs/armhf-$v/usr/arm-linux-gnueabihf/lib" -B"$libs/armhf-$v/usr/arm-linux-gnueabihf/lib/" -o $p-$o-armhf-deb${v%%-*} $src/$p.c $(old $v); done
  for v in 2.27-3ubuntu1 2.31-0ubuntu9 2.35-0ubuntu3 2.39-0ubuntu8; do
    run gcc -static -m32 -idirafter /usr/include/x86_64-linux-gnu -$o -L"$libs/i386-$v/usr/lib32" -B"$libs/i386-$v/usr/lib32/" -o $p-$o-i386-ubu${v%%-*} $src/$p.c $(old $v); done; done; done
for f in [ab]-O*; do case $f in *arm64*) s=aarch64-linux-gnu-strip;; *armhf*) s=arm-linux-gnueabihf-strip;; *) s=strip;; esac; $s -o stripped/$f $f; done; ls stripped | wc -l
