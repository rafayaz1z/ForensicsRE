#!/bin/bash
# LAB ONLY (Ubuntu VM, reva-final-05): musl and test programs as microMIPS code, both byte orders. Nothing is run.
#   bash lab/musl_micromips.sh NEWFOLDER MUSL-SOURCE TOOLCHAIN...        TOOLCHAIN = mips32(el)--musl--stable-... of Bootlin
set -euo pipefail
[ $# -ge 3 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name, the source folder and the toolchains"; exit 2; }
mkdir "$1"; out=$(cd "$1" && pwd); src=$(cd "$2" && pwd); shift 2; here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$out/twins/stripped" "$out/libs"
eval "$(sed -n '/^cat > a.c/,/^C$/p; /^cat > b.c/,/^C$/p' "$here/functions_samples_tc.sh" | sed "s|^cat > |cat > $out/|")"
for t; do n=$(basename "$t"); e=${n%%--*}; e=${e#mips32}; cc=$(ls "$t"/bin/mips*-linux-musl-gcc | head -1); d=$out/build-$e; mkdir "$d"; cd "$d"
  CC="$cc -mmicromips -mips32r2" CROSS_COMPILE=${cc%gcc} "$src/configure" --target=mips$e-linux-musl --disable-shared --prefix="$out/libs/musl-micromips$e-1.2.5" > configure.txt 2>&1
  make -j3 > make.txt 2>&1 || { tail -5 make.txt; continue; }
  make install > install.txt 2>&1 || tail -3 install.txt
  p=$out/libs/musl-micromips$e-1.2.5
  for f in a b; do for o in O2 Os O1; do
    $cc -mmicromips -mips32r2 -$o -w -fno-builtin -static -nostdlib -o $out/twins/$f-$o-micromips$e-musl $p/lib/crt1.o $p/lib/crti.o $out/$f.c $p/lib/libc.a -lgcc -lgcc_eh $p/lib/crtn.o 2>&1 | grep -v warning | head -3 || true
    ${cc%gcc}strip -o $out/twins/stripped/$f-$o-micromips$e-musl $out/twins/$f-$o-micromips$e-musl; done; done
done
ls "$out/twins/stripped" | wc -l; find "$out/libs" -name libc.a -size +100k
