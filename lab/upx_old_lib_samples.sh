#!/bin/bash
# LAB ONLY (rx-22). bash lab/upx_old_lib_samples.sh NEWFOLDER UPXVERSIONSFOLDER
# Harmless 32-bit x86 libraries of our own (big.c of lab/upx_versions_samples.sh, a table library), packed by UPX 3.95, 3.96, 4.0.2.
set -uo pipefail
mkdir "$1" || exit 2; cd "$1"; V=$2
cp "$V/s1/big.c" . || exit 3
python3 - > d.c <<'P'
print("#include <stdio.h>")
print("const int table[]={" + ",".join(str((i * 7919) % 10007) for i in range(9000)) + "};")
print("int data_w[4000]={1,2,3};")
print("char bss[50000];")
for i in range(60):
    print(f'int f{i}(int x){{ bss[x%50000]=x; return table[(x+{i})%9000]*data_w[x%4000]+printf("%d",x); }}')
P
gcc -m32 -O2 -fPIC -shared -DSO -o g3.so big.c -lm; gcc -m32 -O3 -fPIC -shared -DSO -o g6.so big.c -lm
gcc -m32 -O2 -fPIC -shared -o g5.so d.c; clang -m32 -O2 -fPIC -shared -Wl,-z,now -o c2.so d.c; gcc -m32 -O1 -fPIC -shared -Wl,-z,norelro -o g7.so d.c
for v in 3.95 3.96 4.0.2; do for m in --nrv2b --nrv2e --lzma --best; do for f in g3 g5 g6 c2 g7; do
  "$V/upx-$v-amd64_linux/upx" -q $m -o "v$v-$m-$f.so" "$f.so" > "v$v-$m-$f.log" 2>&1 || echo "refused $v $m $f"
  "$V/upx-$v-amd64_linux/upx" -q -d -o "v$v-$m-$f.so.d" "v$v-$m-$f.so" >> "upx-d.log" 2>&1 || echo "upx -d failed: v$v-$m-$f.so"
done; done; done
ls v*.so | wc -l
