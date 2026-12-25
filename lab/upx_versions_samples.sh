#!/bin/bash
# bash mk.sh NEWFOLDER : harmless programs packed with each UPX version
set -uo pipefail
mkdir "$1" || exit 2; cd "$1"
bash ~/src-rx02/lab/upx_unpack_samples.sh base > base.txt 2>&1; tail -1 base.txt
S=base; cat > big.c <<'C'
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>
#define F(n) double f##n(double x){ char b[64]; snprintf(b,64,"value %d %f",n,x); if(strlen(b)>n%20) x+=sin(x*n)+atof(b); else x-=cos(x); return x*n+strlen(b);}
#define G(n) F(n##0) F(n##1) F(n##2) F(n##3) F(n##4) F(n##5) F(n##6) F(n##7) F(n##8) F(n##9)
G(1) G(2) G(3) G(4) G(5) G(6) G(7) G(8) G(9)
#define C(n) s+=f##n##0(s)+f##n##3(s)+f##n##9(s);
double all(double s){ C(1) C(2) C(3) C(4) C(5) C(6) C(7) C(8) C(9) return s; }
#ifndef SO
int main(int c,char**v){ printf("%f\n",all(c)); return 0; }
#else
__attribute__((constructor)) static void up(void){ if(getenv("LABX")) puts("x"); }
#endif
C
gcc -O1 -fPIC -shared -DSO -o so64.so big.c -lm; gcc -m32 -O1 -fPIC -shared -DSO -o so32.so big.c -lm; aarch64-linux-gnu-gcc -O1 -fPIC -shared -DSO -o soa64.so big.c -lm; arm-linux-gnueabihf-gcc -O1 -fPIC -shared -DSO -o soarm.so big.c -lm
aarch64-linux-gnu-gcc -O1 -static -o ea64 big.c -lm; arm-linux-gnueabihf-gcc -O1 -static -o earm big.c -lm
cp /usr/lib/x86_64-linux-gnu/libcrypto.so.3 socry.so
for f in con64.exe con32.exe gui64.exe gui32.exe lib64.dll lib32.dll ovl64.exe elf64 elf32 pie64 spie64; do cp $S/$f .; done
one() { u=$1 f=$2 m=$3; n=v${u#*upx-}; n=${n%-amd64*}$m-$f
  if o=$($u/upx -q $m -o $n $f 2>&1); then if d=$($u/upx -q -d -o $n.d $n 2>&1); then echo "$n ok"; else echo "$n UNPACK-FAILED $(echo "$d" | grep -i "upx:" | tail -1)"; fi; else echo "$n refused: $(echo "$o" | grep -i "upx:" | tail -1 | cut -c1-90)"; fi; }
export -f one
for u in ~/upxv/upx-*-amd64_linux; do for f in so64.so so32.so soa64.so soarm.so socry.so ea64 earm con64.exe con32.exe gui64.exe gui32.exe lib64.dll lib32.dll ovl64.exe elf64 elf32 pie64 spie64; do for m in --nrv2b --nrv2e --lzma --best; do [ $f = socry.so ] && [ $m = --lzma ] && continue; echo $u $f $m; done; done; done | xargs -P 4 -L 1 bash -c 'one $0 $1 $2' > log.txt
grep -c " ok" log.txt; grep -v " ok" log.txt | sed 's/--[a-z0-9]*-/ /' | sort | uniq -c | cut -c1-150
