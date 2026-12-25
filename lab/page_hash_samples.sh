#!/bin/bash
# LAB ONLY (Ubuntu VM, re-32): programs signed by osslsigncode with page hashes (-ph), and copies with one changed byte. Nothing is run.
#   bash lab/page_hash_samples.sh KEYS NEWFOLDER      KEYS = folder made by lab/make_signed_samples.sh
set -euo pipefail
K=$(realpath "$1"); [ ! -e "$2" ]; mkdir "$2"; cd "$2"
printf 'int f(int*v,int n){int s=0;while(n--)s+=v[n]*n;return s;}\nint main(void){static int big[3000]={1,2,3};return f(big,3000)&1;}\n' > p.c
for b in x86_64 i686; do for o in O0 O2 s; do $b-w64-mingw32-gcc -$o -o u-$b-$o.exe p.c || echo "FAILED $b $o"; done; done
x86_64-w64-mingw32-gcc -O2 -s -Wl,--section-alignment,8192 -o u-x86_64-align8k.exe p.c
for f in u-*.exe; do for h in sha1 sha256; do n=${f#u-}; n=${n%.exe}-$h
  osslsigncode sign -certs "$K/chain.pem" -key "$K/leaf.key" -h $h -ph -in "$f" -out "p-$n.exe" > /dev/null
  for at in 100 1500 9000; do python3 - "p-$n.exe" "c-$n-$at.exe" $at <<'P'
import sys
d=bytearray(open(sys.argv[1],"rb").read()); d[int(sys.argv[3])]^=1; open(sys.argv[2],"wb").write(d)
P
  done; done; done
for f in p-*.exe c-*.exe; do echo "$f $(osslsigncode verify -CAfile "$K/root.pem" -in "$f" 2>&1 | grep -i "page hash" | tr -s ' ' | tr '\n' '|')"; done > answers.txt
wc -l answers.txt
