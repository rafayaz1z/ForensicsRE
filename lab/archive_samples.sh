#!/bin/bash
# LAB ONLY (G8, re-09): archives of harmless files in many packing methods.   bash archive_samples.sh OUTDIR
set -u
mkdir -p "$1/in/sub dir" && cd "$1" || exit 1
cp /usr/bin/ls /usr/bin/sort in/; cp /etc/passwd "in/sub dir/текст.txt"; : > in/empty.txt; mkdir -p in/emptydir
echo 'int main(void){return 3;}' > p.c; x86_64-w64-mingw32-gcc -s -o in/small.exe p.c; i686-w64-mingw32-gcc -s -o in/small32.exe p.c
head -c 300000 /dev/urandom > in/random.bin; cat /usr/lib/x86_64-linux-gnu/libc.so.6 > in/libc.so
seven() { out=$1; shift; 7z a -bd "$@" "a-$out.7z" ./in/* > "log-$out.txt" || echo "FAILED 7z $out: $(tail -3 "log-$out.txt")"; }
seven default; seven lzma -m0=lzma; seven lzma2 -m0=lzma2; seven copy -mx=0; seven bzip2 -m0=bzip2; seven deflate -m0=deflate
seven bcj -m0=bcj -m1=lzma; seven bcj2 -m0=bcj2 -m1=lzma -m2=lzma -m3=lzma -mb0:1 -mb0s1:2 -mb0s2:3; seven delta -m0=delta:4 -m1=lzma2
seven notsolid -ms=off; seven plainhead -mhc=off; seven ppmd -m0=ppmd; seven arm -m0=arm -m1=lzma2; seven arm64 -m0=arm64 -m1=lzma2
seven aes -pgeheim; seven aeshead -pgeheim -mhe=on; seven deflate64 -m0=deflate64; seven max -mx=9
for v in 5; do      # RAR 7 no longer writes version 4: see make_rar4.py
  V=""; [ $v = 4 ] && V="-ma4"
  for k in "store -m0" "normal -m3" "best -m5" "solid -s" "pass -pgeheim" "hpass -hpgeheim" "rr -rr5"; do
    set -- $k; n=$1; shift
    rar a -idq -r $V "$@" "a-rar$v-$n.rar" in > "log-rar$v-$n.txt" 2>&1 || echo "FAILED rar$v $n: $(head -3 "log-rar$v-$n.txt")"
  done
done
tar -cf a-t.tar in; tar -czf a-t.tar.gz in; tar -cJf a-t.tar.xz in; tar -cjf a-t.tar.bz2 in; ls -1 a-*
