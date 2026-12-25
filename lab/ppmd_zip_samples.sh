#!/bin/bash
# LAB ONLY (Ubuntu VM, rx-20): ZIP files packed with PPMd (method 98) by 7-Zip, for lab/oracle_more_archives.py.
# Several orders, memory sizes and kinds of content. Nothing is run.   bash lab/ppmd_zip_samples.sh OUT   (OUT must not exist)
set -euo pipefail
OUT=$1; mkdir "$OUT"; cd "$OUT"; mkdir -p src/sub
cat /usr/share/common-licenses/* > src/licenses.txt
cat /usr/lib/python3*/json/*.py /usr/lib/python3*/email/*.py > src/code.py
head -c 300000 /usr/bin/python3 > src/program.bin
head -c 100000 /dev/urandom > src/random.bin
head -c 50000 /dev/zero > src/zeros.bin
seq 1 40000 > src/numbers.txt
printf 'x' > src/one.txt; : > src/empty.txt
for i in $(seq 1 30); do echo "line $i: $(head -c 40 /dev/urandom | base64)"; done > src/sub/mixed.txt
for o in 2 3 4 6 8 10 12 16; do
  for m in 1 4 16 64; do
    7z a -tzip -mm=PPMd -mo=$o -mmem=${m}m ppmd-o$o-m$m.zip src > /dev/null
  done
done
7z a -tzip -mm=PPMd -mx=9 ppmd-x9.zip src > /dev/null
7z a -tzip -mm=PPMd ppmd-default.zip src > /dev/null
head -c 4000000 /usr/bin/python3 > big.bin
7z a -tzip -mm=PPMd -mo=6 -mmem=1m ppmd-big-small-memory.zip big.bin > /dev/null
7z a -tzip -mm=PPMd -mo=12 -mmem=1m ppmd-big-o12-small-memory.zip big.bin > /dev/null
sha256sum *.zip > zips.sha256
ls *.zip | wc -l
