#!/bin/bash
# LAB ONLY (Ubuntu VM, rx-27): ZIP files packed with PPMd by 7-Zip at level 9, where its model is CUT OFF (not started again) when the
# memory is full, for lab/oracle_more_archives.py. Small memory and large content, so the cut-off happens often. Nothing is run.
#   bash lab/ppmd_cutoff_samples.sh OUT   (OUT must not exist)
set -euo pipefail
OUT=$1; mkdir "$OUT"; cd "$OUT"; mkdir -p src
head -c 4000000 /usr/bin/python3 > src/program.bin
cat /usr/share/common-licenses/* /usr/lib/python3*/json/*.py /usr/lib/python3*/email/*.py > src/text.txt
head -c 200000 /dev/urandom > src/random.bin
seq 1 300000 > src/numbers.txt
for o in 2 3 4 6 8 12 16; do
  for m in 1 2 4; do
    7z a -tzip -mm=PPMd -mx=9 -mo=$o -mmem=${m}m cut-o$o-m$m.zip src > /dev/null
  done
done
7z a -tzip -mm=PPMd -mx=7 -mmem=1m cut-x7-m1.zip src > /dev/null
7z a -tzip -mm=PPMd -mx=5 -mmem=1m restart-x5-m1.zip src > /dev/null
sha256sum *.zip > zips.sha256
ls *.zip | wc -l
