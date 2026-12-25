#!/bin/bash
# LAB ONLY (Ubuntu VM): packs the programs of lab/elf_foreign.sh with upx (files are only written and read, never run).
#   bash lab/upx_foreign.sh FOREIGN/files NEWFOLDER      then: python3 lab/oracle_upx_unpack.py NEWFOLDER
set -euo pipefail
[ $# -eq 2 ] && [ ! -e "$2" ] || { echo "REFUSED: give the files folder and one new folder name"; exit 2; }
from=$(cd "$1" && pwd); mkdir "$2"; cd "$2"
for f in "$from"/*-{ls,sort,bash,busybox}; do n=$(basename "$f"); for m in "" --lzma --nrv2b --nrv2e; do
  o=$n$m; if log=$(upx -q $m -o "$o" "$f" 2>&1); then upx -q -d -o "$o.d" "$o" > /dev/null; else echo "NOT PACKED $o: $(echo "$log" | grep -i exception | head -1)"; fi; done; done
ls ./*.d | wc -l
