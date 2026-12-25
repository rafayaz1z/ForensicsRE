#!/bin/bash
# LAB ONLY (Ubuntu VM): packs copies of real, ordinary programs with upx and keeps "upx -d" as the answer key.
#   bash lab/upx_unpack_real.sh NEWFOLDER FILE...
# Files upx refuses are named. Nothing is run; the originals are only read.
set -euo pipefail
[ $# -ge 2 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name and the files"; exit 2; }
out=$1; shift; mkdir "$out"; ok=0; not=0
one() {
  local f=$1 m=$2 n; n=$out/upx$m-$(echo "${f#/}" | tr / _)
  if log=$(upx -q --force "$m" -o "$n" "$f" 2>&1); then
    if log=$(upx -q -d -o "$n.d" "$n" 2>&1); then echo ok; else echo "FAILED upx -d $n: $(tail -1 <<<"$log")"; fi
  else echo "refused $f $m: $(grep -m1 -i exception <<<"$log" || tail -1 <<<"$log")"; fi; }
export -f one; export out
for f in "$@"; do for m in --nrv2b --nrv2e --lzma -3; do printf '%s\0%s\0' "$f" "$m"; done; done \
  | xargs -0 -n2 -P4 bash -c 'one "$0" "$1"' | sort | uniq -c | sort -rn
