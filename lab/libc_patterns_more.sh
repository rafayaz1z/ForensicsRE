#!/bin/bash
# LAB ONLY (Ubuntu VM, rx-06): the command that made forensicsre/data/libc_patterns_more.json (musl and Android).
#   bash lab/libc_patterns_more.sh OUT.json LIBS...       LIBS = folders made by lab/get_libcs_more.py
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); out=$1; shift; items=()
declare -A cpu=([32]="32-bit" [64]="64-bit" [arm]="32-bit ARM" [arm6]="32-bit ARM, ARMv6" [arm64]="64-bit ARM")
for d in $(for f; do ls -d "$f"/*; done); do
  n=$(basename "$d"); k=${n##*-}
  case $n in musl-*) v=${n#musl-}; a=${v##*-v}; items+=("musl ${v%%-*} ${cpu[$k]} (Alpine ${a%-*})=$d/libc.a");;
    android-*) v=${n#android-}; items+=("Android ${cpu[$k]} (NDK ${v%%-*})=$d/libc.a,$d/libm.a");; esac
done
printf '%s\n' "${items[@]%%=*}" | wc -l
python3 "$here/make_libc_patterns.py" --strict "$out" "${items[@]}"
