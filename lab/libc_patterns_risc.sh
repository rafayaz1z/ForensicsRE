#!/bin/bash
# LAB ONLY (Ubuntu VM, reva-final-05): the command that made forensicsre/data/libc_patterns_risc.json (PowerPC, MIPS64 n32, microMIPS, RISC-V).
#   bash lab/libc_patterns_risc.sh OUT.json FOLDERS...       FOLDERS = made by lab/get_toolchains_more.py; microMIPS: a folder musl-micromips-VERSION with libc.a
# RISC-V: its linker makes code shorter, so the whole library is linked into one program first and the patterns are read from that.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); out=$1; shift; items=(); work=$(mktemp -d); ld=""
for d in $(for f; do ls -d "$f"/*--*; done); do g=$(ls "$d"/bin/riscv64-*-gcc 2>&1 | grep -v "No such" | head -1 || true); [ -n "$g" ] && [ -z "$ld" ] && ld=$g; done
for d in $(for f; do ls -d "$f"/*; done); do
  n=$(basename "$d"); lib=$(find -L "$d" -name libc.a | head -1); [ -n "$lib" ] || continue
  cpu=${n%%--*}; kind=${n#*--}; v=${kind##*stable-}; kind=${kind%%--*}; at=$(dirname "$lib")
  case $kind in glibc) kind="GNU C library";; uclibc) kind=uClibc-ng;; esac
  files=$lib; for x in m pthread; do [ -s "$at/lib$x.a" ] && [ "$(stat -c %s "$at/lib$x.a")" -gt 3000 ] && files=$files,$at/lib$x.a; done
  case $n in
    musl-micromips*) e="big-endian"; case $n in *micromipsel*) e="little-endian";; esac; items+=("musl microMIPS ($e, own build, ${n##*-})=$lib");;
    riscv*) o=$work/$n.elf; w=${cpu#riscv}; w=${w%%-*}
      sh -c "$ld -march=rv${w}gc -mabi=$([ $w = 64 ] && echo lp64d || echo ilp32d) -nostdlib -nostartfiles -static -o $o -Wl,--whole-archive ${files//,/ } -Wl,-z,muldefs -Wl,--unresolved-symbols=ignore-all -Wl,--no-gc-sections -Wl,--defsym=_DYNAMIC=0 -Wl,--defsym=_start=0 -Wl,--defsym=main=0" 2>&1 | grep -v "warning" | head -3 || true
      [ -s "$o" ] && items+=("$kind $cpu (Bootlin $v)=$o") || echo "NOT LINKED: $n";;
    *) items+=("$kind $cpu (Bootlin $v)=$files");;
  esac
done
printf '%s\n' "${items[@]%%=*}"
python3 "$here/make_libc_patterns.py" --strict "$out" "${items[@]}"
