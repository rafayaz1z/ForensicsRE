#!/bin/bash
# LAB ONLY (Ubuntu VM): the command that made forensicsre/data/libc_patterns.json.
#   bash lab/libc_patterns.sh LIBCS OUT.json LIBS2 ARM.json       LIBCS = folder made by lab/get_libcs.sh, LIBS2 = folder made by lab/get_libcs_arm.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); L=$1; M=$3; a=usr/lib/x86_64-linux-gnu/libc.a; b=usr/lib32/libc.a
python3 "$here/make_libc_patterns.py" "$2" "glibc 2.43 (Ubuntu 26.04)=/$a" "glibc 2.43 32-bit (Ubuntu 26.04)=/$b" \
  "glibc 2.31 (Debian 11)=$L/libc6-dev-2.31-13+deb11u11/$a,$L/libc6-dev-2.31-13+deb11u11/${a%c.a}pthread.a" "glibc 2.31 32-bit (Debian 11)=$L/libc6-dev-i386-2.31-13+deb11u11/$b,$L/libc6-dev-i386-2.31-13+deb11u11/${b%c.a}pthread.a" \
  "glibc 2.36 (Debian 12)=$L/libc6-dev-2.36-9+deb12u14/$a" "glibc 2.36 32-bit (Debian 12)=$L/libc6-dev-i386-2.36-9+deb12u14/$b" \
  "glibc 2.41 (Debian 13)=$L/libc6-dev-2.41-12+deb13u6/$a" "glibc 2.41 32-bit (Debian 13)=$L/libc6-dev-i386-2.41-12+deb13u6/$b" \
  "glibc 2.27 (Ubuntu 18.04)=$L/ubuntu-2.27-3ubuntu1/$a,$L/ubuntu-2.27-3ubuntu1/${a%c.a}pthread.a" "glibc 2.31 (Ubuntu 20.04)=$L/ubuntu-2.31-0ubuntu9/$a,$L/ubuntu-2.31-0ubuntu9/${a%c.a}pthread.a" \
  "glibc 2.35 (Ubuntu 22.04)=$L/ubuntu-2.35-0ubuntu3/$a" "glibc 2.39 (Ubuntu 24.04)=$L/ubuntu-2.39-0ubuntu8/$a" \
  "musl 1.2.5 (Ubuntu 26.04)=$L/musl/usr/lib/x86_64-linux-musl/libc.a" \
  "glibc 2.27 32-bit (Ubuntu 18.04)=$M/i386-2.27-3ubuntu1/$b,$M/i386-2.27-3ubuntu1/${b%c.a}pthread.a" "glibc 2.31 32-bit (Ubuntu 20.04)=$M/i386-2.31-0ubuntu9/$b,$M/i386-2.31-0ubuntu9/${b%c.a}pthread.a" \
  "glibc 2.35 32-bit (Ubuntu 22.04)=$M/i386-2.35-0ubuntu3/$b" "glibc 2.39 32-bit (Ubuntu 24.04)=$M/i386-2.39-0ubuntu8/$b" &
# re-40: ARM, installed in the VM for this: libc6-dev-arm64-cross, libc6-dev-armhf-cross
c=usr/aarch64-linux-gnu/lib/libc.a; d=usr/arm-linux-gnueabihf/lib/libc.a
python3 "$here/make_libc_patterns.py" "$4" "glibc 2.43 64-bit ARM (Ubuntu 26.04)=/$c" "glibc 2.43 32-bit ARM (Ubuntu 26.04)=/$d" \
  "glibc 2.31 64-bit ARM (Debian 11)=$M/arm64-2.31-9cross4/$c,$M/arm64-2.31-9cross4/${c%c.a}pthread.a" "glibc 2.31 32-bit ARM (Debian 11)=$M/armhf-2.31-9cross4/$d,$M/armhf-2.31-9cross4/${d%c.a}pthread.a" \
  "glibc 2.36 64-bit ARM (Debian 12)=$M/arm64-2.36-8cross1/$c" "glibc 2.36 32-bit ARM (Debian 12)=$M/armhf-2.36-8cross1/$d" \
  "glibc 2.41 64-bit ARM (Debian 13)=$M/arm64-2.41-11cross1/$c" "glibc 2.41 32-bit ARM (Debian 13)=$M/armhf-2.41-11cross1/$d" \
  "glibc 2.43 64-bit ARM (Debian unstable)=$M/arm64-2.43-3cross8/$c" "glibc 2.43 32-bit ARM (Debian unstable)=$M/armhf-2.43-3cross8/$d" &
wait
