#!/bin/bash
# LAB ONLY (Ubuntu VM, re-40): C libraries for 32-bit and 64-bit ARM (Debian) and the 32-bit x86 ones of Ubuntu releases; unpacked, not installed.
#   bash lab/get_libcs_arm.sh NEWFOLDER
set -u
[ $# -eq 1 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name"; exit 2; }
mkdir "$1"; cd "$1"
D=http://deb.debian.org/debian/pool/main/c/cross-toolchain-base
get() { /usr/lib/apt/apt-helper download-file "$1" "$2.deb" > "$2.log" 2>&1 && mkdir "$2" && dpkg-deb -x "$2.deb" "$2" || { echo "FAILED $1"; tail -2 "$2.log"; }; }
for v in 2.31-9cross4 2.36-8cross1 2.41-11cross1 2.43-3cross8; do for a in arm64 armhf; do get "$D/libc6-dev-$a-cross_${v}_all.deb" "$a-$v" & done; done
for v in 2.27-3ubuntu1 2.31-0ubuntu9 2.35-0ubuntu3 2.39-0ubuntu8; do get "http://archive.ubuntu.com/ubuntu/pool/main/g/glibc/libc6-dev-i386_${v}_amd64.deb" "i386-$v" & done
wait; sha256sum *.deb
