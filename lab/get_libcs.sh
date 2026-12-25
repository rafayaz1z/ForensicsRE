#!/bin/bash
# LAB ONLY (Ubuntu VM): fetches C library development packages from Debian and Ubuntu and unpacks them (not installed).
#   bash lab/get_libcs.sh NEWFOLDER
set -euo pipefail
[ $# -eq 1 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name"; exit 2; }
mkdir "$1"; cd "$1"
D=http://deb.debian.org/debian/pool/main/g/glibc
for v in 2.31-13+deb11u11 2.36-9+deb12u14 2.41-12+deb13u6 2.43-10; do for p in libc6-dev libc6-dev-i386; do
  python3 -c "import sys,urllib.request as u; open(sys.argv[2],'wb').write(u.urlopen(sys.argv[1],timeout=90).read())" "$D/${p}_${v}_amd64.deb" "$p-$v.deb"
  mkdir "$p-$v"; dpkg-deb -x "$p-$v.deb" "$p-$v"; done; done
apt-get download -q musl-dev; mkdir musl; dpkg-deb -x musl-dev*.deb musl
# re-24: releases of Ubuntu (64-bit)
for v in 2.27-3ubuntu1 2.31-0ubuntu9 2.35-0ubuntu3 2.39-0ubuntu8; do
  /usr/lib/apt/apt-helper download-file "http://archive.ubuntu.com/ubuntu/pool/main/g/glibc/libc6-dev_${v}_amd64.deb" "ubuntu-$v.deb"
  mkdir "ubuntu-$v"; dpkg-deb -x "ubuntu-$v.deb" "ubuntu-$v"; done
find . -name libc.a | xargs ls -la
