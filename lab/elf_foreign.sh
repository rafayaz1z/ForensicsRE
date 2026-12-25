#!/bin/bash
# LAB ONLY (Ubuntu VM): real Linux programs for other processors from Debian packages (unpacked, not installed, never run),
# then our ELF reader against readelf on each of them (gap G1).
#   bash lab/elf_foreign.sh NEWFOLDER
set -euo pipefail
[ $# -eq 1 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name"; exit 2; }
here=$(cd "$(dirname "$0")/.." && pwd); mkdir "$1"; cd "$1"
python3 - <<'P'
import re, urllib.request, concurrent.futures as f
def get(u): return urllib.request.urlopen(u, timeout=60).read()
D, A = "http://deb.debian.org/debian/pool/main/", "http://archive.debian.org/debian/pool/main/"
W = [(D, a) for a in ("armel", "armhf", "arm64", "mipsel", "mips64el", "ppc64el", "s390x", "riscv64")] + [(A, "mips")]
P = [("c/coreutils/", "coreutils"), ("b/bash/", "bash"), ("g/glibc/", "libc6"), ("b/busybox/", "busybox-static"), ("f/file/", "libmagic1(?:t64)?")]
pages = {(base, d): get(base + d).decode() for base in (D, A) for d, _ in P}
todo = []
for base, arch in W:
    for d, name in P:
        hits = sorted(set(re.findall(rf'href="({name}_[^"]+_{arch}\.deb)"', pages[base, d])))
        print(arch, name, hits[-1] if hits else "NOT THERE")
        todo += [(base + d + hits[-1], f"{arch}-{name[:8]}.deb")] if hits else []
def one(t): open(t[1], "wb").write(get(t[0]))
with f.ThreadPoolExecutor(6) as ex: list(ex.map(one, todo))
P
mkdir files
for d in *.deb; do n=${d%.deb}; mkdir "$n"; dpkg-deb -x "$d" "$n"; a=${n%%-*}
  for f in $(find "$n" -type f \( -name ls -o -name sort -o -name bash -o -name busybox -o -name 'libc.so.6' -o -name 'libc-2*.so' -o -name 'ld*.so*' -o -name 'libmagic.so.1*' -o -name 'libm.so.6' -o -name 'libm-2*.so' \)); do
    [ "$(head -c4 "$f" | tail -c3)" = ELF ] && cp "$f" "files/$a-$(basename "$f")"; done; done
ls files | wc -l
cd "$here"; python3 lab/oracle_elf_check.py "$OLDPWD"/files/* > "$OLDPWD/oracle.txt" 2>&1 || echo "oracle exit $?"
tail -2 "$OLDPWD/oracle.txt"; grep -c '' "$OLDPWD/oracle.txt"
