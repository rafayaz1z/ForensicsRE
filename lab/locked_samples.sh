#!/bin/bash
# LAB ONLY (Ubuntu VM, rx-07): encrypted archives of our own, made with zip, 7z and rar; the password of each stands in front of its name: PASSWORD__name.
#   bash lab/locked_samples.sh NEWFOLDER LIBARCHIVE.tar.gz      (the second: test files of libarchive 3.8.11, BSD licence)
set -u
[ $# -eq 2 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name and the libarchive file"; exit 2; }
tarball=$(realpath "$2"); mkdir "$1"; cd "$1"; mkdir in out
python3 - <<'P'
import random, pathlib
r = random.Random(7); p = pathlib.Path("in"); (p / "sub").mkdir()
(p / "note.txt").write_text("Meet at the old mill. " * 400); (p / "empty.txt").write_text("")
(p / "noise.bin").write_bytes(r.randbytes(70001)); (p / "sub" / "table.csv").write_text("\n".join(f"{i};{i * i}" for i in range(9000)))
(p / "big.txt").write_text(" ".join(r.choice(["falcon", "lamp", "river", "stone", "north"]) for _ in range(120000)))
P
q() { "$@" > /dev/null || echo "FAILED: $*"; }
cd in
for P in falcon "a b" "pässwörd" "a-very-long-password-of-more-than-sixty-letters-1234567890-abcdef"; do n=$(printf %s "$P" | tr ' ' '~')
  q zip -q -r -P "$P" "../out/${n}__zip-old.zip" .; q zip -q -0 -r -P "$P" "../out/${n}__zip-old-stored.zip" .
  for m in ZipCrypto AES128 AES192 AES256; do q 7z a -tzip -p"$P" -mem=$m "../out/${n}__7zzip-$m.zip" .; done
  for c in LZMA BZip2 Deflate64 PPMd xz; do q 7z a -tzip -p"$P" -mem=AES256 -mm=$c "../out/${n}__7zzip-$c.zip" .; done
  for c in LZMA LZMA2 PPMd BZip2 Copy Deflate; do q 7z a -p"$P" -m0=$c "../out/${n}__7z-$c.7z" .; done
  q 7z a -p"$P" -mhe=on "../out/${n}__7z-names.7z" .; q 7z a -p"$P" -ms=off -mhe=on "../out/${n}__7z-notsolid.7z" .
  for s in "" "-s" "-htb" "-m0" "-s -htb" "-v60k"; do t=$(echo $s | tr -d ' '); q rar a -idq -r $s -p"$P" "../out/${n}__rar5$t.rar" .; q rar a -idq -r $s -hp"$P" "../out/${n}__rar5-names$t.rar" .; done
done
cd ..; tar xzf "$tarball" --wildcards '*/test/*.uu' ; for f in $(find libarchive-* -name '*encrypt*.uu' -o -name '*aes*.uu'); do n=$(basename $f .uu); case $n in *rar|*zip|*zipx|*7z) python3 - "$f" "out/LIB__$n" <<'P'
import binascii, sys
body = open(sys.argv[1], "rb").read().splitlines(); start = next(i for i, l in enumerate(body) if l.startswith(b"begin "))
out = b""
for l in body[start + 1:]:
    if l == b"end": break
    if l.strip(): out += binascii.a2b_uu(l)
open(sys.argv[2], "wb").write(out)
P
esac; done; ls out | wc -l
