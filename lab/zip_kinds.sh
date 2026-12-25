#!/bin/bash
# LAB ONLY (Ubuntu VM): make ZIP archives of kinds the real-file set may lack (encrypted, ZIP64, stored, comment,
# data in front, folders), for lab/oracle_zip.py. Nothing is run.   bash lab/zip_kinds.sh OUT   (OUT must not exist)
set -euo pipefail
OUT=$1; mkdir "$OUT"; cd "$OUT"; mkdir -p src/sub
head -c 200000 /dev/urandom > src/random.bin; seq 1 50000 > src/numbers.txt; echo hi > src/sub/a.txt
printf 'MZ' > src/invoice.pdf.exe
zip -q -r plain.zip src
zip -q -r -0 stored.zip src
zip -q -r -P lab-only-password encrypted.zip src
zip -q -r -fz zip64.zip src
echo "archive comment" | zip -q -z commented.zip src/numbers.txt
cat /bin/true plain.zip > with-prefix.zip && zip -q -A with-prefix.zip
cat /bin/true plain.zip > with-prefix-unadjusted.zip
7z a -tzip -mem=AES256 -plab-only-password aes.zip src > /dev/null
7z a -tzip -mm=BZip2 bzip2.zip src > /dev/null
sha256sum *.zip > zips.sha256
ls -l *.zip
