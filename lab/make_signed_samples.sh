#!/bin/bash
# LAB ONLY (Ubuntu VM): make a test certificate chain (root -> intermediate -> signer, all invented, "ForensicsRE Lab")
# with openssl and sign a small hand-built PE (never run) with osslsigncode, for tests/data/signed.
#   bash lab/make_signed_samples.sh unsigned.exe OUT     (OUT must not exist)
set -euo pipefail
IN=$(realpath "$1"); OUT=$2; mkdir "$OUT"; cd "$OUT"
cat > ext.cnf <<'C'
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
[leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=codeSigning
crlDistributionPoints=URI:http://crl.lab-plant.test/inter.crl
C
openssl req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.pem -days 3650 -subj "/CN=ForensicsRE Lab Root/O=ForensicsRE Lab" -sha256 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
openssl req -newkey rsa:2048 -nodes -keyout inter.key -out inter.csr -subj "/CN=ForensicsRE Lab Intermediate/O=ForensicsRE Lab" 2>/dev/null
openssl x509 -req -in inter.csr -CA root.pem -CAkey root.key -set_serial 0x1001 -days 1825 -sha256 -extfile ext.cnf -extensions ca -out inter.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=ForensicsRE Lab Signer/O=ForensicsRE Lab" 2>/dev/null
openssl x509 -req -in leaf.csr -CA inter.pem -CAkey inter.key -set_serial 0x2002 -days 730 -sha256 -extfile ext.cnf -extensions leaf -out leaf.pem 2>/dev/null
# An expired signer: valid for one day, starting 2020-01-01.
openssl x509 -req -in leaf.csr -CA inter.pem -CAkey inter.key -set_serial 0x3003 -not_before 20200101000000Z -not_after 20200102000000Z -sha256 -extfile ext.cnf -extensions leaf -out leaf-expired.pem 2>/dev/null
cat leaf.pem inter.pem root.pem > chain.pem
cat leaf-expired.pem inter.pem root.pem > chain-expired.pem
osslsigncode sign -certs chain.pem -key leaf.key -h sha256 -n "ForensicsRE lab sample" -in "$IN" -out signed-chain.exe >/dev/null
osslsigncode sign -certs chain-expired.pem -key leaf.key -h sha256 -in "$IN" -out signed-expired.exe >/dev/null
osslsigncode sign -certs leaf.pem -key leaf.key -h sha256 -in "$IN" -out signed-leaf-only.exe >/dev/null
for f in root inter leaf leaf-expired; do openssl x509 -in $f.pem -noout -fingerprint -sha1 | sed "s/^/$f /"; done > thumbprints.txt
sha256sum *.exe *.pem > files.sha256
osslsigncode verify -CAfile root.pem -in signed-chain.exe 2>&1 | grep -E "Signature verification|Number of verified" || true
ls -l *.exe
