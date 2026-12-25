#!/bin/bash
# LAB ONLY (Ubuntu VM, G3, re-12): signed lab programs with a time stamp, both kinds, from an invented chain.
# Run after lab/make_signed_samples.sh, in its output folder:   bash make_stamp_samples.sh UNSIGNED.exe STAMPER.py NEWFOLDER
set -euo pipefail
IN=$(realpath "$1"); PY=$(realpath "$2")
D="-not_before 20150101000000Z -not_after 20350101000000Z -sha256"
mkdir "$3"; cp ext.cnf leaf.csr leaf.key root.key inter.key inter.csr "$3"; cd "$3"
openssl req -x509 -key root.key -out root.pem $D -subj "/CN=ForensicsRE Lab Root 2015/O=ForensicsRE Lab" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
openssl x509 -req -in inter.csr -CA root.pem -CAkey root.key -set_serial 0x1001 $D -extfile ext.cnf -extensions ca -out inter.pem
openssl x509 -req -in leaf.csr -CA inter.pem -CAkey inter.key -set_serial 0x3003 -not_before 20200101000000Z -not_after 20200102000000Z -sha256 -extfile ext.cnf -extensions leaf -out leaf-expired.pem
cat leaf-expired.pem inter.pem root.pem > chain-expired.pem
printf '[tsa]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\n' > tsa.cnf
openssl req -newkey rsa:2048 -nodes -keyout tsa.key -out tsa.csr -subj "/CN=ForensicsRE Lab Stamper/O=ForensicsRE Lab"
openssl x509 -req -in tsa.csr -CA inter.pem -CAkey inter.key -set_serial 0x4004 -not_before 20190101000000Z -not_after 20300101000000Z -sha256 -extfile tsa.cnf -extensions tsa -out tsa.pem
cat tsa.pem inter.pem root.pem > tsa-chain.pem
# 2020-01-01 12:00:00 UTC: inside the life of the expired signer. 2019-06-01: before it.
osslsigncode sign -certs chain-expired.pem -key leaf.key -h sha256 -TSA-certs tsa-chain.pem -TSA-key tsa.key -TSA-time 1577880000 -in "$IN" -out stamp-rfc3161.exe
osslsigncode sign -certs chain-expired.pem -key leaf.key -h sha256 -TSA-certs tsa-chain.pem -TSA-key tsa.key -TSA-time 1559390400 -in "$IN" -out stamp-early.exe
osslsigncode sign -certs chain-expired.pem -key leaf.key -h sha256 -ac tsa.pem -in "$IN" -out stamp-none.exe
python3 "$PY" stamp-none.exe tsa.pem tsa.key 200101120000Z stamp-counter.exe
python3 "$PY" stamp-none.exe tsa.pem tsa.key 200101120000Z stamp-counter-bare.exe bare
python3 "$PY" stamp-none.exe tsa.pem tsa.key 200101120000Z stamp-other.exe other
python3 "$PY" stamp-none.exe tsa.pem tsa.key 350101120000Z stamp-late.exe
for f in root tsa; do openssl x509 -in $f.pem -noout -fingerprint -sha1 | sed "s/^/$f /"; done > stamp-thumbprints.txt
openssl x509 -in root.pem -outform DER -out stamp-root.der
