#!/bin/bash
# LAB ONLY (Ubuntu VM, reva-final-04, G3): a private test CA with full lists, lists of changes (delta), lists for a part of the certificates, and a program signed with a time stamp.
#   bash lab/revocation_more_samples.sh UNSIGNED.exe NEWFOLDER
# The answer key is OpenSSL itself: verify -crl_check -extended_crl -use_deltas  (answers.txt)
set -euo pipefail
IN=$(realpath "$1"); [ ! -e "$2" ]; mkdir "$2"; cd "$2"
cat > e.cnf <<'C'
[leaf]
basicConstraints=critical,CA:FALSE
extendedKeyUsage=codeSigning
crlDistributionPoints=URI:http://crl.lab-plant.test/part1.crl
freshestCRL=URI:http://crl.lab-plant.test/delta.crl
[tsa]
basicConstraints=critical,CA:FALSE
extendedKeyUsage=critical,timeStamping
crlDistributionPoints=URI:http://crl.lab-plant.test/part1.crl
[full]
2.5.29.20=ASN1:INTEGER:5
[later]
2.5.29.20=ASN1:INTEGER:7
[delta]
2.5.29.20=ASN1:INTEGER:6
2.5.29.27=critical,ASN1:INTEGER:5
[far]
2.5.29.20=ASN1:INTEGER:9
2.5.29.27=critical,ASN1:INTEGER:8
[user]
2.5.29.20=ASN1:INTEGER:5
issuingDistributionPoint=critical,@u
[u]
onlyuser=TRUE
[onlyca]
2.5.29.20=ASN1:INTEGER:5
issuingDistributionPoint=critical,@c
[c]
onlyCA=TRUE
[part1]
2.5.29.20=ASN1:INTEGER:5
issuingDistributionPoint=critical,@p1
[p1]
fullname=URI:http://crl.lab-plant.test/part1.crl
[part2]
2.5.29.20=ASN1:INTEGER:5
issuingDistributionPoint=critical,@p2
[p2]
fullname=URI:http://crl.lab-plant.test/part2.crl
[reasons]
2.5.29.20=ASN1:INTEGER:5
issuingDistributionPoint=critical,@r
[r]
onlysomereasons=keyCompromise,CACompromise
C
openssl req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.pem -not_before 20200101000000Z -not_after 20400101000000Z -subj "/CN=Lab Root 04" -addext keyUsage=critical,keyCertSign,cRLSign
n=33
for who in good hold bad later tsa; do openssl req -newkey rsa:2048 -nodes -keyout $who.key -out c.csr -subj "/CN=Lab $who"
  openssl x509 -req -in c.csr -CA root.pem -CAkey root.key -set_serial $n -not_before 20200101000000Z -not_after 20390101000000Z -extfile e.cnf -extensions $([ $who = tsa ] && echo tsa || echo leaf) -out $who.pem; cat $who.pem root.pem > $who-chain.pem; n=$((n+1)); done
# the index of "openssl ca": R, end, time and reason of revocation, number, file, subject.  33 good, 34 hold, 35 bad, 36 later (only on the list of changes), 37 tsa
row() { printf 'R\t390101000000Z\t%s,%s\t%s\tunknown\t/CN=Lab %s\n' "$1" "$2" "$3" "$4"; }
crl() { openssl ca -config <(printf '[ca]\ndefault_ca=x\n[x]\ndatabase=%s\ndefault_md=sha256\ndefault_crl_days=3650\nunique_subject=no\n' "$1"; cat e.cnf) -gencrl -crlexts $2 -keyfile root.key -cert root.pem -out $3.pem 2>&1 | grep -iv "using config" || true; openssl crl -in $3.pem -outform der -out $3.crl; }
{ row 230101000000Z certificateHold 22 hold; row 230601000000Z keyCompromise 23 bad; } > full.txt
{ row 240101000000Z removeFromCRL 22 hold; row 240601000000Z superseded 24 later; } > delta.txt
for f in full delta; do : > $f.txt.attr; done
crl full.txt full full; crl full.txt later full7; crl delta.txt delta delta; crl delta.txt far far
for p in user onlyca part1 part2 reasons; do crl full.txt $p $p; done
for who in good hold bad later; do for lists in full "full delta" "full far" delta user onlyca part1 part2 reasons; do
  cat $(for l in $lists; do echo $l.pem; done) > lists.pem
  echo "$who | $lists | $(openssl verify -CAfile root.pem -CRLfile lists.pem -crl_check -extended_crl -use_deltas $who.pem 2>&1 | grep -oE 'certificate revoked|unable to get certificate CRL|Different CRL scope|: OK$|unhandled critical[a-z ]*|CRL [a-z ]*' | sort -u | tr '\n' ',')"; done; done > answers.txt
# signed 2022-01-01 (before) and 2025-01-01 (after 2023-06-01, when "bad" was taken back)
for t in before:1640995200 after:1735689600; do osslsigncode sign -certs bad-chain.pem -key bad.key -h sha256 -TSA-certs tsa-chain.pem -TSA-key tsa.key -TSA-time ${t#*:} -in "$IN" -out bad-${t%:*}.exe; done
osslsigncode sign -certs good-chain.pem -key good.key -h sha256 -in "$IN" -out one.exe
osslsigncode sign -certs hold-chain.pem -key hold.key -h sha256 -TSA-certs tsa-chain.pem -TSA-key tsa.key -TSA-time 1735689600 -nest -in one.exe -out two.exe
# a further signature whose value was changed: one bit in the last 200 bytes before the time stamp would do; here the signer's value is searched by its key
python3 - <<'P'
import re, subprocess
data = bytearray(open("two.exe", "rb").read())
inner = data.rfind(bytes.fromhex("06092a864886f70d0101010500048201"))          # rsaEncryption, then OCTET STRING of 256 bytes: the last one
first = data.find(bytes.fromhex("06092a864886f70d0101010500048201"))
print("signature values at", first, inner)
P
cat answers.txt
