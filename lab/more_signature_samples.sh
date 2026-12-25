#!/bin/bash
# LAB ONLY (Ubuntu VM, re-36): programs with two signatures, a private test CA with a revoked signer (CRL and OCSP), and APKs signed by apksigner. Nothing is run.
#   bash lab/more_signature_samples.sh UNSIGNED.exe UNSIGNED.apk NEWFOLDER
set -euo pipefail
IN=$(realpath "$1"); APK=$(realpath "$2"); [ ! -e "$3" ]; mkdir "$3"; cd "$3"
cat > e.cnf <<'C'
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
[leaf]
basicConstraints=critical,CA:FALSE
extendedKeyUsage=codeSigning
crlDistributionPoints=URI:http://crl.lab-plant.test/root.crl
authorityInfoAccess=OCSP;URI:http://ocsp.lab-plant.test/
[helper]
basicConstraints=critical,CA:FALSE
extendedKeyUsage=OCSPSigning
[ca_default]
database=index.txt
default_md=sha256
default_crl_days=3650
C
openssl req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.pem -days 3650 -subj "/CN=Lab Root 36" -addext keyUsage=critical,keyCertSign,cRLSign
for n in good:0x21 bad:0x22; do openssl req -newkey rsa:2048 -nodes -keyout ${n%:*}.key -out c.csr -subj "/CN=Lab Signer ${n%:*}"
  openssl x509 -req -in c.csr -CA root.pem -CAkey root.key -set_serial ${n#*:} -days 3000 -extfile e.cnf -extensions leaf -out ${n%:*}.pem; cat ${n%:*}.pem root.pem > ${n%:*}-chain.pem; done
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout helper.key -out c.csr -subj "/CN=Lab OCSP helper"
openssl x509 -req -in c.csr -CA root.pem -CAkey root.key -set_serial 0x23 -days 3000 -extfile e.cnf -extensions helper -out helper.pem
: > index.txt
openssl ca -config e.cnf -name ca_default -valid good.pem -keyfile root.key -cert root.pem
openssl ca -config e.cnf -name ca_default -revoke bad.pem -crl_reason keyCompromise -keyfile root.key -cert root.pem
openssl ca -config e.cnf -name ca_default -gencrl -keyfile root.key -cert root.pem -out root.crl.pem; openssl crl -in root.crl.pem -outform der -out root.crl
for n in good bad; do openssl ocsp -issuer root.pem -cert $n.pem -no_nonce -reqout $n.req
  openssl ocsp -index index.txt -rsigner helper.pem -rkey helper.key -CA root.pem -reqin $n.req -respout $n.ocsp -ndays 3000
  openssl ocsp -index index.txt -rsigner root.pem -rkey root.key -CA root.pem -reqin $n.req -respout $n-direct.ocsp -ndays 3000 -resp_no_certs
  osslsigncode sign -certs $n-chain.pem -key $n.key -h sha1 -ph -in "$IN" -out one-$n.exe; osslsigncode sign -certs $n-chain.pem -key $n.key -h sha256 -ph -nest -in one-$n.exe -out two-$n.exe; done
osslsigncode sign -certs good-chain.pem -key good.key -h sha256 -nest -in two-bad.exe -out three.exe
keytool -genkeypair -keystore rsa.jks -storepass labpass -alias k -keyalg RSA -keysize 2048 -dname "CN=Lab App RSA" -validity 9000; keytool -genkeypair -keystore ec.jks -storepass labpass -alias k -keyalg EC -groupname secp256r1 -dname "CN=Lab App EC" -validity 9000
for k in rsa ec; do for v in "1 0 0 24" "1 1 0 21" "0 1 0 24" "0 1 1 24" "1 1 1 21"; do set -- $v
  apksigner sign --ks $k.jks --ks-pass pass:labpass --min-sdk-version $4 --v1-signing-enabled $([ $1 = 1 ] && echo true || echo false) --v2-signing-enabled $([ $2 = 1 ] && echo true || echo false) --v3-signing-enabled $([ $3 = 1 ] && echo true || echo false) --v4-signing-enabled false --out app-$k-$1$2$3.apk "$APK"; done; done
ls -l *.exe *.apk
