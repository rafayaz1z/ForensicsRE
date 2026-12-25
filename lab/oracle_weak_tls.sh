#!/bin/bash
# LAB ONLY (vx-19): answer key for weaktls.py, the way the lists' own headers say: openssl ... -noout -modulus | sha1sum, and
# sed '/^[^0-9a-f]/d' KEY | md5sum, then the last 20 hex digits looked up with grep in Debian's list. Files: the examples of the
# packages, the weak keys turned into other forms (PKCS #8, public key, a certificate made from the weak key), and new keys.
#   bash oracle_weak_tls.sh X OUT      (X: dpkg -x of openssl-blacklist(-extra) 0.5-3 and openvpn-blacklist 0.5; OUT must not exist)
set -u
X=$(cd "$1" && pwd); mkdir "$2" && cd "$2" || exit 1
E=$X/usr/share/doc/openssl-blacklist/examples; V=$X/usr/share/doc/openvpn-blacklist/examples
cp $E/bad_req.csr $E/bad_rsa.key $E/bad_rsa_4096.pem $E/bad_x509.pem $E/bad_x509_4096.pem $E/good_req.csr $E/good_rsa.key $E/good_x509.pem $V/bad.key .
openssl pkcs8 -topk8 -nocrypt -in bad_rsa.key -out bad_rsa_pkcs8.key
openssl rsa -in bad_rsa_4096.pem -pubout -out bad_rsa_4096_public.pem
openssl req -new -x509 -key bad_rsa.key -subj /CN=weak.example -days 1 -out bad_selfmade.crt
for b in 512 1024 2048 4096; do for i in 1 2 3; do openssl genrsa -out new_$b-$i.key $b; done; done
openssl req -new -x509 -key new_2048-1.key -subj /CN=new.example -days 1 -out new_2048-1.crt
for i in 1 2 3; do openvpn --genkey secret new_static_$i.key || openvpn --genkey --secret new_static_$i.key; done
for f in *; do
  case "$f" in
    *static*|bad.key) d=$(sed '/^[^0-9a-f]/d' "$f" | md5sum | cut -c13-32); l=$X/usr/share/openvpn-blacklist/blacklist.RSA-2048 ;;
    *.csr) d=$(openssl req -noout -modulus -in "$f" | sha1sum | cut -c21-40) ;;
    *x509*|*.crt) d=$(openssl x509 -noout -modulus -in "$f" | sha1sum | cut -c21-40) ;;
    *public*) d=$(openssl rsa -pubin -noout -modulus -in "$f" | sha1sum | cut -c21-40) ;;
    *) d=$(openssl rsa -noout -modulus -in "$f" | sha1sum | cut -c21-40) ;;
  esac
  case "$f" in *static*|bad.key) ;; *) bits=$(openssl rsa -noout -text -in "$f" | grep -o "[0-9]* bit" | head -1 | cut -d" " -f1)
    [ -n "$bits" ] || bits=$(openssl x509 -noout -text -in "$f" | grep -o "([0-9]* bit)" | tr -d "(a-z )")
    [ -n "$bits" ] || bits=$(openssl req -noout -text -in "$f" | grep -o "([0-9]* bit)" | tr -d "(a-z )")
    [ -n "$bits" ] || bits=$(openssl rsa -pubin -noout -text -in "$f" | grep -o "([0-9]* bit)" | tr -d "(a-z )")
    l=$X/usr/share/openssl-blacklist/blacklist.RSA-$bits ;; esac
  if grep -qx "$d" "$l"; then echo "$f weak $d"; else echo "$f not-in-the-list $d"; fi
done > answers.txt
cat answers.txt
