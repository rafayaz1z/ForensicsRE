#!/bin/bash
# LAB ONLY (release 1.0): our own sample keys for tests/test_weak_keys.py and tests/test_vx19_weak_tls.py. Until 1.0 the samples were
# example files of Debian's blacklist packages (GPL); these are made here with openssl and openvpn, and "bad" only means: its fingerprint
# stands in the small TEST list that this script writes in the same text form as Debian's lists. No key here is one of the real weak keys.
#   bash make_weak_samples.sh NEWFOLDER LOGIN-SCRIPT.txt     (LOGIN-SCRIPT.txt: the text of weaktls.login_script())
# Writes keys/ (vx19), ssh/keys.txt (vx15), lists/usr/share/{openssl,openvpn}-blacklist/ and lists/ssh/blacklist.TYPE-BITS, answers.txt.
set -eu
script=$(cat "$2")
mkdir "$1"; cd "$1"; mkdir keys ssh; L=$PWD/lists; mkdir -p "$L/usr/share/openssl-blacklist" "$L/usr/share/openvpn-blacklist" "$L/ssh"
cd keys
openssl genrsa -traditional -out bad_rsa.key 1024
openssl pkcs8 -topk8 -nocrypt -in bad_rsa.key -out bad_rsa_pkcs8.key
openssl req -new -x509 -key bad_rsa.key -subj /CN=weak.example -days 1 -out bad_selfmade.crt
openssl genrsa 4096 | openssl rsa -pubout -out bad_rsa_4096_public.pem
openssl req -new -x509 -newkey rsa:2048 -noenc -keyout /dev/null -subj "/O=ForensicsRE test/CN=bad.example" -days 1 -out bad_x509.pem
openssl req -new -newkey rsa:1024 -noenc -keyout /dev/null -subj "/O=ForensicsRE test/CN=request.example" -out bad_req.csr
openssl genrsa -traditional -out good_rsa.key 1024
openssl req -new -x509 -key good_rsa.key -subj /CN=good.example -days 1 -out good_x509.pem
openssl req -new -x509 -newkey rsa:2048 -noenc -keyout /dev/null -subj /CN=new.example -days 1 -out new_2048-1.crt
openvpn --genkey secret bad.key
openvpn --genkey secret new_static_1.key
mark() {   # the last 20 hex digits of the fingerprint, the way the headers of Debian's lists say
  case "$1" in
    *static*|bad.key) sed '/^[^0-9a-f]/d' "$1" | md5sum | cut -c13-32 ;;
    *.csr) openssl req -noout -modulus -in "$1" | sha1sum | cut -c21-40 ;;
    *x509*|*.crt) openssl x509 -noout -modulus -in "$1" | sha1sum | cut -c21-40 ;;
    *public*) openssl rsa -pubin -noout -modulus -in "$1" | sha1sum | cut -c21-40 ;;
    *) openssl rsa -noout -modulus -in "$1" | sha1sum | cut -c21-40 ;;
  esac; }
filler() { for i in 1 2 3 4 5 6; do openssl rand -hex 10; done; }    # numbers that belong to no key
O=$L/usr/share/openssl-blacklist; V=$L/usr/share/openvpn-blacklist
{ filler; } | sort > "$O/blacklist.RSA-512"
{ filler; mark bad_rsa.key; mark bad_req.csr; } | sort > "$O/blacklist.RSA-1024"
{ filler; mark bad_x509.pem; } | sort > "$O/blacklist.RSA-2048"
{ filler; mark bad_rsa_4096_public.pem; } | sort > "$O/blacklist.RSA-4096"
{ filler; mark bad.key; } | sort > "$V/blacklist.RSA-2048"
for f in *; do if grep -rqx "$(mark "$f")" "$L/usr"; then echo "$f weak $(mark "$f")"; else echo "$f not-in-the-list $(mark "$f")"; fi; done > ../answers.txt
cd ..
# what the login script prints: the same script, with its folders below a folder of ours (no root rights, nothing in /etc is read)
T=$PWD/tree; mkdir -p "$T/etc/ssl/private" "$T/etc/openvpn"
cp keys/bad_x509.pem keys/bad_rsa_pkcs8.key "$T/etc/ssl/"; cp keys/bad_rsa.key "$T/etc/ssl/private/"; cp keys/new_static_1.key keys/bad.key "$T/etc/openvpn/"
printf '%s\n' "$script" | sed "s#/etc/#$T/etc/#g; s#/var/#$T/var/#g" > run.sh
bash run.sh | sed "s#$T/#/#" > login-answer.txt
# SSH: two keys for the test list, one that is not in it. New ssh-keygen makes no DSA keys any more: a DSA key line is numbers of the right size.
ssh-keygen -q -t rsa -b 2048 -N '' -C root@testcluster -f ssh/a; ssh-keygen -q -t rsa -b 2048 -N '' -C good1 -f ssh/b
python3 - > ssh/dsa.pub <<'P'
import base64, secrets, struct
def number(bits):
    raw = (secrets.randbits(bits) | 1 << (bits - 1) | 1).to_bytes(bits // 8, "big")
    return struct.pack(">I", len(raw) + 1) + b"\0" + raw
body = struct.pack(">I", 7) + b"ssh-dss" + number(1024) + number(160) + number(1024) + number(1024)
print("ssh-dss", base64.b64encode(body).decode(), "root@testcluster")
P
cat ssh/a.pub ssh/dsa.pub ssh/b.pub > ssh/keys.txt
print5() { cut -d' ' -f2 "$1" | base64 -d | md5sum | cut -c13-32; }
{ filler; print5 ssh/a.pub; } | sort > "$L/ssh/blacklist.RSA-2048"; { filler; print5 ssh/dsa.pub; } | sort > "$L/ssh/blacklist.DSA-1024"
filler | sort > "$L/ssh/blacklist.RSA-1024"; filler | sort > "$L/ssh/blacklist.RSA-4096"
cat answers.txt; wc -l login-answer.txt ssh/keys.txt; md5sum ssh/*.pub; cut -c1-90 login-answer.txt | grep -v '^[A-Za-z0-9+/=]*$'
