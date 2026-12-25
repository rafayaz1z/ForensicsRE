#!/usr/bin/env bash
# LAB ONLY (rx-15): OpenSSL encrypts random readable texts with AES-CFB1 (and CFB8 and CFB for comparison).
# One line per case: mode bits key iv plain_hex cipher_hex.   bash cfb1_cases.sh N > cases.txt
set -e
n=${1:-200}
for i in $(seq 1 "$n"); do
  for mode in cfb1 cfb8 cfb; do
    bits=$(( (RANDOM % 3) * 64 + 128 ))
    key=$(openssl rand -hex $(( bits / 8 )))
    iv=$(openssl rand -hex 16)
    len=$(( RANDOM % 170 + 30 ))
    plain=$(LC_ALL=C tr -dc 'a-zA-Z0-9 ,.:/_-' < /dev/urandom | head -c "$len")
    ph=$(printf '%s' "$plain" | od -An -tx1 -v | tr -d ' \n')
    ch=$(printf '%s' "$plain" | openssl enc -aes-$bits-$mode -K "$key" -iv "$iv" -nosalt | od -An -tx1 -v | tr -d ' \n')
    echo "$mode $bits $key $iv $ph $ch"
  done
done
