#!/bin/bash
# Lab only (Ubuntu VM): compile N small Windows programs with hidden texts whose answers are known (gap G5).
#   bash lab/hidden_plant.sh OUTDIR N
# Each program holds: plain words, one base64 text (made by coreutils base64), and two texts XOR-ed with a random
# key 1..255 except 0x20 (made by perl), stored as byte arrays in the C source.
# truth.tsv: file, kind, key, text. The programs are built only; they are never run.
set -euo pipefail
OUT=$1; N=$2; mkdir -p "$OUT"; : > "$OUT/truth.tsv"
WORDS=(http://files.lab-plant.test/a https://cdn.lab-plant.test/x.bin "cmd.exe /c whoami /all" "powershell -nop -w hidden"
       kernel32.dll GetProcAddress VirtualAllocEx "CreateProcessA failed" URLDownloadToFileW "HKEY_CURRENT_USER\\Software\\Lab\\Run"
       "Mozilla/5.0 (Windows NT 10.0)" "LoadLibraryA(\"user32\")")
hexbytes() { xxd -p | tr -d '\n' | sed 's/../0x&,/g'; }
for i in $(seq 1 "$N"); do
  k1=$(( (RANDOM % 254) + 1 )); [ $k1 -ge 32 ] && k1=$((k1 + 1)); [ $k1 -gt 255 ] && k1=255
  k2=$(( (RANDOM % 254) + 1 )); [ $k2 -ge 32 ] && k2=$((k2 + 1)); [ $k2 -gt 255 ] && k2=255
  w1=${WORDS[$((RANDOM % ${#WORDS[@]}))]}; w2=${WORDS[$((RANDOM % ${#WORDS[@]}))]}
  b="secret note $i: ${WORDS[$((RANDOM % ${#WORDS[@]}))]}"
  b64=$(printf '%s' "$b" | base64 -w0)
  x1=$(printf '%s' "$w1" | perl -e 'local $/; my $k = shift; print join("", map { sprintf("0x%02x,", ord($_) ^ $k) } split //, <STDIN>)' $k1)
  x2=$(printf '%s' "$w2" | perl -e 'local $/; my $k = shift; print join("", map { sprintf("0x%02x,", ord($_) ^ $k) } split //, <STDIN>)' $k2)
  cat > "$OUT/p$i.c" <<C
#include <stdio.h>
static const unsigned char a[] = {${x1}0x00};
static const unsigned char b[] = {${x2}0x00};
static const char *c = "$b64";
int main(void) { volatile int n = a[0] + b[0] + c[0]; printf("plain text %d\\n", n); return 0; }
C
  if (( i % 2 )); then x86_64-w64-mingw32-gcc -O0 -o "$OUT/p$i.exe" "$OUT/p$i.c"; else i686-w64-mingw32-gcc -O0 -o "$OUT/p$i.exe" "$OUT/p$i.c"; fi
  printf 'p%s.exe\txor\t%d\t%s\n' "$i" "$k1" "$w1" >> "$OUT/truth.tsv"
  printf 'p%s.exe\txor\t%d\t%s\n' "$i" "$k2" "$w2" >> "$OUT/truth.tsv"
  printf 'p%s.exe\tbase64\t0\t%s\n' "$i" "$b" >> "$OUT/truth.tsv"
done
sha256sum "$OUT"/*.exe > "$OUT/programs.sha256"
echo "built $N programs in $OUT"
