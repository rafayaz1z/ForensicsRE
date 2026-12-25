#!/bin/bash
# LAB ONLY (Ubuntu VM): harmless programs with texts hidden in known ways, and truth.tsv. Nothing is run.
#   bash lab/hidden_more_samples.sh NEWFOLDER
set -euo pipefail
[ $# -eq 1 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name"; exit 2; }
mkdir "$1"; cd "$1"
python3 - <<'P'
import random
r = random.Random(3)
TEXTS = [b"http://files.lab.test/a/%d.bin", b"https://cdn.lab.test/update?id=%d", b"cmd.exe /c echo test %d > nul", b"powershell -File c:\\lab\\%d.ps1",
         b"This program cannot be run in DOS mode %d", b"URLDownloadToFileA step %d", b"Software\\Microsoft\\Lab%d\\Run", b"plain note number %d without known words"]
def rc4(key, data):
    s, j, out = list(range(256)), 0, bytearray()
    for i in range(256):
        j = j + s[i] + key[i % len(key)] & 255; s[i], s[j] = s[j], s[i]
    i = j = 0
    for b in data:
        i = i + 1 & 255; j = j + s[i] & 255; s[i], s[j] = s[j], s[i]; out.append(b ^ s[s[i] + s[j] & 255])
    return bytes(out)
def enc(kind, t):
    if kind.startswith("xor"):
        n = int(kind[3:]); k = r.randbytes(n); return bytes(c ^ k[i % n] for i, c in enumerate(t)), k.hex()
    if kind in ("up", "down"):
        k = r.randrange(256); s = 1 if kind == "up" else -1; return bytes(c ^ (k + s * i & 255) for i, c in enumerate(t)), f"{k:02x}"
    if kind == "chain":
        last = r.randrange(256); out = bytearray()
        for c in t: last ^= c; out.append(last)
        return bytes(out), ""
    if kind == "add":
        k = r.randrange(1, 256); return bytes(c + k & 255 for c in t), f"{k:02x}"
    if kind == "rol":
        n = r.randrange(1, 8); return bytes((c << n | c >> 8 - n) & 255 for c in t), str(n)
    k = bytes(r.choice(b"abcdefghijkmnpqrstuvwxyzABCDEFGH23456789") for _ in range(r.randrange(6, 20))); return rc4(k, t), k.hex()
truth = open("truth.tsv", "w")
for n in range(24):
    decl, used = [], []
    for kind in ("xor2", "xor4", "xor8", "xor16", "up", "down", "chain", "add", "rol", "rc4"):
        t = TEXTS[(n * 3 + len(decl)) % len(TEXTS)].replace(b"%d", str(n * 100 + len(decl)).encode()); e, k = enc(kind, t)
        i = len(decl); decl.append(f"unsigned char d{i}[] = {{{','.join(map(str, e))},0}};")
        if kind == "rc4": decl.append(f'char k{i}[] = "{bytes.fromhex(k).decode()}";'); used.append(f"k{i}")
        used.append(f"d{i}"); truth.write(f"h{n}\t{kind}\t{k}\t{t.decode()}\n")
    t = TEXTS[n % len(TEXTS)].replace(b"%d", str(n).encode()).decode(); truth.write(f"h{n}\tstack\t\t{t}\n")
    stack = "volatile char s[64]; " + " ".join(f"s[{i}] = {ord(c)};" for i, c in enumerate(t + "\0"))
    open(f"h{n}.c", "w").write("#include <stdio.h>\n" + "\n".join(decl) + "\nint main(void) { " + stack + " puts((char *)s); "
                               + " ".join(f'printf("%p", (void *){u});' for u in used) + " return 0; }\n")
P
for n in $(seq 0 23); do
  case $((n % 4)) in 0) cc=x86_64-w64-mingw32-gcc;; 1) cc=i686-w64-mingw32-gcc;; 2) cc=gcc;; 3) cc="gcc -m32";; esac
  $cc -O$((n % 3)) -s -o h$n.prog h$n.c
done
ls ./*.prog | wc -l
