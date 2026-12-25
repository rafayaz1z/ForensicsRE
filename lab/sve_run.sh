#!/usr/bin/env bash
# LAB ONLY (rx-17): random SVE words and real auto-vectorised code, read by objdump.
mkdir -p ~/sve && cd ~/sve || exit 1
python3 - <<'EOF'
import random, struct
r = random.Random(17)
words = [(r.getrandbits(32) & ~(0xF << 25)) | (0x2 << 25) for _ in range(200000)]   # bits 28:25 = 0010: the SVE group
open("sve.bin", "wb").write(b"".join(struct.pack("<I", w) for w in words))
EOF
aarch64-linux-gnu-objdump -D -b binary -m aarch64 -M no-aliases sve.bin > sve-noalias.txt 2>/dev/null
objdump -D -b binary -m aarch64 sve.bin > sve.txt 2>/dev/null || aarch64-linux-gnu-objdump -D -b binary -m aarch64 sve.bin > sve.txt
cat > loops.c <<'EOF'
void add(int *a, const int *b, const int *c, int n) { for (int i = 0; i < n; i++) a[i] = b[i] + c[i] * 3; }
float dot(const float *a, const float *b, int n) { float s = 0; for (int i = 0; i < n; i++) s += a[i] * b[i]; return s; }
void clamp(unsigned char *p, int n, int lo, int hi) { for (int i = 0; i < n; i++) { int v = p[i]; p[i] = v < lo ? lo : v > hi ? hi : v; } }
long sum(const long *a, int n) { long s = 0; for (int i = 0; i < n; i++) if (a[i] > 0) s += a[i]; return s; }
void scale(double *a, double k, int n) { for (int i = 0; i < n; i++) a[i] = a[i] * k + 1.0; }
int count(const char *s, int n, char c) { int k = 0; for (int i = 0; i < n; i++) k += s[i] == c; return k; }
void gather(int *out, const int *tab, const int *idx, int n) { for (int i = 0; i < n; i++) out[i] = tab[idx[i]]; }
void conv(short *o, const unsigned char *in, int n) { for (int i = 0; i < n; i++) o[i] = (short)(in[i] << 2) - 7; }
EOF
for a in armv8.2-a+sve armv9-a+sve2; do
  clang --target=aarch64-linux-gnu -march=$a -O3 -c loops.c -o loops-$a.o && (objdump -d loops-$a.o 2>/dev/null || aarch64-linux-gnu-objdump -d loops-$a.o) > loops-$a.txt
done
ls -la; which aarch64-linux-gnu-objdump objdump
