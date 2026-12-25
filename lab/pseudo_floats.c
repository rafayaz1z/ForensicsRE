/* LAB ONLY (re-29): small functions with floating point and vectors. lab/oracle_pseudo_float.py compiles this, makes pseudo-C from the machine
   code, compiles that again as a library and gives both versions the same random numbers. Kinds: d double, f float, i int, l long. */
#include <dlfcn.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

double d_add(double a, double b) { return a + b * 2.5; }
double d_mix(double a, double b) { return (a - b) / (a * b + 1.0); }
double d_max(double a, double b) { return a > b ? a : b; }
double d_abs(double a, double b) { return a < 0 ? -a : a + b; }
double d_fab(double a, double b) { return fabs(a) - fabs(b); }
double d_sqrt(double a, double b) { return __builtin_sqrt(a * a + b * b); }
double d_poly(double a, double b) { double r = 0; for (int i = 0; i < 6; i++) r = r * a + b + i; return r; }
double d_clamp(double a, double b) { if (a < -10) return -10; if (a > 10) return 10; if (a == b) return 0; return a; }
double d_call(double a, double b) { return d_add(a, b) - d_mix(b, a) * d_add(b, 3.0); }
double d_pow(double a, double b) { return pow(fabs(a), b / 50) + floor(b); }
double d_neg(double a, double b) { return -a * -b - (a != b); }
float f_add(float a, float b) { return a + b * 1.25f; }
float f_mix(float a, float b) { return (a - b) / (a * b + 3.0f); }
float f_wide(float a, float b) { return (float)((double)a * 3.1 + b); }
float f_loop(float a, float b) { float s = 0; while (b > 1 && b < 1e6f) { s += a; b *= 0.5f; } return s; }
float f_call(float a, float b) { return f_add(a, 2) * f_mix(b, a); }
int i_cmp(double a, double b) { return (a < b) + 2 * (a <= b) + 4 * (a == b) + 8 * (a >= b) + 16 * (a != b); }
int i_cast(double a, double b) { return (int)(a * 10) + (int)b; }
int i_round(double a, double b) { return (int)(a + (a < 0 ? -0.5 : 0.5)) * 3 + (b > 0); }
long l_cast(double a, double b) { return (long)(a * 1e6) ^ (long)(float)b; }
int i_nan(double a, double b) { double c = a / b; return c != c ? -1 : c > 3 ? 1 : 0; }
int i_bits(double a, double b) { unsigned long long x; memcpy(&x, &a, 8); return (int)(x >> 40) + (int)b; }

double v_dot(double *p, int *q, int n) { double s = 0; for (int i = 0; i < n; i++) s += p[i] * p[n - 1 - i]; return s; }
double v_mean(double *p, int *q, int n) { double s = 0; for (int i = 0; i < n; i++) s += q[i]; return n ? s / n : 0; }
int v_sum(double *p, int *q, int n) { int s = 0; for (int i = 0; i < n; i++) s += q[i] * 3 - i; return s; }
int v_max(double *p, int *q, int n) { int s = q[0]; for (int i = 1; i < n; i++) if (q[i] > s) s = q[i]; return s; }
int v_count(double *p, int *q, int n) { int s = 0; for (int i = 0; i < n; i++) s += q[i] == 7; return s; }
int v_scale(double *p, int *q, int n) { for (int i = 0; i < n; i++) p[i] = p[i] * 0.5 + 1; return n; }
int v_fill(double *p, int *q, int n) { for (int i = 0; i < n; i++) q[i] = i * i; return 0; }
int v_xor(double *p, int *q, int n) { for (int i = 0; i < n; i++) q[i] ^= 0x5a5a5a5a; return q[0]; }
int v_bytes(double *p, int *q, int n) { unsigned char *c = (void *)q; int s = 0; for (int i = 0; i < 4 * n; i++) s += c[i]; return s; }
int v_lower(double *p, int *q, int n) { char *c = (void *)q; for (int i = 0; i < 4 * n; i++) if (c[i] >= 'A' && c[i] <= 'Z') c[i] += 32; return 1; }
int v_struct(double *p, int *q, int n) { struct { double a, b; int c[6]; } s = {p[0], p[1], {q[0], q[1], q[2], q[3]}}; s.a += s.b; p[2] = s.a; memcpy(q + 2, s.c, sizeof s.c); return s.c[n & 3]; }
int v_floats(double *p, int *q, int n) { float t[8]; for (int i = 0; i < 8; i++) t[i] = (float)q[i] * 0.25f; float s = 0; for (int i = 0; i < 8; i++) s += t[i]; return (int)s; }
int v_pick(double *p, int *q, int n) { for (int i = 0; i < n; i++) p[i] = p[i] > 0 ? p[i] * 2 : q[i]; return 1; }
int v_both(double *p, int *q, int n) { for (int i = 0; i < n; i++) if (q[i] > 100 && q[i] != 7) q[i] = q[i] * 3 + 1; return 2; }
int v_long(double *p, int *q, int n) { long long *a = (void *)q; for (int i = 0; i < n / 2; i++) { long long x = a[i] * 5; a[i] = x < -9 ? -x : x > 1000 ? x >> 3 : x; } return 3; }
int v_less(double *p, int *q, int n) { short *s = (void *)p; for (int i = 0; i < n; i++) s[i] = q[i] + 1; return 4; }
int v_three(double *p, int *q, int n) { unsigned *a = (void *)q; for (int i = 0; i < n; i++) a[i] = (a[i] & 0xff00ff) | (~a[i] & 0x1234567) ^ (a[i] << 7 | a[i] >> 25); return 5; }
int v_small(double *p, int *q, int n) { unsigned char *c = (void *)p, *d = (void *)q; for (int i = 0; i < 4 * n; i++) c[i] = d[i] > 200 ? 0 : d[i] + 3; return 6; }

#define ROW(n) {#n, (void *)n}
static struct { const char *name; void *f; } list[] = {
  ROW(d_add), ROW(d_mix), ROW(d_max), ROW(d_abs), ROW(d_fab), ROW(d_sqrt), ROW(d_poly), ROW(d_clamp), ROW(d_call), ROW(d_pow), ROW(d_neg),
  ROW(f_add), ROW(f_mix), ROW(f_wide), ROW(f_loop), ROW(f_call), ROW(i_cmp), ROW(i_cast), ROW(i_round), ROW(l_cast), ROW(i_nan), ROW(i_bits),
  ROW(v_dot), ROW(v_mean), ROW(v_sum), ROW(v_max), ROW(v_count), ROW(v_scale), ROW(v_fill), ROW(v_xor), ROW(v_bytes), ROW(v_lower), ROW(v_struct), ROW(v_floats),
  ROW(v_pick), ROW(v_both), ROW(v_long), ROW(v_less), ROW(v_three), ROW(v_small)};

static unsigned long long seed = 88172645463325252ULL;
static unsigned long long next(void) { seed ^= seed << 13; seed ^= seed >> 7; return seed ^= seed << 17; }
static double some(void) {
  static const double odd[] = {0, -0.0, 1, -1, 0.5, 2.5, 10, -10, 1e9, -3e10, 1e-9, 1.0 / 0.0, -1.0 / 0.0, 0.0 / 0.0, 4};
  unsigned long r = next();
  return r % 4 == 0 ? odd[(r >> 8) % 15] : (double)(long)(r >> 32) / 4294967.0 - 500;
}
static int same(const void *a, const void *b, int n) { return memcmp(a, b, n) == 0; }

int main(int argc, char **argv) {
  void *book = dlopen(argv[1], RTLD_NOW);
  if (!book) { puts(dlerror()); return 2; }
  int total = 0, right = 0, tries = 0;
  setvbuf(stdout, 0, _IONBF, 0);
  for (unsigned n = 0; n < sizeof list / sizeof *list; n++) {
    char name[64];
    snprintf(name, sizeof name, "p_%s", list[n].name);
    void *g = dlsym(book, name), *f = list[n].f;
    if (!g) continue;
    int bad = 0;
    fprintf(stderr, "%s\n", name);
    for (int i = 0; i < 2000; i++) {
      double a = some(), b = some();
      int ok = 1;
      if (name[2] == 'd') { double x = ((double (*)(double, double))f)(a, b), y = ((double (*)(double, double))g)(a, b); ok = same(&x, &y, 8) || (x != x && y != y); }
      if (name[2] == 'f') { float x = ((float (*)(float, float))f)(a, b), y = ((float (*)(float, float))g)(a, b); ok = same(&x, &y, 4) || (x != x && y != y); }
      if (name[2] == 'i') ok = ((int (*)(double, double))f)(a, b) == ((int (*)(double, double))g)(a, b);
      if (name[2] == 'l') ok = ((long (*)(double, double))f)(a, b) == ((long (*)(double, double))g)(a, b);
      if (name[2] == 'v') {
        double p[2][24]; int q[2][24];
        for (int j = 0; j < 24; j++) { p[0][j] = p[1][j] = (double)(long)(next() >> 40) / 7; q[0][j] = q[1][j] = next() % 3 ? (int)next() >> 8 : 7; }
        int m = next() % 22 + (name[4] == 'm');
        if (!strcmp(name, "p_v_dot") || !strcmp(name, "p_v_mean")) {
          double x = ((double (*)(double *, int *, int))f)(p[0], q[0], m), y = ((double (*)(double *, int *, int))g)(p[1], q[1], m); ok = same(&x, &y, 8) || (x != x && y != y);
        } else ok = ((int (*)(double *, int *, int))f)(p[0], q[0], m) == ((int (*)(double *, int *, int))g)(p[1], q[1], m);
        ok = ok && same(p[0], p[1], sizeof p[0]) && same(q[0], q[1], sizeof q[0]);
      }
      tries++;
      if (!ok && !bad++) printf("DIFFERENT %s with %.17g %.17g\n", list[n].name, a, b);
    }
    total++;
    right += !bad;
  }
  printf("functions %d, all 2000 results equal in %d, comparisons %d\n", total, right, tries);
  return 0;
}
