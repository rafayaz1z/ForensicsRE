/* LAB ONLY (rx-09): the rarer instructions of the older floating point unit, long double arguments, a rounding that lasts over a loop, string compares, random data in and out
   like pseudo_floats.c. Compiled for 64 and for 32 bits by lab/oracle_pseudo_old.py. */
#include <dlfcn.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <nmmintrin.h>

typedef long double real;
#define ONE(N, C) __attribute__((noinline)) double g_##N(double a, double b) { real x = a; __asm__(C : "+t"(x) : : "cc"); return x; }
#define TWO(N, C, OUT) __attribute__((noinline)) double g_##N(double a, double b) { real x = a, y = b; __asm__(C : "+t"(x) : "u"(y) : OUT); return x; }
ONE(sin, "fsin") ONE(cos, "fcos") ONE(tan, "fptan; fstp %%st(0)") TWO(atan, "fpatan", "st(1)") TWO(log, "fyl2x", "st(1)") TWO(scale, "fscale", "cc")
__attribute__((noinline)) double g_exp2(double a, double b) { real x = b / 1e11; __asm__("f2xm1" : "+t"(x)); return x + a; }
__attribute__((noinline)) double g_log1(double a, double b) { real x = a / 1e12, y = b; __asm__("fyl2xp1" : "+t"(x) : "u"(y) : "st(1)"); return x; }
__attribute__((noinline)) double g_both(double a, double b) { real s, c; __asm__("fsincos" : "=t"(c), "=u"(s) : "0"((real)a)); return s * 3 + c; }
__attribute__((noinline)) double g_split(double a, double b) { real s, c; __asm__("fxtract" : "=t"(c), "=u"(s) : "0"((real)a)); return s * 3 + c; }
__attribute__((noinline)) double g_rest(double a, double b) { real x = a, y = b; unsigned short s; do __asm__("fprem; fnstsw %1" : "+t"(x), "=a"(s) : "u"(y) : "cc"); while (s & 0x400); return x; }
__attribute__((noinline)) double g_rest1(double a, double b) { real x = a, y = b; __asm__("1: fprem1; fnstsw %%ax; sahf; jp 1b" : "+t"(x) : "u"(y) : "ax", "cc"); return x; }
__attribute__((noinline)) int g_kind(double a, double b) { unsigned short s; __asm__("fxam; fnstsw %0" : "=a"(s) : "t"((real)a) : "cc"); return s & 0x4700; }
__attribute__((noinline)) real long_mix(real a, int k, real b) { return a * k - b; }
__attribute__((noinline)) double g_long(double a, double b) { return long_mix(a, 3, b) + (double)long_mix(b, 2, a); }
__attribute__((noinline)) long long round_all(double *p, int n, int how) { unsigned short old, now; long long r = 0; __asm__("fnstcw %0" : "=m"(old)); now = (old & ~0xc00) | 0x400; __asm__("fldcw %0" : : "m"(now));
  for (int i = 0; i < n; i++) { long long x; __asm__("fistpll %0" : "=m"(x) : "t"((real)p[i]) : "st"); r = r * 3 + x; } __asm__("fldcw %0" : : "m"(old)); return r; }
__attribute__((noinline)) int g_round(double a, double b) { double p[4] = {a, b, a * 0.3, b * 0.7}; return (int)round_all(p, 4, 0) ^ (int)(a / 7 < 1e8 && a / 7 > -1e8 ? a / 7 : 1); }
static void fill(double a, double b, __m128i *x, __m128i *y, int small) { unsigned long long p, q; memcpy(&p, &a, 8); memcpy(&q, &b, 8); p *= 0x9e3779b97f4a7c15ull; q = (q ^ p) * 0x9e3779b97f4a7c15ull;
  char t[2][16]; for (int i = 0; i < 16; i++) { t[0][i] = (p >> i * 4 & 15) % small + (i > (int)(q & 31) ? 0 : 'a'); t[1][i] = (q >> i * 4 & 15) % small + 'a'; if (i == (int)(q >> 8 & 31)) t[1][i] = 0; if (i == (int)(p >> 8 & 15)) t[0][i] = 0; } memcpy(x, t[0], 16); memcpy(y, t[1], 16); }
#define TEXT(N, HOW, SMALL) __attribute__((noinline)) int strings_##N(__m128i *p, __m128i *q) { __m128i x = *p, y = *q; return _mm_cmpistri(x, y, HOW) + 32 * _mm_cmpistrc(x, y, HOW) + 64 * _mm_cmpistrz(x, y, HOW) + 128 * _mm_cmpistrs(x, y, HOW) + 256 * _mm_cmpistro(x, y, HOW); } \
  __attribute__((noinline)) int lengths_##N(__m128i *p, __m128i *q, int n, int m) { __m128i x = *p, y = *q; return _mm_cmpestri(x, n, y, m, HOW) + 32 * _mm_cmpestrc(x, n, y, m, HOW) + 64 * _mm_cmpestrz(x, n, y, m, HOW); } \
  __attribute__((noinline)) int masks_##N(__m128i *p, __m128i *q) { __m128i x = *p, y = *q, r = _mm_cmpistrm(x, y, HOW); return _mm_extract_epi32(r, 0) * 5 + _mm_extract_epi32(r, 1) * 7 + _mm_extract_epi32(r, 3); } \
  __attribute__((noinline)) int g_text##N(double a, double b) { __m128i x, y; fill(a, b, &x, &y, SMALL); return strings_##N(&x, &y) * 4096 + lengths_##N(&x, &y, _mm_extract_epi8(x, 3) % 20, _mm_extract_epi8(y, 5) % 20 - 4) + masks_##N(&x, &y) * 3; }
TEXT(0, 0x00, 9) TEXT(1, 0x04, 9) TEXT(2, 0x08, 2) TEXT(3, 0x0c, 2) TEXT(4, 0x18, 2) TEXT(5, 0x3a, 2) TEXT(6, 0x40, 9) TEXT(7, 0x0d, 2) TEXT(8, 0x4c, 2) TEXT(9, 0x71, 5) TEXT(10, 0x14, 9)

#define ROW(N) {#N, (void *)N}
static struct { const char *name; void *f; } list[] = {ROW(g_sin), ROW(g_cos), ROW(g_tan), ROW(g_atan), ROW(g_log), ROW(g_scale), ROW(g_exp2), ROW(g_log1), ROW(g_both), ROW(g_split), ROW(g_rest), ROW(g_rest1), ROW(g_long),
  {0, 0}, ROW(g_kind), ROW(g_round), ROW(g_text0), ROW(g_text1), ROW(g_text2), ROW(g_text3), ROW(g_text4), ROW(g_text5), ROW(g_text6), ROW(g_text7), ROW(g_text8), ROW(g_text9), ROW(g_text10)};
static unsigned long long seed = 88172645463325252ULL;
static unsigned long long next(void) { seed ^= seed << 13; seed ^= seed >> 7; return seed ^= seed << 17; }
static double some(void) { static const double odd[] = {0, -0.0, 1, -1, 0.5, 2.5, 10, -10, 1e9, -3e10, 1e-9, 1.0 / 0.0, -1.0 / 0.0, 0.0 / 0.0, 4}; unsigned long long r = next(); return r % 8 == 0 ? odd[(r >> 8) % 15] : (double)(long long)(r >> 32) / 4294967.0 - 500; }

int main(int argc, char **argv) {
  void *book = dlopen(argv[1], RTLD_NOW);
  if (!book) { puts(dlerror()); return 2; }
  int total = 0, right = 0, whole = 0;
  setvbuf(stdout, 0, _IONBF, 0);
  for (unsigned n = 0; n < sizeof list / sizeof *list; n++) {
    if (!list[n].name) { whole = 1; continue; }
    char name[64];
    snprintf(name, sizeof name, "p_%s", list[n].name);
    void *g = dlsym(book, name), *f = list[n].f;
    if (!g) { printf("NOT THERE %s\n", name); continue; }
    int bad = 0;
    fprintf(stderr, "%s\n", name);
    for (int i = 0; i < 2000; i++) {
      double a = some(), b = some(), x, y;
      if (whole) { x = ((int (*)(double, double))f)(a, b); y = ((int (*)(double, double))g)(a, b); } else { x = ((double (*)(double, double))f)(a, b); y = ((double (*)(double, double))g)(a, b); }
      if (memcmp(&x, &y, 8) && !(x != x && y != y) && !bad++) printf("DIFFERENT %s with %.17g %.17g: %.17g %.17g\n", list[n].name, a, b, x, y);
    }
    total++;
    right += !bad;
  }
  printf("functions %d, all 2000 results equal in %d\n", total, right);
  return 0;
}
