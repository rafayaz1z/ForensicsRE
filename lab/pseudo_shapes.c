/* LAB ONLY (re-16): small functions of our own. lab/oracle_pseudo.py builds them, rebuilds pseudo-C from the machine code, compiles
   that again and compares the results. Every function: six 64-bit numbers in, one out; a[] is memory both versions may write. */
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <dlfcn.h>
#include <stdint.h>
#ifdef SMALL                                                /* the same for 32-bit programs: numbers of 32 bits, without the functions that need 64 */
typedef unsigned int u64; typedef int i64;
#else
typedef unsigned long long u64; typedef long long i64;
#endif
typedef unsigned int u32;
#define F __attribute__((noinline)) u64
static const unsigned short rows[16] = {3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3};
F f_add(u64 a, u64 b) { return a + b * 3 - 7; }
F f_signs(int a, int b, unsigned c) { if (a < b) return c + 1; if (a == b) return c >> 3; return (u64)(i64)(a - b) * 5; }
F f_abs(int a) { return a < 0 ? -a : a; }
F f_max3(int a, int b, int c) { int m = a > b ? a : b; return m > c ? m : c; }
F f_sum(u64 a, u64 b, u64 n) { u64 s = 0; n &= 63; for (u64 i = 0; i < n; i++) s += a * i ^ b; return s; }
F f_nested(u64 a, u64 n) { u64 s = a; n &= 15; for (u64 i = 0; i < n; i++) for (u64 j = i; j < n; j++) { if ((i ^ j) & 1) continue; if (s & 0x80000) break; s += i * j + 1; } return s; }
F f_while(u32 a) { u32 steps = 0; a = (a & 0xFFFF) | 1; while (a != 1 && steps < 500) { a = a & 1 ? 3 * a + 1 : a / 2; steps++; } return steps; }
F f_do(u64 a) { u64 n = 0; do { n++; a >>= 1; } while (a); return n; }
F f_gcd(u32 a, u32 b) { while (b) { u32 t = a % b; a = b; b = t; } return a; }
F f_switch(int a, u64 b) { switch (a & 15) { case 0: return b + 1; case 1: return b * 2; case 2: return b - 9; case 3: b ^= 0x55; case 4: return b + 4; case 5: return ~b; case 6: return b >> 3; case 7: return b << 2; case 9: return 99; default: return b * 7; } }
F f_switch2(unsigned a, u64 b) { u64 r = 5; switch (a % 23) { case 3: r = b + 2; break; case 4: r = b * b; break; case 5: r ^= b; break; case 6: r -= b; break; case 7: for (int i = 0; i < 5; i++) r += b >> i; break; case 8: r = b | 8; break; case 11: r = 1; break; case 12: r = b / 3; break; } return r * 3; }
F f_div(int a, int b) { if (b == 0 || b == -1) return 0; return (u64)(i64)(a / b) + (a % b) * 100; }
F f_udiv(u64 a, u64 b) { if (!b) return 1; return a / b + a % b; }
F f_divk(u32 a, int b) { return a / 7 + a % 10 + (u32)(b / 9) + (u32)(b % 16); }
F f_bytes(u64 a) { unsigned char c = a, d = a >> 8; signed char e = a >> 16; short s = a >> 24; return (u64)(c + d) + (u64)(i64)e + (u64)(i64)s + (unsigned char)(c - d); }
#ifndef SMALL
F f_hash(u64 a, u64 b) { u32 h = 0x811c9dc5; for (int i = 0; i < 8; i++) { h ^= (unsigned char)(a >> 8 * i); h *= 0x1000193; } for (int i = 0; i < 4; i++) { h = h << 5 | h >> 27; h += (u32)(b >> i); } return h; }
#endif
F f_logic(int a, int b, int c) { return (a > 3 && b < 5) || (c != 0 && !(a & b)) ? (a ^ c) : (unsigned)b; }
F f_table(u32 a) { return rows[a & 15] * 3 + rows[(a >> 4) & 15]; }
F f_local(u64 a, u64 b) { u64 v[8]; for (int i = 0; i < 8; i++) v[i] = a * i + b; u64 s = 0; for (int i = 7; i >= 0; i--) s = s * 31 + v[i]; return s; }
#ifndef SMALL
F f_sort(u64 a, u64 b) { unsigned char v[16]; memcpy(v, &a, 8); memcpy(v + 8, &b, 8); for (int i = 1; i < 16; i++) { unsigned char x = v[i]; int j = i - 1; while (j >= 0 && v[j] > x) { v[j + 1] = v[j]; j--; } v[j + 1] = x; } u64 r; memcpy(&r, v + 4, 8); return r; }
#endif
F f_calls(u64 a, u64 b) { return f_add(a, b) ^ f_gcd((u32)a, (u32)b | 1) + f_do(b); }
F f_fact(u64 a) { a &= 15; return a < 2 ? 1 : a * f_fact(a - 1); }
F f_fib(u32 a) { a &= 15; return a < 2 ? a : f_fib(a - 1) + f_fib(a - 2); }
F f_mem(u64 a, u64 b, u64 *p) { p[0] = a; p[1] = b; ((u32 *)p)[4] = a ^ b; ((unsigned char *)p)[20] = a; p[3] += p[0] - p[1]; return p[3] + ((unsigned short *)p)[8]; }
#ifndef SMALL
F f_text(u64 a, u64 b, char *p) { for (int i = 0; i < 12; i++) p[i] = 'a' + (a >> i * 4 & 15); p[b % 12] = 0; size_t n = strlen(p); for (size_t i = 0; i < n / 2; i++) { char t = p[i]; p[i] = p[n - 1 - i]; p[n - 1 - i] = t; } return n * 100 + (unsigned char)p[0]; }
#endif
F f_count(u64 a) { int n = 0; while (a) { a &= a - 1; n++; } return n; }
F f_goto(u32 a, u32 b) { u32 n = 0; again: if (n > 40) goto out; n += 3; if (a & 1) { a >>= 1; goto again; } if (b & 1) { b >>= 1; n++; if (b > 100) goto again; goto out; } a ^= b; out: return a * 3 + b + n; }
#ifndef SMALL
F f_mul128(u64 a, u64 b) { return (u64)((unsigned __int128)a * b >> 64) ^ (u64)((__int128)(i64)a * (i64)b >> 64); }
#endif
#ifndef SMALL
F f_carry(u64 a, u64 b, u64 c) { unsigned __int128 x = ((unsigned __int128)a << 64 | b) + c; return (u64)(x >> 64) + (u64)x; }
#endif
F f_six(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f) { return a - b + c * d ^ e + (f >> 1); }
F f_order(i64 a, i64 b) { return (a < b) + 2 * (a <= b) + 4 * (a > b) + 8 * ((u64)a < (u64)b) + 16 * ((u64)a >= (u64)b) + 32 * (a < 0); }
F f_search(u64 a) { int low = 0, high = 1000; u64 goal = a % 1000000; while (low < high) { int mid = (low + high) / 2; if ((u64)mid * mid < goal) low = mid + 1; else high = mid; } return low; }
#ifndef SMALL
F f_state(u64 a) { int s = 0; u64 r = 0; for (int i = 0; i < 16; i++) { int c = a >> 4 * i & 15; switch (s) { case 0: s = c > 7 ? 1 : 2; break; case 1: r += c; s = c & 1 ? 3 : 0; break; case 2: r ^= c * 5; s = 4; break; case 3: r *= 3; s = c % 5; break; case 4: r -= 1; s = c & 3; break; } } return r * 8 + s; }
#endif

#ifdef SMALL
#define LIST(X) X(f_add) X(f_signs) X(f_abs) X(f_max3) X(f_sum) X(f_nested) X(f_while) X(f_do) X(f_gcd) X(f_switch) X(f_switch2) X(f_div) X(f_udiv) X(f_divk) X(f_bytes) \
    X(f_logic) X(f_table) X(f_local) X(f_calls) X(f_fact) X(f_fib) X(f_mem) X(f_count) X(f_goto) X(f_six) X(f_order) X(f_search)
#define f_text f_mem
#else
#define LIST(X) X(f_add) X(f_signs) X(f_abs) X(f_max3) X(f_sum) X(f_nested) X(f_while) X(f_do) X(f_gcd) X(f_switch) X(f_switch2) X(f_div) X(f_udiv) X(f_divk) X(f_bytes) \
    X(f_hash) X(f_logic) X(f_table) X(f_local) X(f_sort) X(f_calls) X(f_fact) X(f_fib) X(f_mem) X(f_text) X(f_count) X(f_goto) X(f_mul128) X(f_carry) X(f_six) X(f_order) X(f_search) X(f_state)
#endif
typedef u64 (*any)();
static unsigned long long state = 88172645463325252ull;
static u64 next(void) { state ^= state << 13; state ^= state >> 7; state ^= state << 17; u64 x = state; switch (state >> 60) { case 0: return x & 7; case 1: return x & 255; case 2: return -(x & 15); case 3: return (u32)x; case 4: return 0; } return x; }
#ifdef __mips__                                                           /* this processor wants int values written with their sign */
#define IS_MIPS 1
#else
#define IS_MIPS 0
#endif
int main(int argc, char **argv)
{
    void *lib = argc > 1 ? dlopen(argv[1], RTLD_NOW) : 0;
    if (!lib) { puts(argc > 1 ? dlerror() : "no library"); return 2; }
#define TRY(f) { any other = (any)dlsym(lib, "p_" #f); if (!other) printf("missing " #f "\n"); else { int bad = 0; for (int i = 0; i < 3000 && !bad; i++) { \
        u64 x[6], m1[8] = {0}, m2[8] = {0}; for (int j = 0; j < 6; j++) x[j] = next();\
        if (sizeof(long) == 8 && IS_MIPS && (any)f == (any)f_divk) for (int j = 0; j < 3; j++) x[j] = (u64)(long)(int)x[j]; \
        for (int j = 0; j < 8; j++) m1[j] = m2[j] = next(); \
        int mem = (any)f == (any)f_mem || (any)f == (any)f_text; \
        u64 r1 = ((any)f)(x[0], x[1], mem ? (u64)m1 : x[2], x[3], x[4], x[5]), r2 = other(x[0], x[1], mem ? (u64)m2 : x[2], x[3], x[4], x[5]); \
        if (r1 != r2 || memcmp(m1, m2, sizeof m1)) { bad = 1; printf("DIFFERENT " #f " %lx %lx %lx: %lx, rebuilt %lx\n", (long)x[0], (long)x[1], (long)x[2], (long)r1, (long)r2); } } if (!bad) printf("same " #f "\n"); } }
    LIST(TRY)
    return 0;
}
