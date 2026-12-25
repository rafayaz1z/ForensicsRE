/* LAB ONLY (rx-09): AVX-512 functions. No computer of the lab can run AVX-512, so every function exists twice: with the instruction (compiled, turned into pseudo-C,
   compiled again without AVX-512) and as plain C, written from the description of the instruction (the judge). x = a, y = b, z = the second half of b; k = a mask. */
typedef short i16; typedef int i32; typedef signed char i8; typedef float f32; typedef double f64;
#define K16 (*(u16 *)(a + 64))
#define K8 a[64]
#define K64 (*(u64 *)(a + 64))
#ifdef __AVX512F__
#define Z(N, E, ...) FUNCTION i_##N(ARGS) { __m512i x = _mm512_loadu_si512(a), y = _mm512_loadu_si512(b), z = _mm512_loadu_si512(b + 64); (void)y; (void)z; _mm512_storeu_si512(o, E); return 0; }
#define ZF(N, E, ...) FUNCTION f_##N(ARGS) { __m512 x = _mm512_loadu_ps(a), y = _mm512_loadu_ps(b), z = _mm512_loadu_ps(b + 64); (void)y; (void)z; _mm512_storeu_ps(o, E); return 0; }
#define ZD(N, E, ...) FUNCTION d_##N(ARGS) { __m512d x = _mm512_loadu_pd(a), y = _mm512_loadu_pd(b), z = _mm512_loadu_pd(b + 64); (void)y; (void)z; _mm512_storeu_pd(o, E); return 0; }
#define ZN(N, E, ...) FUNCTION i_##N(ARGS) { E; return 0; }
#else
#define EACH_OF(T, n, WHAT) { const T *x = (void *)a, *y = (void *)b, *z = (void *)(b + 64); T *r = (void *)o; (void)x; (void)y; (void)z; for (int i = 0; i < n; i++) r[i] = WHAT; }
#define Z(N, E, ...) FUNCTION i_##N(ARGS) { __VA_ARGS__; return 0; }
#define ZF(N, E, ...) FUNCTION f_##N(ARGS) { __VA_ARGS__; return 0; }
#define ZD(N, E, ...) FUNCTION d_##N(ARGS) { __VA_ARGS__; return 0; }
#define ZN(N, E, ...) FUNCTION i_##N(ARGS) { __VA_ARGS__; return 0; }
#define ON(K, i) ((K) >> (i) & 1)
static i32 clip32(i64 x) { return x > 2147483647 ? 2147483647 : x < -2147483648ll ? -2147483648ll : x; }
static int shake(const u32 *x, int i) { int r = 0; for (int j = 0; j < i; j++) r |= (x[j] == x[i]) << j; return r; }
static void together(u32 *r, const u32 *x, const u32 *old, u32 k) { int n = 0; for (int i = 0; i < 16; i++) if (ON(k, i)) r[n++] = x[i]; for (; n < 16; n++) r[n] = old ? old[n] : 0; }
static void apart(u32 *r, const u32 *x, const u32 *old, u32 k) { int n = 0; for (int i = 0; i < 16; i++) r[i] = ON(k, i) ? x[n++] : old ? old[i] : 0; }
static f64 turned(f64 x, f64 y, int how, int what) { volatile f64 p = x, q = y, r; u32 c = _mm_getcsr(); _mm_setcsr((c & ~0x6000) | how); r = what ? p * q : p + q; _mm_setcsr(c); return r; }
static f32 turnedf(f32 x, f32 y, int how) { volatile f32 p = x, q = y, r; u32 c = _mm_getcsr(); _mm_setcsr((c & ~0x6000) | how); r = p / q; _mm_setcsr(c); return r; }
static f64 power(f64 x) { return x != x ? x : isinf(x) ? INFINITY : x == 0 ? -INFINITY : logb(x); }
static f64 scale(f64 x, f64 y) { if (x != x || y != y) return NAN; if (isinf(y)) return x * (y > 0 ? INFINITY : 0); return ldexp(x, y > 5000 ? 5000 : y < -5000 ? -5000 : (int)floor(y)); }
static f64 part(f64 x) { if (x == 0 || isinf(x)) return copysign(1, x); int e; return 2 * frexp(x, &e); }
#endif
#define WIDE(X) \
  X(Z, shuffle8, _mm512_shuffle_epi8(x, y), EACH_OF(u8, 64, y[i] & 128 ? 0 : x[(i & ~15) + (y[i] & 15)])) \
  X(Z, perm8, _mm512_permutexvar_epi8(y, x), EACH_OF(u8, 64, x[y[i] & 63])) X(Z, perm16, _mm512_permutexvar_epi16(y, x), EACH_OF(u16, 32, x[y[i] & 31])) \
  X(Z, perm32, _mm512_permutexvar_epi32(y, x), EACH_OF(u32, 16, x[y[i] & 15])) X(Z, perm64, _mm512_permutexvar_epi64(y, x), EACH_OF(u64, 8, x[y[i] & 7])) \
  X(Z, two8, _mm512_permutex2var_epi8(x, y, z), EACH_OF(u8, 64, (y[i] & 64 ? z : x)[y[i] & 63])) X(Z, two32, _mm512_permutex2var_epi32(x, y, z), EACH_OF(u32, 16, (y[i] & 16 ? z : x)[y[i] & 15])) \
  X(Z, two64, _mm512_permutex2var_epi64(x, y, z), EACH_OF(u64, 8, (y[i] & 8 ? z : x)[y[i] & 7])) X(Z, multishift, _mm512_multishift_epi64_epi8(x, y), EACH_OF(u8, 64, ({ u64 q = ((u64 *)b)[i / 8]; int n = x[i] & 63; q >> n | q << (-n & 63); }))) \
  X(Z, dpbusd, _mm512_dpbusd_epi32(x, y, z), EACH_OF(i32, 16, ({ i32 s = x[i]; for (int j = 4 * i; j < 4 * i + 4; j++) s += b[j] * (i8)b[64 + j]; s; }))) \
  X(Z, dpbusds, _mm512_dpbusds_epi32(x, y, z), EACH_OF(i32, 16, ({ i64 s = x[i]; for (int j = 4 * i; j < 4 * i + 4; j++) s += b[j] * (i8)b[64 + j]; clip32(s); }))) \
  X(Z, dpwssds, _mm512_dpwssds_epi32(x, y, z), EACH_OF(i32, 16, ({ i64 s = x[i]; for (int j = 2 * i; j < 2 * i + 2; j++) s += ((i16 *)b)[j] * ((i16 *)b)[32 + j]; clip32(s); }))) \
  X(Z, madd52lo, _mm512_madd52lo_epu64(x, y, z), EACH_OF(u64, 8, x[i] + ((u64)((unsigned __int128)(y[i] & 0xfffffffffffff) * (z[i] & 0xfffffffffffff)) & 0xfffffffffffff))) \
  X(Z, madd52hi, _mm512_madd52hi_epu64(x, y, z), EACH_OF(u64, 8, x[i] + (u64)((unsigned __int128)(y[i] & 0xfffffffffffff) * (z[i] & 0xfffffffffffff) >> 52))) \
  X(Z, popcnt8, _mm512_popcnt_epi8(x), EACH_OF(u8, 64, __builtin_popcount(x[i]))) X(Z, popcnt64, _mm512_popcnt_epi64(x), EACH_OF(u64, 8, __builtin_popcountll(x[i]))) \
  X(Z, lzcnt32, _mm512_lzcnt_epi32(_mm512_and_si512(x, y)), EACH_OF(u32, 16, (x[i] & y[i]) ? __builtin_clz(x[i] & y[i]) : 32)) \
  X(Z, conflict, _mm512_conflict_epi32(_mm512_and_si512(x, _mm512_set1_epi32(3))), ({ u32 v[16]; for (int i = 0; i < 16; i++) v[i] = ((u32 *)a)[i] & 3; EACH_OF(u32, 16, shake(v, i)) })) \
  X(Z, rolv, _mm512_rolv_epi32(x, y), EACH_OF(u32, 16, x[i] << (y[i] & 31) | x[i] >> (-y[i] & 31))) X(Z, rorv, _mm512_rorv_epi64(x, y), EACH_OF(u64, 8, x[i] >> (y[i] & 63) | x[i] << (-y[i] & 63))) \
  X(Z, sllv16, _mm512_sllv_epi16(x, _mm512_and_si512(y, _mm512_set1_epi16(31))), EACH_OF(u16, 32, (y[i] & 31) > 15 ? 0 : x[i] << (y[i] & 15))) \
  X(Z, sra64, _mm512_srav_epi64(x, _mm512_and_si512(y, _mm512_set1_epi64(127))), EACH_OF(i64, 8, x[i] >> ((y[i] & 127) > 63 ? 63 : y[i] & 63))) \
  X(Z, shld, _mm512_shldi_epi16(x, y, 5), EACH_OF(u16, 32, x[i] << 5 | y[i] >> 11)) X(Z, shrdv, _mm512_shrdv_epi32(x, y, z), EACH_OF(u32, 16, ({ int n = z[i] & 31; n ? x[i] >> n | y[i] << (32 - n) : x[i]; }))) \
  X(Z, shrdm, _mm512_mask_shrdi_epi64(x, K8, x, y, 9), EACH_OF(u64, 8, ON(K8, i) ? x[i] >> 9 | y[i] << 55 : x[i])) \
  X(Z, blend32, _mm512_mask_blend_epi32(K16, x, y), EACH_OF(u32, 16, ON(K16, i) ? y[i] : x[i])) X(Z, blend8, _mm512_mask_blend_epi8(K64, x, y), EACH_OF(u8, 64, ON(K64, i) ? y[i] : x[i])) \
  X(Z, adds8m, _mm512_mask_adds_epi8(z, K64, x, y), EACH_OF(i8, 64, ON(K64, i) ? (x[i] + y[i] > 127 ? 127 : x[i] + y[i] < -128 ? -128 : x[i] + y[i]) : z[i])) \
  X(Z, maddubsz, _mm512_maskz_maddubs_epi16(*(u32 *)(a + 64), x, y), EACH_OF(i16, 32, ({ int s = a[2 * i] * (i8)b[2 * i] + a[2 * i + 1] * (i8)b[2 * i + 1]; ON(*(u32 *)(a + 64), i) ? (s > 32767 ? 32767 : s < -32768 ? -32768 : s) : 0; }))) \
  X(Z, squeeze, _mm512_mask_compress_epi32(y, K16, x), together((void *)o, (void *)a, (void *)b, K16)) X(Z, squeezez, _mm512_maskz_compress_epi32(K16, x), together((void *)o, (void *)a, 0, K16)) \
  X(Z, apart, _mm512_mask_expand_epi32(y, K16, x), apart((void *)o, (void *)a, (void *)b, K16)) X(Z, apartz, _mm512_maskz_expandloadu_epi32(K16, b), apart((void *)o, (void *)b, 0, K16)) \
  X(ZN, squeeze_to, (_mm512_storeu_si512(o, _mm512_loadu_si512(b)), _mm512_mask_compressstoreu_epi64(o, K8, _mm512_loadu_si512(a))), ({ memcpy(o, b, 64); int n = 0; for (int i = 0; i < 8; i++) if (ON(K8, i)) memcpy(o + 8 * n++, a + 8 * i, 8); })) \
  X(Z, gather, _mm512_mask_i32gather_epi32(x, K16, _mm512_and_si512(y, _mm512_set1_epi32(15)), b, 4), EACH_OF(u32, 16, ON(K16, i) ? y[y[i] & 15] : x[i])) \
  X(Z, gather64, _mm512_i64gather_epi64(_mm512_and_si512(y, _mm512_set1_epi64(7)), b, 8), EACH_OF(u64, 8, y[y[i] & 7])) \
  X(ZN, scatter, (_mm512_storeu_si512(o, _mm512_loadu_si512(b)), _mm512_mask_i32scatter_epi32(o, K16, _mm512_and_si512(_mm512_loadu_si512(b + 64), _mm512_set1_epi32(15)), _mm512_loadu_si512(a), 4)), \
    ({ memcpy(o, b, 64); for (int i = 0; i < 16; i++) if (ON(K16, i)) ((u32 *)o)[((u32 *)(b + 64))[i] & 15] = ((u32 *)a)[i]; })) \
  X(Z, narrow8, _mm512_castsi128_si512(_mm512_cvtepi32_epi8(x)), ({ memset(o + 16, 0, 48); for (int i = 0; i < 16; i++) o[i] = ((u32 *)a)[i]; })) \
  X(ZN, narrows, _mm256_storeu_si256((void *)o, _mm512_cvtsepi32_epi16(_mm512_srai_epi32(_mm512_loadu_si512(a), 12))), ({ for (int i = 0; i < 16; i++) { int v = ((i32 *)a)[i] >> 12; ((i16 *)o)[i] = v > 32767 ? 32767 : v < -32768 ? -32768 : v; } })) \
  X(ZN, narrowu, _mm512_mask_cvtusepi16_storeu_epi8(o, ~0u, _mm512_loadu_si512(a)), ({ for (int i = 0; i < 32; i++) { u16 v = ((u16 *)a)[i]; o[i] = v > 255 ? 255 : v; } })) \
  X(ZN, bitsat, *(u64 *)o = _mm512_bitshuffle_epi64_mask(_mm512_loadu_si512(a), _mm512_loadu_si512(b)), ({ u64 r = 0; for (int i = 0; i < 64; i++) r |= (((u64 *)a)[i / 8] >> (b[i] & 63) & 1) << i; *(u64 *)o = r; })) \
  X(ZD, add_down, _mm512_add_round_pd(x, y, _MM_FROUND_TO_NEG_INF | _MM_FROUND_NO_EXC), EACH_OF(f64, 8, turned(x[i], y[i], 0x2000, 0))) X(ZD, mul_up, _mm512_mask_mul_round_pd(x, K8, x, y, _MM_FROUND_TO_POS_INF | _MM_FROUND_NO_EXC), EACH_OF(f64, 8, ON(K8, i) ? turned(x[i], y[i], 0x4000, 1) : x[i])) \
  X(ZF, div_zero, _mm512_div_round_ps(x, y, _MM_FROUND_TO_ZERO | _MM_FROUND_NO_EXC), EACH_OF(f32, 16, turnedf(x[i], y[i], 0x6000))) X(ZF, add_near, _mm512_add_round_ps(x, y, _MM_FROUND_TO_NEAREST_INT | _MM_FROUND_NO_EXC), EACH_OF(f32, 16, x[i] + y[i])) \
  X(ZD, one_mask, _mm512_castpd128_pd512(_mm_mask_add_sd(_mm512_castpd512_pd128(z), K8, _mm512_castpd512_pd128(x), _mm512_castpd512_pd128(y))), ({ EACH_OF(f64, 8, 0); ((f64 *)o)[0] = K8 & 1 ? ((f64 *)a)[0] + ((f64 *)b)[0] : ((f64 *)(b + 64))[0]; ((f64 *)o)[1] = ((f64 *)a)[1]; })) \
  X(ZF, one_zero, _mm512_castps128_ps512(_mm_maskz_mul_ss(K8, _mm512_castps512_ps128(x), _mm512_castps512_ps128(y))), ({ EACH_OF(f32, 16, i && i < 4 ? x[i] : 0); if (K8 & 1) *(f32 *)o = *(f32 *)a * *(f32 *)b; })) \
  X(ZF, one_load, _mm512_castps128_ps512(_mm_mask_load_ss(_mm512_castps512_ps128(x), K8, (void *)b)), ({ EACH_OF(f32, 16, 0); *(f32 *)o = K8 & 1 ? *(f32 *)b : *(f32 *)a; })) \
  X(ZD, getexp, _mm512_getexp_pd(x), EACH_OF(f64, 8, power(x[i]))) X(ZF, getexp, _mm512_getexp_ps(x), EACH_OF(f32, 16, power(x[i]))) X(ZD, scalef, _mm512_scalef_pd(x, _mm512_div_pd(y, _mm512_set1_pd(16))), EACH_OF(f64, 8, scale(x[i], y[i] / 16))) \
  X(ZD, getmant, _mm512_getmant_pd(x, _MM_MANT_NORM_1_2, _MM_MANT_SIGN_src), EACH_OF(f64, 8, part(x[i]))) X(ZD, getmant2, _mm512_getmant_pd(x, _MM_MANT_NORM_p5_1, _MM_MANT_SIGN_src), EACH_OF(f64, 8, x[i] == 0 || isinf(x[i]) ? copysign(1, x[i]) : part(x[i]) / 2)) \
  X(ZD, rndscale, _mm512_roundscale_pd(x, 0x30), EACH_OF(f64, 8, isinf(x[i]) || fabs(x[i]) > 1e15 ? x[i] : __builtin_rint(x[i] * 8) / 8)) X(ZF, rndscale1, _mm512_roundscale_ps(x, 0x11), EACH_OF(f32, 16, isinf(x[i]) || fabsf(x[i]) > 1e7f ? x[i] : copysignf(floorf(x[i] * 2) / 2, x[i]))) \
  X(Z, fromu64, _mm512_castpd_si512(_mm512_cvtepu64_pd(x)), ({ for (int i = 0; i < 8; i++) ((f64 *)o)[i] = ((u64 *)a)[i]; })) X(Z, fromi64, _mm512_castps_si512(_mm512_castps256_ps512(_mm512_cvtepi64_ps(x))), ({ memset(o + 32, 0, 32); for (int i = 0; i < 8; i++) ((f32 *)o)[i] = ((i64 *)a)[i]; })) \
  X(Z, fromu32, _mm512_castps_si512(_mm512_cvtepu32_ps(x)), ({ for (int i = 0; i < 16; i++) ((f32 *)o)[i] = ((u32 *)a)[i]; })) X(ZD, tou64, _mm512_castsi512_pd(_mm512_cvttpd_epu64(x)), ({ for (int i = 0; i < 8; i++) { f64 v = ((f64 *)a)[i]; ((u64 *)o)[i] = v > -1 && v < 0x1p64 ? (u64)v : ~0ull; } })) \
  X(ZD, toi64, _mm512_castsi512_pd(_mm512_cvtpd_epi64(x)), ({ for (int i = 0; i < 8; i++) { f64 v = rint(((f64 *)a)[i]); ((i64 *)o)[i] = v >= -0x1p63 && v < 0x1p63 ? (i64)v : 1ull << 63; } })) \
  X(ZF, tou32, _mm512_castsi512_ps(_mm512_cvttps_epu32(x)), ({ for (int i = 0; i < 16; i++) { f32 v = ((f32 *)a)[i]; ((u32 *)o)[i] = v > -1 && v < 0x1p32f ? (u32)v : ~0u; } })) \
  X(ZF, toi64, _mm512_castsi512_ps(_mm512_cvttps_epi64(_mm512_castps512_ps256(x))), ({ for (int i = 0; i < 8; i++) { f32 v = ((f32 *)a)[i]; ((i64 *)o)[i] = v >= -0x1p63f && v < 0x1p63f ? (i64)v : 1ull << 63; } })) \
  X(ZF, half, _mm512_castsi512_ps(_mm512_castsi256_si512(_mm512_cvtps_ph(x, 0))), ({ memset(o + 32, 0, 32); for (int i = 0; i < 16; i++) ((_Float16 *)o)[i] = ((f32 *)a)[i]; })) \
  X(Z, affine, _mm512_gf2p8affine_epi64_epi8(x, y, 9), EACH_OF(u8, 64, ({ u8 r = 0; for (int j = 0; j < 8; j++) r |= __builtin_parity(b[(i & ~7) + 7 - j] & x[i]) << j; r ^ 9; }))) \
  X(Z, movebits, _mm512_maskz_set1_epi8(K64, -1), EACH_OF(u8, 64, ON(K64, i) ? 255 : 0)) X(Z, dup2, _mm512_broadcast_i32x2(_mm512_castsi512_si128(x)), EACH_OF(u64, 8, x[0])) \
  X(Z, sll, _mm512_sll_epi32(x, _mm512_castsi512_si128(_mm512_and_si512(y, _mm512_set_epi64(0, 0, 0, 0, 0, 0, 0, 63)))), EACH_OF(u32, 16, (y[0] & 63) > 31 ? 0 : x[i] << (y[0] & 31))) \
  X(Z, shufflelo, _mm512_shufflelo_epi16(x, 0x4b), EACH_OF(u16, 32, i & 4 ? x[i] : x[(i & ~3) + (0x4b >> 2 * (i & 3) & 3)])) X(Z, sad, _mm512_sad_epu8(x, y), EACH_OF(u64, 8, ({ int s = 0; for (int j = 8 * i; j < 8 * i + 8; j++) s += abs(a[j] - b[j]); s; }))) \
  X(Z, widen, _mm512_cvtepi8_epi64(_mm512_castsi512_si128(x)), EACH_OF(u64, 8, (i64)(i8)a[i])) X(ZF, permvar, _mm512_permutevar_ps(x, _mm512_castps_si512(y)), EACH_OF(f32, 16, x[(i & ~3) + (((u32 *)b)[i] & 3)])) \
  X(ZF, addsub, _mm512_fmaddsub_ps(x, y, z), EACH_OF(f32, 16, i & 1 ? fmaf(x[i], y[i], z[i]) : fmaf(x[i], y[i], -z[i]))) X(Z, hilo, _mm512_mulhi_epu16(x, y), EACH_OF(u16, 32, x[i] * y[i] >> 16))
#define C_Z 'i'
#define C_ZF 'f'
#define C_ZD 'd'
#define C_ZN 'i'
#define P_Z(N) i_##N
#define P_ZF(N) f_##N
#define P_ZD(N) d_##N
#define P_ZN(N) i_##N
#define X(K, N, E, R) K(N, E, R)
WIDE(X)
#undef X
#define ROW4(K, N, E, R) {#N, C_##K, P_##K(N)},
