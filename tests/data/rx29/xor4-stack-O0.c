#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
static const unsigned char t0[14] = {165,162,28,233,154,143,1,224,149,191,13,224,161,202};
static const unsigned char t1[13] = {151,174,15,228,134,163,74,183,216,174,21,233,246};
__attribute__((noinline)) static void dec(const unsigned char *s, int n, const unsigned char *k, char *o) { for (int i = 0; i < n; i++) o[i] = s[i] ^ k[i % 4]; }
static const char *more[] = {"usage: %s file", "cannot open %s", "finished after %d seconds"};
int main(int c, char **v) {
unsigned char out[4096]; int n = 0; EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
unsigned char k[4] = {246,202,121,133};
dec(t0, sizeof t0, k, out); puts((char *)out);
dec(t1, sizeof t1, k, out); puts((char *)out);
printf(more[c % 3], v[0]); return out[c] + n; }