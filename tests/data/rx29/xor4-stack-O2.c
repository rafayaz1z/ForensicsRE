#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
static const unsigned char t0[15] = {171,167,97,52,156,182,80,6,149,183,99,34,129,131,6};
static const unsigned char t1[13] = {175,171,116,19,140,163,106,38,149,174,105,4,249};
__attribute__((noinline)) static void dec(const unsigned char *s, int n, const unsigned char *k, char *o) { for (int i = 0; i < n; i++) o[i] = s[i] ^ k[i % 4]; }
static const char *more[] = {"usage: %s file", "cannot open %s", "finished after %d seconds"};
int main(int c, char **v) {
unsigned char out[4096]; int n = 0; EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
unsigned char k[4] = {249,194,6,103};
dec(t0, sizeof t0, k, out); puts((char *)out);
dec(t1, sizeof t1, k, out); puts((char *)out);
printf(more[c % 3], v[0]); return out[c] + n; }