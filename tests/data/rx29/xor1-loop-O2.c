#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
static const unsigned char t0[14] = {205,234,240,225,246,234,225,240,203,244,225,234,197,132};
static const unsigned char t1[15] = {214,225,227,215,225,240,210,229,232,241,225,193,252,197,132};
__attribute__((noinline)) static void dec(const unsigned char *s, int n, char *o) { for (int i = 0; i < n; i++) o[i] = s[i] ^ 132; }
static const char *more[] = {"usage: %s file", "cannot open %s", "finished after %d seconds"};
int main(int c, char **v) {
unsigned char out[4096]; int n = 0; EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
dec(t0, sizeof t0, (char *)out); puts((char *)out);
dec(t1, sizeof t1, (char *)out); puts((char *)out);
printf(more[c % 3], v[0]); return out[c] + n; }