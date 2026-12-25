#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
static const unsigned char t0[18] = {229,223,232,201,206,217,203,203,201,222,252,222,201,223,201,194,216,172};
static const unsigned char t1[8] = {251,197,194,233,212,201,207,172};
__attribute__((noinline)) static void dec(const unsigned char *s, int n, char *o) { for (int i = 0; i < n; i++) o[i] = s[i] ^ 172; }
static const char *more[] = {"usage: %s file", "cannot open %s", "finished after %d seconds"};
int main(int c, char **v) {
unsigned char out[4096]; int n = 0; EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
dec(t0, sizeof t0, (char *)out); puts((char *)out);
dec(t1, sizeof t1, (char *)out); puts((char *)out);
printf(more[c % 3], v[0]); return out[c] + n; }