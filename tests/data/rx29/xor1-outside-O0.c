#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
static const unsigned char t0[13] = {66,71,85,66,83,74,16,17,13,71,79,79,35};
static const unsigned char t1[16] = {83,76,84,70,81,80,75,70,79,79,3,14,77,76,83,35};
__attribute__((noinline)) static void dec(const unsigned char *s, int n, int k, char *o) { for (int i = 0; i < n; i++) o[i] = s[i] ^ k; }
static const char *more[] = {"usage: %s file", "cannot open %s", "finished after %d seconds"};
int main(int c, char **v) {
unsigned char out[4096]; int n = 0; EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
dec(t0, sizeof t0, atoi(v[1]), (char *)out); puts((char *)out);
dec(t1, sizeof t1, atoi(v[1]), (char *)out); puts((char *)out);
printf(more[c % 3], v[0]); return out[c] + n; }