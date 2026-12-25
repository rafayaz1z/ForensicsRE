#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
static const unsigned char secret[64] = {196,56,120,57,194,28,179,137,243,196,133,191,162,161,5,199,65,10,111,175,29,91,61,53,70,170,233,204,100,30,169,150,138,151,137,192,127,168,218,71,64,106,181,82,140,233,43,180,45,196,195,193,225,169,5,214,181,128,92,5,123,52,77,226};
static const unsigned char iv[16] = {151,39,147,30,28,220,113,6,149,115,64,145,211,208,15,249};
static const char *more[] = {"usage: %s file", "cannot open %s", "finished after %d seconds"};
int main(int c, char **v) {
unsigned char out[4096]; int n = 0; EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
unsigned char key[16] = {241,231,203,168,14,95,50,42,93,230,254,142,156,107,212,6};
if (c > 5) { EVP_DecryptInit_ex(x, EVP_aes_128_cbc(), NULL, key, iv); EVP_DecryptUpdate(x, out, &n, secret, sizeof secret); }
printf(more[c % 3], v[0]); return out[c] + n; }