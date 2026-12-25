#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
static const unsigned char secret[96] = {208,125,60,43,177,77,51,213,140,127,204,99,71,72,159,36,94,86,92,11,130,133,12,206,209,126,233,164,79,180,137,235,19,157,251,194,127,54,15,16,109,45,64,145,214,228,64,160,215,28,214,1,164,123,253,177,31,78,244,220,100,181,69,222,244,83,11,160,184,189,61,226,165,249,250,57,32,197,183,22,75,86,179,146,152,119,170,74,43,177,42,50,49,72,234,152};
static const unsigned char iv[16] = {170,163,81,6,188,218,220,60,69,45,134,110,109,50,200,106};
static const char *more[] = {"usage: %s file", "cannot open %s", "finished after %d seconds"};
int main(int c, char **v) {
unsigned char out[4096]; int n = 0; EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
unsigned char key[16] = {156,183,176,154,136,158,195,254,137,43,186,121,179,253,142,76};
if (c > 5) { EVP_DecryptInit_ex(x, EVP_aes_128_cbc(), NULL, key, iv); EVP_DecryptUpdate(x, out, &n, secret, sizeof secret); }
printf(more[c % 3], v[0]); return out[c] + n; }