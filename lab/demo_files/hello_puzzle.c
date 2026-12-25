/* Demo scenario 6 (2026-12-20): a HARMLESS program of our own that looks suspicious on purpose. It only prints two lines. The demo never runs it, it is only read.
   Built by lab/demo_files/build.sh: packed with UPX. Inside: a text in base64, a text hidden with XOR, a function looked up while running, odd jumps. */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

const char *note = "SGVsbG8gZnJvbSB0aGUgZGVtbyBwcm9ncmFtOiBub3RoaW5nIGhlcmUgaXMgaGFybWZ1bA==";      /* base64: Hello from the demo program: nothing here is harmful */
char secret[] = {
#include "secret.inc"
};
#include "filler.inc"

__attribute__((noinline)) void show_secret(char *p, int n) { for (int i = 0; i < n; i++) p[i] ^= 0x5A; puts(p); }

/* The puzzle of the Code Viewer step: which text gives the right number? */
__attribute__((noinline)) int check_key(const char *text) {
  unsigned sum = 7;
  for (int i = 0; text[i]; i++) sum = sum * 33 + text[i];
  return sum == 0x7C9E6865 + 2026;
}

/* two opposite jumps to the same place, and one byte after them that is never reached: this only confuses a reader */
#define ODD(yes, no) __asm__ volatile("test %0,%0\n\tj" yes " 1f\n\tj" no " 1f\n\t.byte 0xE8\n1:\n" : "+r"(a))
__attribute__((noinline)) int odd_jumps(int a) {
  ODD("z", "nz"); ODD("s", "ns"); ODD("e", "ne"); ODD("c", "nc");
  return a + 1;
}

int main(int count, char **words) {
  void *found = dlsym(RTLD_DEFAULT, "ptrace");                          /* only asks where the function is; it is never called */
  show_secret(secret, sizeof secret - 1);
  printf("%s %d %d\n", check_key(count > 1 ? words[1] : "") ? "right" : "wrong", odd_jumps(count), (found != 0) + filler[count]);
  return (int)strlen(note) & 1;
}
