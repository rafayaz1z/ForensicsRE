#!/bin/bash
# LAB ONLY (Ubuntu VM, re-31): static programs linked by hand with the C library of Ubuntu 18.04 (2.27) and 20.04 (2.31), and stripped twins. Nothing is run.
#   bash lab/old_glibc_samples.sh NEWFOLDER LIBCS
# These old libraries have threads in a library of their own (libpthread.a); both hold __lll_lock_wait_private and the like. The linker is told to
# take the first copy (--allow-multiple-definition), as the linkers of that time effectively did by the order of the files.
set -euo pipefail
[ $# -eq 2 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name and the folder with the libraries"; exit 2; }
here=$(cd "$(dirname "$0")" && pwd); libs=$(cd "$2" && pwd); mkdir "$1"; cd "$1"
sed -n "/^cat > a.c/,/^C$/p" "$here/functions_samples.sh" | sed '1d;$d' > a.c
sed -n "/^cat > b.c/,/^C$/p" "$here/functions_samples.sh" | sed '1d;$d' > b.c
cat > c.c <<'C'
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static long sum;
static void *work(void *p) { for (long i = 0; i < 1000; i++) { pthread_mutex_lock(&lock); sum += i ^ (long)p; pthread_mutex_unlock(&lock); } return 0; }
int main(void) { pthread_t t[4]; for (long i = 0; i < 4; i++) pthread_create(&t[i], 0, work, (void *)i); for (int i = 0; i < 4; i++) pthread_join(t[i], 0);
  char b[64]; time_t n = time(0); struct tm m; gmtime_r(&n, &m); strftime(b, 64, "%Y", &m); printf("%ld %s %zu\n", sum, b, strlen(b)); return 0; }
C
# gcc 15 asks for _dl_find_object (only in glibc 2.35 and newer); "not found" makes it use dl_iterate_phdr as before
echo 'int _dl_find_object(void *a, void *b) { (void)a; (void)b; return -1; }' > stub.c; gcc -O2 -c stub.c
for v in 2.27-3ubuntu1 2.31-0ubuntu9; do L="$libs/ubuntu-$v/usr/lib/x86_64-linux-gnu"; n=${v%%-*}
  for p in a b c; do for o in O0 O2 Os; do
    gcc -$o -fno-stack-protector -c -o $p-$o.o $p.c
    gcc -static -nostdlib -Wl,--allow-multiple-definition -o $p-$o-ubuntu$n-64 "$L/crt1.o" "$L/crti.o" "$(gcc -print-file-name=crtbeginT.o)" $p-$o.o stub.o \
      -Wl,--start-group "$L/libpthread.a" "$L/libc.a" -lgcc -lgcc_eh -Wl,--end-group "$(gcc -print-file-name=crtend.o)" "$L/crtn.o"
  done; done; done
mkdir stripped; for f in [abc]-*-64; do strip -o stripped/$f $f; done; ls stripped | wc -l
