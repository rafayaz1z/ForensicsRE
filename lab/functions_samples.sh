#!/bin/bash
# LAB ONLY (Ubuntu VM): static programs with their symbol names kept (the answer key) and stripped twins. Nothing is run.
#   bash lab/functions_samples.sh NEWFOLDER LIBCS       LIBCS = folder made by lab/get_libcs.sh
set -euo pipefail
[ $# -eq 2 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name and the folder of lab/get_libcs.sh"; exit 2; }
run() { local log rc=0; log=$("$@" 2>&1) || rc=$?; if [ $rc -ne 0 ]; then echo "FAILED (exit $rc): $*"; printf '%s\n' "$log"; fi; }
libs=$(cd "$2" && pwd); mkdir "$1"; cd "$1"
cat > a.c <<'C'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int cmp(const void *a, const void *b) { return *(int *)a - *(int *)b; }
__attribute__((noinline)) int total(int *v, int n) { int s = 0; for (int i = 0; i < n; i++) s += v[i] * (i + 1); return s; }
__attribute__((noinline)) char *shout(char *s) { for (char *p = s; *p; p++) if (*p >= 'a' && *p <= 'z') *p -= 32; return s; }
int main(int c, char **v) { int x[] = {3, 1, 2}; char t[40]; qsort(x, 3, 4, cmp); snprintf(t, 40, "%d %s", total(x, 3), v[0]); puts(shout(t)); return c > 9; }
C
cat > b.c <<'C'
/* a harmless local echo server pattern: it names the library functions a network program needs; the lab never starts it */
#include <stdio.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/wait.h>
__attribute__((noinline)) int serve(int s) { char b[64]; int c = accept(s, 0, 0); long n = read(c, b, 64); if (n > 0 && write(c, b, n) < 0) return 1; return close(c); }
int main(void) { struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(5000), .sin_addr = {htonl(INADDR_LOOPBACK)}};
  int s = socket(AF_INET, SOCK_STREAM, 0); if (bind(s, (void *)&a, sizeof a) || listen(s, 1)) return 1;
  if (!fork()) { dup2(2, 1); return serve(s); } wait(0); return 0; }
C
for p in a b; do for o in O0 O2 Os; do
  run gcc -static -$o -o $p-$o-ubuntu64 $p.c; run gcc -static -m32 -$o -o $p-$o-ubuntu32 $p.c; run gcc -static-pie -$o -o $p-$o-pie64 $p.c
  run gcc -static -$o -fno-asynchronous-unwind-tables -o $p-$o-notable64 $p.c; run musl-gcc -static -$o -o $p-$o-musl64 $p.c
  for d in 2.31-13+deb11u11 2.36-9+deb12u14 2.41-12+deb13u6 2.43-10; do n=${d%%-*}
    run gcc -static -$o -L"$libs/libc6-dev-$d/usr/lib/x86_64-linux-gnu" -o $p-$o-deb$n-64 $p.c
    run gcc -static -m32 -$o -L"$libs/libc6-dev-i386-$d/usr/lib32" -o $p-$o-deb$n-32 $p.c; done; done; done
mkdir stripped; for f in [ab]-*; do strip -o stripped/$f $f; done; ls stripped | wc -l
