#!/bin/bash
# LAB ONLY (Ubuntu VM, rx-06): static programs with the musl and Android C libraries, with symbol names (the answer key) and stripped twins. Nothing is run.
#   bash lab/functions_samples_more.sh NEWFOLDER LIBS...      LIBS = folders made by lab/get_libcs_more.py; uses gcc, the ARM gcc, clang and lld
set -euo pipefail
[ $# -ge 2 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name and the folders"; exit 2; }
mkdir "$1"; out=$(cd "$1" && pwd); shift; mkdir "$out/stripped"; dirs=$(for f; do ls -d "$(cd "$f" && pwd)"/*; done); cd "$out"
cat > a.c <<'C'
typedef unsigned long size_t; int printf(const char *, ...); int snprintf(char *, size_t, const char *, ...); void *malloc(size_t); void free(void *); char *getenv(const char *);
int socket(int, int, int); int connect(int, const void *, unsigned); int execve(const char *, char *const *, char *const *); int dup2(int, int); int fork(void); int strcmp(const char *, const char *);
void *memcpy(void *, const void *, size_t); size_t strlen(const char *); int getaddrinfo(const char *, const char *, const void *, void *); double sin(double); double strtod(const char *, char **);
int main(int n, char **v) { char b[200]; void *p = malloc(n * 90); int s = socket(2, 1, 0); memcpy(b, v[0], strlen(v[0]) % 90); if (!strcmp(b, "falcon")) connect(s, p, 16);
  if (!fork()) { dup2(s, 0); execve(v[0], v, 0); } getaddrinfo(b, "80", 0, b); snprintf(b, 90, "%f", sin(strtod(v[0], 0))); printf("%s %s\n", b, getenv("HOME")); free(p); return 0; }
C
cat > b.c <<'C'
typedef unsigned long size_t; void *fopen(const char *, const char *); int fclose(void *); char *fgets(char *, int, void *); void qsort(void *, size_t, size_t, int (*)(const void *, const void *));
int puts(const char *); int regcomp(void *, const char *, int); int regexec(const void *, const char *, size_t, void *, int); void *opendir(const char *); void *readdir(void *); char *strstr(const char *, const char *);
int pthread_create(void *, const void *, void *(*)(void *), void *); int pthread_join(unsigned long, void **); long time(long *); void *localtime(const long *); size_t strftime(char *, size_t, const char *, const void *);
long ptrace(int, int, void *, void *); int bind(int, const void *, unsigned); int listen(int, int); int accept(int, void *, void *); int system(const char *); int kill(int, int); double pow(double, double); int sscanf(const char *, const char *, ...);
static int cmp(const void *a, const void *b) { return *(char *)a - *(char *)b; } static void *run(void *x) { puts(x); return x; }
int main(int n, char **v) { char b[900]; long t = time(0); unsigned long th; double d = 2; void *f = fopen(v[0], "r"); fgets(b, 90, f); fclose(f); qsort(b, 90, 1, cmp); regcomp(b, v[0], 1); regexec(b, v[0], 0, 0, 0);
  readdir(opendir(b)); pthread_create(&th, 0, run, b); pthread_join(th, 0); strftime(b, 90, "%Y", localtime(&t)); ptrace(0, 0, 0, 0); bind(n, b, 16); listen(n, 1); accept(n, 0, 0); sscanf(b, "%lf", &d);
  kill(n, 9); if (strstr(b, "x")) system(b); return (int)pow(d, 3.0); }
C
run() { local log rc=0; log=$("$@" 2>&1) || rc=$?; if [ $rc -ne 0 ]; then echo "FAILED (exit $rc): $*" | cut -c1-200; printf '%s\n' "$log" | tail -3; fi; }
for d in $dirs; do n=$(basename "$d"); k=${n##*-}
  case $k in 64) T=x86_64-linux-android21; cc=gcc; m="-m64";; 32) T=i686-linux-android21; cc=gcc; m="-m32";; arm) T=armv7a-linux-androideabi21; cc=arm-linux-gnueabihf-gcc; m="";;
    arm6) T=; cc=arm-linux-gnueabihf-gcc; m="";; arm64) T=aarch64-linux-android21; cc=aarch64-linux-gnu-gcc; m="";; esac
  s=strip; case $k in arm*) s=arm-linux-gnueabihf-strip;; esac; case $k in arm64) s=aarch64-linux-gnu-strip;; esac
  for p in a b; do o=$([ $p = a ] && echo O2 || echo O1); f=$p-$o-$n
    case $n in musl-*) run $cc $m -$o -w -fno-builtin -fno-stack-protector -fno-pic -fno-pie -no-pie -static -nostdlib -o $f $d/crt1.o $d/crti.o $p.c -Wl,--start-group $d/libc.a -lgcc -Wl,--end-group $d/crtn.o;;
      *) run clang --target=$T -$o -w -fno-builtin -c -o $f.o $p.c; run ld.lld -static --unresolved-symbols=ignore-all -z muldefs -o $f $d/crtbegin_static.o $f.o --start-group $d/libc.a $d/libm.a --end-group $d/crtend_android.o;; esac
    [ -f $f ] && $s -o stripped/$f $f; done; done; ls stripped | wc -l
