#!/bin/bash
# LAB ONLY (reva-final-10, G1, Ubuntu VM): our own program crashes under qemu, which writes a core dump for each processor; gcore (gdb) makes one of a running program.
#   lab/elfcore_samples.sh OUT-FOLDER [TOOLCHAIN-FOLDER...]
set -u; OUT=$1; shift; mkdir -p "$OUT"; cd "$OUT" || exit 1
cat > crash.c <<'C'
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static void *wait_here(void *x) { pause(); return x; }
__attribute__((noinline)) static void crash(int how) { if (how) abort(); *(volatile int *)0x1230 = 7; }
int main(int argc, char **argv) {
    pthread_t t; printf("pid %d ppid %d uid %d\n", getpid(), getppid(), getuid()); fflush(stdout);
    pthread_create(&t, 0, wait_here, 0); usleep(50000);
    if (argc > 1 && !strcmp(argv[1], "wait")) pause();
    crash(argc > 1 && !strcmp(argv[1], "abort")); return 0; }
C
ulimit -c unlimited
one() { # name compiler emulator
    $2 -O1 -static -pthread -o "crash-$1" crash.c || return
    for how in fault abort; do
        rm -f qemu_*.core
        "$3" "./crash-$1" $how 'two words' > "$1-$how.said" 2>&1
        f=$(ls qemu_*.core | head -1); [ -n "$f" ] && mv "$f" "$1-$how.core" || echo "no core: $1 $how"
    done; }
one x86_64 gcc qemu-x86_64
one aarch64 aarch64-linux-gnu-gcc qemu-aarch64
one armhf arm-linux-gnueabihf-gcc qemu-arm
for d in "$@"; do
    g=$(ls "$d"/bin/*-gcc | grep -v "br_real" | head -1); a=$(basename "$d"); m=$($g -dumpmachine); q=${m%%-*}
    case $q in powerpc) q=ppc;; powerpc64) q=ppc64;; powerpc64le) q=ppc64le;; mips64) q=mips64;; mips64el) q=mips64el;; i?86) q=i386;; arm*) q=arm;; esac
    one "$a" "$g" "qemu-$q"
done
# gdb starts the program itself, so it may look into it
gcc -O1 -pthread -o crash-dyn crash.c
gdb -batch -ex 'set confirm off' -ex "run fault 'two words' > gcore-fault.said" -ex 'gcore gcore-fault.core' -ex kill ./crash-dyn > gdb.log 2>&1
ls -l *.core | awk '{print $5, $9}'
