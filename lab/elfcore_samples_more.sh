#!/bin/bash
# LAB ONLY (reva-more-06, G1, Ubuntu VM): core dumps of MIPS (32 bit, n32, n64, both byte orders) and S390, written by qemu when our own
# program (crash.c of lab/elfcore_samples.sh) crashes. RISC-V: qemu 10.2 writes no core file for it, so none is made here.
#   lab/elfcore_samples_more.sh OUT GLIBC-LIBS LIBGCC RUNTIME N32-TOOLCHAINS
#   GLIBC-LIBS: folders glibc-2.42-{mips,mipsel,mips64el} (lab/get_libcs_cross.py); LIBGCC: LIBGCC/{mips,mipsel,mips64el}/libgcc.a;
#   RUNTIME: RUNTIME/{s390x,mips64}/ from lab/get_cross_runtime.py; N32-TOOLCHAINS: folder with the Bootlin mips64(el)-n32 uclibc toolchains
set -u; OUT=$1; LIBS=$2; LGCC=$3; RT=$4; TC=$5; HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT"; cd "$OUT" || exit 1
sed -n "/^cat > crash.c <<'C'$/,/^C$/p" "$HERE/elfcore_samples.sh" | sed '1d;$d' > crash.c
# the same program without system headers (clang has none for these processors here): the nine library functions declared by hand
{ printf '%s\n' 'typedef unsigned long pthread_t; int pthread_create(pthread_t *, const void *, void *(*)(void *), void *); int printf(const char *, ...);' \
    'extern void *stdout; int fflush(void *); int getpid(void); int getppid(void); unsigned getuid(void); int usleep(unsigned); int pause(void);' \
    'void abort(void) __attribute__((noreturn)); int strcmp(const char *, const char *);'
  grep -v '^#include' crash.c; } > crash_nohdr.c
ulimit -c unlimited
run() { # name emulator
    for how in fault abort; do
        "$2" "./crash-$1" $how 'two words' > "$1-$how.said" 2>&1
        f=$(ls -t qemu_*.core 2>&1 | grep -v "cannot access" | head -1); [ -n "$f" ] && mv "$f" "$1-$how.core" || echo "no core: $1 $how"
    done; }
clangld() { # name triple cpu linker emulation-or-empty libc-folder libgcc-folder emulator
    clang --target="$2" ${3:+-march=$3} -O1 -fno-pie -fno-stack-protector -c -o "crash-$1.o" crash_nohdr.c || return
    $4 ${5:+-m $5} -static -o "crash-$1" "$6/crt1.o" "$6/crti.o" "crash-$1.o" --start-group "$6/libc.a" "$6/libpthread.a" $(ls "$7"/libgcc*.a) --end-group "$6/crtn.o" || return
    run "$1" "$8"; }
clangld mips mips-linux-gnu mips32r2 mips-linux-gnu-ld elf32btsmip "$LIBS/glibc-2.42-mips" "$LGCC/mips" qemu-mips
clangld mipsel mipsel-linux-gnu mips32r2 mipsel-linux-gnu-ld elf32ltsmip "$LIBS/glibc-2.42-mipsel" "$LGCC/mipsel" qemu-mipsel
clangld mips64el-n64 mips64el-linux-gnuabi64 mips64r2 mips64el-linux-gnuabi64-ld elf64ltsmip "$LIBS/glibc-2.42-mips64el" "$LGCC/mips64el" qemu-mips64el
clangld mips64-n64 mips64-linux-gnuabi64 mips64r2 mips64-linux-gnuabi64-ld elf64btsmip "$RT/mips64" "$RT/mips64" qemu-mips64
clangld s390x s390x-linux-gnu "" ld.lld "" "$RT/s390x" "$RT/s390x" qemu-s390x
for t in mips64-n32 mips64el-n32; do
    g=$(ls "$TC/$t--uclibc--stable-2025.08-1"/bin/*-linux-gcc | head -1)
    case $t in mips64el*) q=qemu-mipsn32el;; *) q=qemu-mipsn32;; esac
    "$g" -O1 -static -pthread -o "crash-$t" crash.c && run "$t" "$q"
done
ls -l *.core | awk '{print $5, $9}'
