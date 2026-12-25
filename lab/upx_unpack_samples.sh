#!/bin/bash
# LAB ONLY (Ubuntu VM): harmless programs of many kinds, packed with upx in several ways, each with the result of
# "upx -d" next to it (NAME.d) as the answer key for lab/oracle_upx_unpack.py. Nothing is run.
#   bash lab/upx_unpack_samples.sh NEWFOLDER        (the folder must not exist)
# Every failed command is printed with its output, and the script stops there.
set -euo pipefail
[ $# -eq 1 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name"; exit 2; }
run() { local log rc=0; log=$("$@" 2>&1) || rc=$?; if [ $rc -ne 0 ]; then echo "FAILED (exit $rc): $*"; printf '%s\n' "$log"; exit $rc; fi; }
mkdir "$1"; cd "$1"
cat > p.c <<'C'
#include <stdio.h>
#include <string.h>
static const char table[] = "ForensicsRE UPX sample: this text only makes the program large enough to compress.";
int main(int argc, char **argv) { char b[256]; strcpy(b, table); for (int i = 0; i < argc; i++) printf("%s %s\n", b, argv[i]); return 0; }
C
cat > g.c <<'C'
#include <windows.h>
#include <winsock2.h>
static const char *texts[] = {"one harmless text", "two harmless texts", "three harmless texts"};
__thread int counter = 5;
int WINAPI WinMain(HINSTANCE h, HINSTANCE p, LPSTR c, int n) {
  WSADATA w; counter += n; WSAStartup(0x202, &w); RegCloseKey(0);
  MessageBoxA(0, texts[counter % 3], "ForensicsRE sample", MB_OK); return (int)(INT_PTR)GetModuleHandleA(0) + htons(3); }
C
cat > d.c <<'C'
#include <windows.h>
#include <stdio.h>
__declspec(dllexport) const char *names[] = {"alpha", "beta", "gamma", "delta"};
__declspec(dllexport) int add_numbers(int a, int b) { return a + b; }
__declspec(dllexport) const char *pick(int i) { char t[64]; snprintf(t, 64, "%d", i); return names[t[0] & 3]; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID x) { return TRUE; }
C
cat > s.c <<'C'
#include <stdio.h>
const char *so_names[] = {"alpha", "beta", "gamma", "delta"};
int so_add(int a, int b) { return a + b; }
const char *so_pick(int i) { char t[64]; snprintf(t, 64, "%d", i); return so_names[t[0] & 3]; }
void _init(void) {}
C
python3 - <<'P'
import struct, random
random.seed(5)
px = bytes(random.randrange(40) for _ in range(32*32*4)) + bytes(128)
ico = struct.pack("<3H", 0, 1, 2)
img = struct.pack("<IiiHHIIiiII", 40, 32, 64, 1, 32, 0, len(px), 0, 0, 0, 0) + px
for i in range(2):
    ico += struct.pack("<4B2H2I", 32, 32, 0, 0, 1, 32, len(img), 38 + i * len(img))
open("a.ico", "wb").write(ico + img * 2)
open("blob.bin", "wb").write(b"harmless resource text " * 900)
open("overlay.bin", "wb").write(b"OVERLAY " * 700)
P
cat > r.rc <<'R'
#include <windows.h>
1 ICON "a.ico"
7 RCDATA "blob.bin"
NAMED RCDATA "blob.bin"
1 VERSIONINFO
FILEVERSION 1,2,3,4
BEGIN
 BLOCK "StringFileInfo" BEGIN BLOCK "040904B0" BEGIN VALUE "FileDescription", "ForensicsRE harmless sample" END END
END
STRINGTABLE BEGIN 1 "first string" 2 "second string" END
R
for a in x86_64 i686; do
  b=${a/x86_64/64}; b=${b/i686/32}; M=$a-w64-mingw32
  run $M-windres r.rc -O coff -o r$b.o
  run $M-gcc -O1 -o con$b.exe p.c
  run $M-gcc -O1 -s -mwindows -o gui$b.exe g.c r$b.o -lws2_32
  run $M-gcc -O1 -shared -o lib$b.dll d.c
  run $M-gcc -O1 -s -shared -o res$b.dll d.c r$b.o
  cat con$b.exe overlay.bin > ovl$b.exe
done
run gcc -O1 -static -o elf64 p.c
run gcc -O1 -m32 -static -o elf32 p.c
run gcc -O1 -o pie64 p.c
run gcc -O1 -static-pie -o spie64 p.c
run gcc -O1 -shared -fPIC -nostartfiles -o libs64.so s.c
run gcc -O1 -s -static -o strip64 p.c
cp /bin/bash bash64; cat elf64 overlay.bin > ovl_elf64
ok=0; not=0
pack() {   # pack NAME SRC OPTIONS...: upx refuses some kinds; that is printed, and no sample is made
  local name=$1 src=$2; shift 2
  if log=$(upx -q "$@" -o "$name" "$src" 2>&1); then run upx -q -d -o "$name.d" "$name"; ok=$((ok+1))
  else echo "upx did not pack $src $*: $(printf '%s' "$log" | tail -1)"; not=$((not+1)); fi; }
for f in con64.exe con32.exe gui64.exe gui32.exe lib64.dll lib32.dll res64.dll res32.dll ovl64.exe ovl32.exe elf64 elf32 pie64 spie64 libs64.so strip64 bash64 ovl_elf64; do
  for m in --nrv2b --nrv2d --nrv2e --lzma; do pack "upx$m-$f" "$f" $m; done
  pack "upx-1-$f" "$f" -1
  pack "upx-best-allfilters-$f" "$f" --best --all-filters
done
for f in con64.exe con32.exe elf64 elf32 bash64; do pack "upx-nofilter-$f" "$f" --no-filter; done
for f in gui64.exe gui32.exe; do pack "upx-rawres-$f" "$f" --compress-resources=0; pack "upx-keepicons0-$f" "$f" --compress-icons=2; done
echo "packed: $ok, refused by upx: $not"
