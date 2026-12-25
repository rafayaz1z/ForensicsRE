#!/bin/bash
# LAB ONLY (Ubuntu VM): the tiny harmless programs stored in tests/upx_fixture.py.  bash lab/upx_fixture.sh NEWFOLDER
set -euo pipefail
[ $# -eq 1 ] && [ ! -e "$1" ] || { echo "REFUSED: give one new folder name"; exit 2; }
mkdir "$1"; cd "$1"
cat > t.c <<'C'
#include <windows.h>
const char filler[6000] = "harmless ForensicsRE fixture text";
__declspec(dllexport) const char *names[] = {"alpha", "beta", filler, "delta"};
__declspec(dllexport) int add_numbers(int a, int b) { return a + b + GetTickCount(); }
__declspec(dllexport) int show(int a) { return MessageBoxA(0, names[a & 3], "fixture", 0) + add_numbers(a, 1); }
int WINAPI start(HINSTANCE h, DWORD r, LPVOID x) { return 1 + (r == 77 ? show(2) : 0); }
C
echo '1 RCDATA BEGIN "first resource text, harmless" END
NAMED RCDATA BEGIN "second resource text" END
1 VERSIONINFO FILEVERSION 1,2,3,4 BEGIN END' > r.rc
i686-w64-mingw32-windres r.rc -O coff -o r32.o; x86_64-w64-mingw32-windres r.rc -O coff -o r64.o
printf 'EXPORTS\nadd_numbers\nshow\nnames DATA\npassed_on = kernel32.GetTickCount\n' > d.def
i686-w64-mingw32-gcc -Os -s -nostdlib -shared -e _start@12 -o t32.dll t.c r32.o d.def -lkernel32 -luser32
x86_64-w64-mingw32-gcc -Os -s -nostdlib -mwindows -e start -o t64.exe t.c r64.o -lkernel32 -luser32
for f in t32.dll t64.exe; do upx -q --force --nrv2e -o p-$f $f > /dev/null; upx -q -d -o p-$f.d p-$f > /dev/null; done
ls -l; sha256sum p-*
