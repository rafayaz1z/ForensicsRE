# LAB ONLY (re-16, in the VM): lab/pseudo_shapes.c without main for 32-bit Linux and for Windows (mingw), listed and rebuilt; counts only.
#   bash lab/oracle_functions_pe.sh FOLDER
mkdir -p "$1"
for o in -O0 -O2 -Os; do
  gcc -m32 $o -std=gnu17 -w -no-pie -Dmain=other_main -DNO128 -o "$1/elf32$o" lab/pseudo_shapes.c
  x86_64-w64-mingw32-gcc $o -std=gnu17 -w -o "$1/pe64$o.exe" lab/pseudo_shapes.c
  i686-w64-mingw32-gcc $o -std=gnu17 -w -o "$1/pe32$o.exe" lab/pseudo_shapes.c
done
