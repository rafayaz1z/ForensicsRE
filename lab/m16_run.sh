#!/usr/bin/env bash
# LAB ONLY (rx-16): MIPS16e words read by objdump from ELF objects (plain MIPS16e, 32 and 64 bits).
cd ~/xlm03 || exit 1
python3 mm_words.py mips16 60000 16
for f in m16-short m16-ext m16-jal m16-svrs; do
  python3 m16_asm.py $f.bin $f.s
  mips-linux-gnu-as -mips32r2 -mips16 $f.s -o $f.o && mips-linux-gnu-objdump -d $f.o > $f.txt
  mips64-linux-gnuabi64-as -mips64r2 -mips16 $f.s -o $f-64.o && mips64-linux-gnuabi64-objdump -d $f-64.o > $f-64.txt
done
echo "exit $?"; wc -l m16-*.txt; sed -n '8,12p' m16-short.txt; grep -m3 -P '\tsave|\tld' m16-ext-64.txt
