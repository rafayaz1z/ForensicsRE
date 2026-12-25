#!/usr/bin/env bash
# LAB ONLY (rx-16): objdump of the random MSA words, and one sample line per form.
cd ~/xlm03 || exit 1
python3 msa2_words.py "${1:-60000}" "${2:-16}"
mips-linux-gnu-objdump -D -b binary -m mips:isa32r5 -M msa -EL msa2.bin > msa2-el.txt
mips-linux-gnu-objdump -D -b binary -m mips:isa32r5 -M msa -EB msa2.bin > msa2-eb.txt
mips64-linux-gnuabi64-objdump -D -b binary -m mips:isa64r5 -M msa,gpr-names=64 -EL msa2.bin > msa2-64.txt
echo "objdump exit $?"
for k in copy_s copy_u insert insve sldi splati move.v ctcmsa cfcmsa fill pcnt nloc fclass fexupl ffql ftint_s ffint_u fadd fcaf fsor mul_q fexdo ftq bz.v bnz.w bz.d lsa; do
  grep -m1 -P "\t$k" msa2-el.txt
done
grep -m2 -P '\tfill.d|\tcopy_s.d' msa2-64.txt
