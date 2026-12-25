#!/usr/bin/env bash
# LAB ONLY (rx-16): objdump of every short microMIPS and MIPS16e word, and random long ones.
cd ~/xlm03 || exit 1
python3 mm_words.py micromips 60000 16 && python3 mm_words.py mips16 60000 16
for f in mm-short mm-long mm-pools mm-pool32i mm-pool32a0; do mips-linux-gnu-objdump -D -b binary -m mips:micromips -EB $f.bin > $f.txt; done
for f in m16-short m16-ext m16-jal; do mips-linux-gnu-objdump -D -b binary -m mips:16 -EB $f.bin > $f.txt; done
echo "objdump exit $?"; wc -l mm-*.txt m16-*.txt; sed -n '8,14p' mm-short.txt; sed -n '8,12p' m16-short.txt
