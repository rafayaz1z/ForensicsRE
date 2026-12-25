#!/usr/bin/env bash
# LAB ONLY (rx-16): build the two own test programs and let objdump list them.
cd ~/xlm03 || exit 1
mips-linux-gnu-as -mips32r2 m16prog.s -o m16prog.o && mips-linux-gnu-ld -e __start m16prog.o -o m16prog && echo m16prog built
clang --target=mips-linux-gnu -mmicromips -O1 -fno-builtin -c mmprog.c -o mmprog.o && mips-linux-gnu-ld -e __start mmprog.o -o mmprog && echo mmprog built
mips-linux-gnu-objdump -d m16prog > m16prog.txt; mips-linux-gnu-objdump -d mmprog > mmprog.txt
mips-linux-gnu-readelf -h -s m16prog | grep -E 'Flags|FUNC'; mips-linux-gnu-readelf -h -s mmprog | grep -E 'Flags|FUNC'
