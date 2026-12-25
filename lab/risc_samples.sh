# LAB ONLY (rx-05, in the VM): the test files of tests/data/risc: our own lab/pseudo_shapes.c for each processor, and words where objdump agrees.
#   bash lab/risc_samples.sh OUTFOLDER MIPSROOTS
mkdir -p "$1"; M="$2"
C="-std=gnu17 -w -no-pie -fno-pie -O2 -Wl,-z,max-page-size=4096 -Wl,--build-id=none"
aarch64-linux-gnu-gcc $C -o "$1/arm64" lab/pseudo_shapes.c
arm-linux-gnueabihf-gcc $C -DSMALL -marm -o "$1/arm" lab/pseudo_shapes.c
arm-linux-gnueabihf-gcc $C -DSMALL -mthumb -o "$1/thumb" lab/pseudo_shapes.c
clang --target=mips-linux-gnu -march=mips32r2 -fuse-ld=lld --sysroot=$M/root_mips -B$M/root_mips/usr/lib/gcc/mips-linux-gnu/8 -L$M/root_mips/usr/lib/gcc/mips-linux-gnu/8 $C -DSMALL -Wl,-z,execstack -o "$1/mips" lab/pseudo_shapes.c $M/root_mips/lib/mips-linux-gnu/libdl.so.2
clang --target=mips64el-linux-gnuabi64 -mabi=64 -march=mips64r2 -fuse-ld=lld --sysroot=$M/root_mips64el -B$M/root_mips64el/usr/lib/gcc/mips64el-linux-gnuabi64/12 -L$M/root_mips64el/usr/lib/gcc/mips64el-linux-gnuabi64/12 $C -Wl,-z,execstack -o "$1/mips64el" lab/pseudo_shapes.c $M/root_mips64el/lib/mips64el-linux-gnuabi64/libdl.so.2
aarch64-linux-gnu-strip "$1/arm64" -o "$1/arm64-stripped"
A=/usr/aarch64-linux-gnu/lib; H=/usr/arm-linux-gnueabihf/lib
python3 -B lab/oracle_arm_disasm.py arm64 $A/libc.so.6 $A/libm.so.6 $A/libstdc++.so.6 --show 0 --keep "$1/words-arm64.json" &
python3 -B lab/oracle_arm_disasm.py arm $H/libc.so.6 $H/libm.so.6 $H/libstdc++.so.6 ~/armt/v.o ~/armt/va.o --show 4 --keep "$1/words-arm.json" &
python3 -B lab/oracle_arm_disasm.py mips $M/root_mips/lib/mips-linux-gnu/lib[cm]-2.28.so $M/root_mips64el/lib/mips64el-linux-gnuabi64/lib[cm].so.6 --show 0 --keep "$1/words-mips.json" &
wait
