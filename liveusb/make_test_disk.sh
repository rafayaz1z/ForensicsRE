#!/bin/bash
# Make the raw test disks for the QEMU boot test.
#   disk1.img          32 MiB ext4, label FRE-TESTDISK-1, a few files (the self-test tries to write to it, must fail)
#   disk2.img          16 MiB ext4, label SUSPECT-2, empty (only its read-only flag is checked)
#   suspect-ext4.img   64 MiB ext4, label SUSPECT-EXT4, copied while mounted after writes, so its journal needs
#                      recovery (needs_recovery set; checked with dumpe2fs, fails otherwise). Attached as USB.
#   suspect-fat.img    32 MiB FAT32, label SUSFAT, one file. Attached as USB.
#   suspect-ntfs.img   32 MiB NTFS, label SUSNTFS, one file. Attached as USB.
# Needs sudo (loop mount) and mkfs.vfat (dosfstools), mkntfs and ntfscp (ntfs-3g).
#   liveusb/make_test_disk.sh OUTDIR
set -euo pipefail
OUT=$(readlink -f "$1")
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT/disk1-src/docs" "$OUT/mnt"
printf 'hello from the test disk\n' > "$OUT/disk1-src/docs/note.txt"
head -c 200000 /dev/urandom > "$OUT/disk1-src/random.bin"
printf 'x' > "$OUT/disk1-src/one-byte"
mke2fs -q -F -t ext4 -L FRE-TESTDISK-1 -d "$OUT/disk1-src" "$OUT/disk1.img" 32M
mke2fs -q -F -t ext4 -L SUSPECT-2 "$OUT/disk2.img" 16M

# ext4 suspect whose journal needs recovery: write while mounted, then copy the image before unmounting.
mke2fs -q -F -t ext4 -L SUSPECT-EXT4 "$OUT/suspect-ext4.work" 64M
sudo mount -o loop "$OUT/suspect-ext4.work" "$OUT/mnt"
for i in $(seq 1 20); do head -c 50000 /dev/urandom | sudo tee "$OUT/mnt/file-$i.bin" >/dev/null; done
sync
cp --sparse=always "$OUT/suspect-ext4.work" "$OUT/suspect-ext4.img"
bash "$HERE/unmount.sh" "$OUT/mnt"
if dumpe2fs -h "$OUT/suspect-ext4.img" 2>/dev/null | grep -q needs_recovery; then
    echo "suspect-ext4.img: needs_recovery is set ($(dumpe2fs -h "$OUT/suspect-ext4.img" 2>/dev/null | grep -i '^Journal start' | tr -s ' '))"
else
    echo "suspect-ext4.img: needs_recovery NOT set; cannot test journal replay" >&2; exit 1
fi

# FAT32 and NTFS suspects.
mkfs.vfat -F 32 -n SUSFAT -C "$OUT/suspect-fat.img" 32768 >/dev/null
sudo mount -o loop "$OUT/suspect-fat.img" "$OUT/mnt"
printf 'fat suspect file\n' | sudo tee "$OUT/mnt/FAT.TXT" >/dev/null
bash "$HERE/unmount.sh" "$OUT/mnt"
truncate -s 32M "$OUT/suspect-ntfs.img"
mkntfs -q -F -Q -L SUSNTFS "$OUT/suspect-ntfs.img" >/dev/null
printf 'ntfs suspect file\n' > "$OUT/ntfs-file.txt"
ntfscp -q "$OUT/suspect-ntfs.img" "$OUT/ntfs-file.txt" ntfs-file.txt

(cd "$OUT" && sha256sum disk1.img disk2.img suspect-ext4.img suspect-fat.img suspect-ntfs.img | tee disks-before.sha256)
