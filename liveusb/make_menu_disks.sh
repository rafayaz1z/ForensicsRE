#!/bin/bash
# Make the disks for the menu test (qemu_menu_test.py), shaped like the real PC of 2026-12-16 (HP EliteBook 820 G3).
#   win.img   internal NVMe disk: partition 1 FAT32 (EFI-like); partition 2 NTFS, volume marked dirty, with a used
#             $LogFile; partition 3 NTFS whose $LogFile says it is still in use, so it needs a replay
#             (ntfs_test_state.py). Control: a read-write mount of a copy of partition 2 must rewrite its log and one of
#             partition 3 must be refused; otherwise the "nothing was written" check in the test would mean nothing.
#   out.img   USB stick for the output drive: partition 1 exFAT with the "volume dirty" flag set, partition 2 FAT32
#             (a neighbour that must stay read-only)
#   bad.img   USB stick whose only partition has no file system (option 2 must fail on it and leave nothing behind)
# Needs sudo (loop mount) and mkfs.vfat, mkntfs, ntfscp, ntfsinfo, mkfs.exfat, sfdisk. Writes only into OUTDIR.
#   liveusb/make_menu_disks.sh OUTDIR
set -euo pipefail
OUT=$(readlink -f "$1")
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT/mnt"
MIB=1048576

put() { dd if="$1" of="$2" bs=$MIB seek="$3" conv=notrunc,sparse status=none; }   # put PART.img DISK.img START_MIB

# internal disk: FAT32 and NTFS
mkfs.vfat -F 32 -n EFITEST -C "$OUT/win-p1.img" $((40 * 1024)) >/dev/null
printf 'ntfs suspect file\n' > "$OUT/note.txt"
for n in 2 3; do
    if [ $n = 2 ]; then state=used; else state=pending; fi
    truncate -s 48M "$OUT/win-p$n.img"
    mkntfs -q -F -Q -L "WINTEST$n" "$OUT/win-p$n.img" >/dev/null 2>&1
    ntfscp -q "$OUT/win-p$n.img" "$OUT/note.txt" note.txt
    python3 "$HERE/ntfs_test_state.py" "$OUT/win-p$n.img" $state
    ntfsinfo -f -m "$OUT/win-p$n.img" 2>/dev/null | grep 'Volume Flags' | grep -q 'DIRTY' ||
        { echo "win-p$n.img: volume is NOT marked dirty" >&2; exit 1; }
    cp "$OUT/win-p$n.img" "$OUT/control-p$n.img"
done
if sudo mount -t ntfs3 -o rw,force,loop "$OUT/control-p2.img" "$OUT/mnt"; then bash "$HERE/unmount.sh" "$OUT/mnt"; fi
if [ "$(sha256sum < "$OUT/control-p2.img")" = "$(sha256sum < "$OUT/win-p2.img")" ]; then
    echo "control: a read-write mount did not change the NTFS image; the test would show nothing" >&2; exit 1
fi
if sudo mount -t ntfs3 -o rw,force,loop "$OUT/control-p3.img" "$OUT/mnt" 2>/dev/null; then
    bash "$HERE/unmount.sh" "$OUT/mnt"; echo "control: the NTFS image with a pending log was mounted read-write" >&2; exit 1
fi
echo "control: read-write mount changes the copy of partition 2 and is refused for partition 3"
truncate -s 145M "$OUT/win.img"
printf 'label: dos\nstart=1MiB, size=40MiB, type=ef\nstart=42MiB, size=48MiB, type=7\nstart=91MiB, size=48MiB, type=7\n' | sfdisk -q "$OUT/win.img"
put "$OUT/win-p1.img" "$OUT/win.img" 1
put "$OUT/win-p2.img" "$OUT/win.img" 42
put "$OUT/win-p3.img" "$OUT/win.img" 91

# output stick: exFAT with the dirty flag (VolumeFlags, offset 106, bit 1), and a FAT32 neighbour
truncate -s 400M "$OUT/out-p1.img"
mkfs.exfat -L OUTDRIVE "$OUT/out-p1.img" >/dev/null
printf '\x02' | dd of="$OUT/out-p1.img" bs=1 seek=106 conv=notrunc status=none
mkfs.vfat -F 32 -n NEIGHBOUR -C "$OUT/out-p2.img" $((40 * 1024)) >/dev/null
truncate -s 450M "$OUT/out.img"
printf 'label: dos\nstart=1MiB, size=400MiB, type=7\nstart=402MiB, size=40MiB, type=c\n' | sfdisk -q "$OUT/out.img"
put "$OUT/out-p1.img" "$OUT/out.img" 1
put "$OUT/out-p2.img" "$OUT/out.img" 402

# stick without a file system
truncate -s 16M "$OUT/bad.img"
printf 'label: dos\nstart=1MiB, size=8MiB, type=83\n' | sfdisk -q "$OUT/bad.img"
