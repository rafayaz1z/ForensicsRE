#!/bin/bash
# UEFI boot test of the live ISO in QEMU with OVMF (runs in the Ubuntu lab VM; package ovmf; no KVM needed).
#
#   liveusb/qemu_uefi_test.sh ISO OUTDIR [plain|secure]
#
# The ISO is attached as a removable USB stick after the three suspect disks (as in qemu_boot_test.sh); OVMF boots
# its EFI loader (/EFI/boot/bootx64.efi), so the ISO's own GRUB runs. GRUB has no timeout and no serial output, so
# its command line is opened with "c" and the ISO's own "linux" line from /boot/grub/grub.cfg (first menu entry) is
# typed through the QEMU monitor with forensicsre.selftest=1 added, then "initrd" and "boot". The self-test runs and
# powers off. Checks: the same self-test as the kernel mode, the guard order, the SHA-256 of every disk, and from the
# kernel log that the machine booted through EFI ("efi: EFI v") and the Secure Boot state.
#   plain:  OVMF_CODE_4M.fd + OVMF_VARS_4M.fd (no Secure Boot)
#   secure: OVMF_CODE_4M.secboot.fd + OVMF_VARS_4M.ms.fd (Microsoft keys enrolled, Secure Boot on), q35 with SMM
set -euo pipefail
ISO=$(readlink -f "$1")
OUT=$(readlink -f "$2")
MODE=${3:-plain}
HERE=$(cd "$(dirname "$0")" && pwd)
FW=/usr/share/OVMF
mkdir -p "$OUT"
bash "$HERE/make_test_disk.sh" "$OUT"
LOG=$OUT/serial-uefi-$MODE.log
MON=$OUT/monitor-uefi.sock
: > "$LOG"
# shellcheck disable=SC2054  # the commas belong to QEMU option values, not to the array
case "$MODE" in
    plain)  CODE=$FW/OVMF_CODE_4M.fd;         VARS=$FW/OVMF_VARS_4M.fd;    MACHINE=(-machine q35) ;;
    secure) CODE=$FW/OVMF_CODE_4M.secboot.fd; VARS=$FW/OVMF_VARS_4M.ms.fd; MACHINE=(-machine q35,smm=on
            -global driver=cfi.pflash01,property=secure,value=on) ;;
    *) echo "mode must be plain or secure" >&2; exit 2 ;;
esac
cp "$VARS" "$OUT/vars-$MODE.fd"         # a private copy: the firmware writes its variables there
# shellcheck disable=SC2054  # the commas belong to QEMU option values, not to the array
ARGS=("${MACHINE[@]}" -m 2048 -smp 2 -display none -monitor "unix:$MON,server,nowait" -no-reboot -nic none
      -serial "file:$LOG"
      -drive "if=pflash,format=raw,unit=0,readonly=on,file=$CODE" -drive "if=pflash,format=raw,unit=1,file=$OUT/vars-$MODE.fd"
      -drive "file=$OUT/disk1.img,format=raw,if=virtio" -drive "file=$OUT/disk2.img,format=raw,if=virtio"
      -device qemu-xhci,id=xhci)
n=0
for s in suspect-ext4 suspect-fat suspect-ntfs; do
    n=$((n + 1))
    ARGS+=(-drive "if=none,id=usb$n,format=raw,file=$OUT/$s.img" -device "usb-storage,bus=xhci.0,drive=usb$n,removable=on")
done
ARGS+=(-drive "if=none,id=usbiso,format=raw,readonly=on,file=$ISO" -device "usb-storage,bus=xhci.0,drive=usbiso,removable=on")

# The ISO's own first GRUB entry, plus the self-test switch.
xorriso -osirrox on -indev "$ISO" -extract /boot/grub/grub.cfg "$OUT/grub.cfg" 2>/dev/null
LINUX=$(grep -m1 -P '^\tlinux\t' "$OUT/grub.cfg" | sed -e 's/^\tlinux\t/linux /')
INITRD=$(grep -m1 -P '^\tinitrd\t' "$OUT/grub.cfg" | sed -e 's/^\tinitrd\t/initrd /')
echo "== $MODE: $LINUX forensicsre.selftest=1"
echo "== $MODE: $INITRD"

timeout 3000 qemu-system-x86_64 "${ARGS[@]}" &
QPID=$!
for _ in $(seq 1 120); do grep -q "BdsDxe: starting" "$LOG" 2>/dev/null && break; sleep 5; done
grep -m1 "BdsDxe: starting" "$LOG" || echo "== firmware did not report a boot entry"
sleep 45                                   # GRUB loads its font and theme under emulation
python3 "$HERE/qemu_keys.py" "$MON" "c"
sleep 3
python3 "$HERE/qemu_keys.py" "$MON" "$LINUX forensicsre.selftest=1
"
sleep 2
python3 "$HERE/qemu_keys.py" "$MON" "$INITRD
"
sleep 2
python3 -c 'import socket,sys,time; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); time.sleep(0.3); s.sendall(("screendump "+sys.argv[2]+"\n").encode()); time.sleep(1)' "$MON" "$OUT/grub-$MODE.ppm" || true
python3 "$HERE/qemu_keys.py" "$MON" "boot
"
wait "$QPID" || echo "== qemu exit $?"

(cd "$OUT" && sha256sum disk1.img disk2.img suspect-ext4.img suspect-fat.img suspect-ntfs.img > disks-after.sha256)
if cmp -s "$OUT/disks-before.sha256" "$OUT/disks-after.sha256"; then
    echo "HOST-CHECK disks-unchanged ok"
else
    echo "HOST-CHECK disks-unchanged FAIL"
fi
for s in suspect-ext4 suspect-fat suspect-ntfs; do
    b=$(grep " $s.img" "$OUT/disks-before.sha256" | cut -d' ' -f1); a=$(grep " $s.img" "$OUT/disks-after.sha256" | cut -d' ' -f1)
    if [ "$a" = "$b" ]; then st=ok; else st=FAIL; fi
    echo "HOST-CHECK suspects-unchanged $st $s before=$b after=$a"
done
if grep -q "efi: EFI v" "$LOG"; then echo "HOST-CHECK uefi-boot ok ($(grep -m1 -o 'efi: EFI v.*' "$LOG"))"; else echo "HOST-CHECK uefi-boot FAIL (no 'efi: EFI v' in the kernel log)"; fi
SB=$(grep -m1 -o -E "[Ss]ecure boot (enabled|disabled|could not be determined)[^\r]*" "$LOG" || true)
echo "HOST-CHECK secure-boot-state: ${SB:-not reported by the kernel}"
python3 "$HERE/parse_selftest.py" --guard "$LOG" || true
python3 "$HERE/parse_selftest.py" "$LOG"
