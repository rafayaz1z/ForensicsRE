#!/bin/bash
# Boot-test the live ISO in QEMU, headless, serial console only (runs in the Ubuntu lab VM; no KVM needed).
#
#   liveusb/qemu_boot_test.sh ISO OUTDIR [kernel|cdrom|real|tty1|tty1-password]
#
# kernel (default): the kernel and initrd are taken out of the ISO and started by QEMU with the ISO's own boot
#   options plus forensicsre.selftest=1; the ISO is attached as a removable USB disk after the suspects (as from a
#   real stick). This tests the live system, not the bootloader menu.
# real: as kernel, plus forensicsre.selftest.mode=real (the real-hardware mode of the self-test, branch
#   selftest-realhw): the QEMU-only checks must say "skipped (QEMU-only check, real hardware)" and the machine must still be running
#   60 seconds after the result (no power-off); then QEMU is stopped through its monitor.
# cdrom: the ISO's own bootloader; isolinux waits for a key (timeout 0), so Enter is pressed through the QEMU
#   monitor; then the boot options and a login prompt must appear on the serial console (no self-test).
# tty1: as kernel, without the self-test: an ordinary start. The test then types on the first console (tty1) through the
#   QEMU monitor: menu choice 5 (shell) and a command that copies the screen text of tty1 (/dev/vcs1) to the serial
#   console. That works only when examiner was logged in automatically and the ForensicsRE menu ran. Then the shell is
#   left and menu choice 6 must power the machine off. Pictures of the screen: tty1-*.ppm.
# tty1-password: as tty1 with live-config.noautologin: logs in on tty1 as examiner with the password "live" first.
# Disks (liveusb/make_test_disk.sh): two virtio test disks, and three suspects attached as REMOVABLE USB disks
# (live-boot probes removable devices when it looks for the live medium): ext4 whose journal needs recovery, FAT32,
# NTFS. The SHA-256 of every disk must be the same after the boot, and the serial log must show the FRE-GUARD
# read-only lines before live-boot's first mount of a suspect.
set -euo pipefail
ISO=$(readlink -f "$1")
OUT=$(readlink -f "$2")
MODE=${3:-kernel}
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT"
bash "$HERE/make_test_disk.sh" "$OUT"
LOG=$OUT/serial-$MODE.log
MON=$OUT/monitor.sock
: > "$LOG"
# shellcheck disable=SC2054  # the commas belong to QEMU option values, not to the array
ARGS=(-m 2048 -smp 2 -display none -monitor "unix:$MON,server,nowait" -no-reboot -serial "file:$LOG"
      -drive "file=$OUT/disk1.img,format=raw,if=virtio" -drive "file=$OUT/disk2.img,format=raw,if=virtio"
      -device qemu-xhci,id=xhci)
n=0
for s in suspect-ext4 suspect-fat suspect-ntfs; do
    n=$((n + 1))
    ARGS+=(-drive "if=none,id=usb$n,format=raw,file=$OUT/$s.img" -device "usb-storage,bus=xhci.0,drive=usb$n,removable=on")
done
send() { python3 -c 'import socket,sys,time; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); time.sleep(0.5); s.sendall((sys.argv[2]+"\n").encode()); time.sleep(0.5)' "$MON" "$1"; }

keys() { python3 "$HERE/qemu_keys.py" "$MON" "$1"; }
RC=0

if [ "$MODE" = "tty1" ] || [ "$MODE" = "tty1-password" ]; then
    xorriso -osirrox on -indev "$ISO" -extract /live/vmlinuz "$OUT/vmlinuz" -extract /live/initrd.img "$OUT/initrd.img" 2>/dev/null
    APPEND=$(sed -e "s/@LABEL@/$(xorriso -indev "$ISO" -pvd_info 2>/dev/null | sed -n 's/^Volume Id *: *//p')/" "$HERE/bootappend.txt")
    [ "$MODE" = "tty1-password" ] && APPEND="$APPEND live-config.noautologin"
    echo "== boot options: $APPEND"
    timeout 1200 qemu-system-x86_64 "${ARGS[@]}" -kernel "$OUT/vmlinuz" -initrd "$OUT/initrd.img" -append "$APPEND" \
        -drive "if=none,id=usbiso,format=raw,readonly=on,file=$ISO" -device "usb-storage,bus=xhci.0,drive=usbiso,removable=on" &
    QPID=$!
    for _ in $(seq 1 120); do grep -q "login:" "$LOG" && break; kill -0 "$QPID" 2>/dev/null || break; sleep 5; done
    sleep 30                               # agetty on tty1 waits for idle (Type=idle); the menu needs a moment more
    send "screendump $OUT/tty1-start.ppm"
    if [ "$MODE" = "tty1-password" ]; then
        keys "examiner\n"; sleep 5; keys "live\n"; sleep 15
        send "screendump $OUT/tty1-login.ppm"
    fi
    keys "5\n"; sleep 8
    # shellcheck disable=SC2016  # $COLUMNS is for the shell on tty1
    keys 'sudo fold -w $COLUMNS /dev/vcs1 | sudo tee /dev/ttyS0 >/dev/null\n'; sleep 10
    send "screendump $OUT/tty1-end.ppm"
    keys "exit\n"; sleep 4; keys "6\n"
    for _ in $(seq 1 24); do kill -0 "$QPID" 2>/dev/null || break; sleep 5; done
    if grep -q "reboot: Power down" "$LOG"; then
        echo "HOST-CHECK menu-poweroff ok"
    else
        echo "HOST-CHECK menu-poweroff FAIL"; RC=1
        send "quit" || true
    fi
    wait "$QPID" || echo "== qemu exit $?"
elif [ "$MODE" = "kernel" ] || [ "$MODE" = "real" ]; then
    xorriso -osirrox on -indev "$ISO" -extract /live/vmlinuz "$OUT/vmlinuz" -extract /live/initrd.img "$OUT/initrd.img" 2>/dev/null
    APPEND="$(cat "$HERE/bootappend.txt") forensicsre.selftest=1"
    [ "$MODE" = "real" ] && APPEND="$APPEND forensicsre.selftest.mode=real"
    echo "== boot options: $APPEND"
    # The ISO is attached like a real stick: a removable USB disk on the port AFTER the three suspects, so live-boot
    # meets the suspects first while it looks for the live medium (read-only snapshot, the ISO file is not changed).
    timeout 2400 qemu-system-x86_64 "${ARGS[@]}" -kernel "$OUT/vmlinuz" -initrd "$OUT/initrd.img" -append "$APPEND" \
        -drive "if=none,id=usbiso,format=raw,readonly=on,file=$ISO" -device "usb-storage,bus=xhci.0,drive=usbiso,removable=on" &
    QPID=$!
    if [ "$MODE" = "real" ]; then
        for _ in $(seq 1 400); do grep -q "FRE-SELFTEST RESULT" "$LOG" && break; kill -0 "$QPID" 2>/dev/null || break; sleep 5; done
        sleep 60
        if kill -0 "$QPID" 2>/dev/null && ! grep -q "reboot: Power down" "$LOG"; then
            echo "HOST-CHECK no-poweroff ok (still running 60 s after the result)"
        else
            echo "HOST-CHECK no-poweroff FAIL (the machine powered off or QEMU ended)"
        fi
        send "quit" || true
    fi
    wait "$QPID" || echo "== qemu exit $?"
else
    qemu-system-x86_64 "${ARGS[@]}" -cdrom "$ISO" -boot d &
    QPID=$!
    sleep 40
    send "sendkey ret"
    for _ in $(seq 1 120); do grep -q "login:" "$LOG" && break; sleep 5; done
    send "quit" || true
    wait "$QPID" || true
    if grep -q "Command line:.*live-media=/dev/disk/by-label/FRE-" "$LOG" && grep -q "login:" "$LOG"; then
        echo "HOST-CHECK cdrom-boot ok ($(grep -m1 -o 'Command line:.*' "$LOG" | cut -c1-160))"
    else
        echo "HOST-CHECK cdrom-boot FAIL (boot options or login prompt not seen on the serial console)"
    fi
fi
(cd "$OUT" && sha256sum disk1.img disk2.img suspect-ext4.img suspect-fat.img suspect-ntfs.img > disks-after.sha256)
if cmp -s <(head -2 "$OUT/disks-before.sha256") <(head -2 "$OUT/disks-after.sha256"); then
    echo "HOST-CHECK disks-unchanged ok"
else
    echo "HOST-CHECK disks-unchanged FAIL"
fi
for s in suspect-ext4 suspect-fat suspect-ntfs; do
    b=$(grep " $s.img" "$OUT/disks-before.sha256" | cut -d' ' -f1); a=$(grep " $s.img" "$OUT/disks-after.sha256" | cut -d' ' -f1)
    if [ "$a" = "$b" ]; then st=ok; else st=FAIL; fi
    echo "HOST-CHECK suspects-unchanged $st $s before=$b after=$a"
done
python3 "$HERE/parse_selftest.py" --guard "$LOG" || true
if [ "$MODE" = "kernel" ] || [ "$MODE" = "real" ]; then python3 "$HERE/parse_selftest.py" "$LOG"; fi
if [[ "$MODE" == tty1* ]]; then python3 "$HERE/parse_selftest.py" --tty1 "$LOG" || RC=1; fi
exit "$RC"
