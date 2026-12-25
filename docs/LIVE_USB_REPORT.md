# Live USB report (branch `live-usb`, 2026-12-14)

Built from `docs/LIVE_USB_PLAN.md`. All times PKT. Every result below was run; anything not run is in the last
section. Round 2 (same day, afternoon): early write guard (G50), output drive in the menu, UEFI and Secure Boot.
Round 3: one live-medium label per build (`FRE-<commit>`), leak check, merge into `main`.

## 1. What was built

| Part | File | What it does |
|---|---|---|
| Build script | `liveusb/build.sh` | Makes a Debian 13 (trixie) build chroot once with debootstrap and runs Debian's own live-build 1:20250505+deb13u1 inside it (Ubuntu's `live-build` package is an old 3.0 fork that cannot build trixie). Puts ForensicsRE from a `git archive` zip into `/opt/forensicsre` with a `RELEASE` file (commit, zip SHA-256, build time). Every build uses a new dated folder. The normal and the fail-safe boot entries both get our options (`--bootappend-live`, `--bootappend-live-failsafe`). |
| Boot options | `liveusb/bootappend.txt` | `boot=live components live-media=/dev/disk/by-label/@LABEL@ nopersistence username=examiner hostname=forensicsre locales=en_US.UTF-8 printk.devkmsg=on console=tty0 console=ttyS0,115200n8`; `@LABEL@` is filled in by `build.sh` |
| Packages | `liveusb/packages.list` | live-boot, live-config, systemd, udev, sudo, python3, util-linux, e2fsprogs, pv, hdparm, less, procps, kbd; `--apt-recommends false`; no desktop, udisks2, gvfs, ntfs-3g or network manager |
| Early write guard | `etc/initramfs-tools/scripts/init-top/forensicsre-guard`, `etc/initramfs-tools/hooks/forensicsre`, `usr/sbin/forensicsre-setro` | In the initramfs, right after udev starts and before live-boot looks for its medium, every block device present is set read-only; disks that appear later are caught by the same udev rule inside the initramfs. Each device gets a kernel-log line `FRE-GUARD <initramfs\|system> ro <dev> ok\|FAIL` (loop, ram, zram, sr skipped) |
| Write guard (live system) | `etc/udev/rules.d/90-forensicsre-readonly.rules` | Every new block device (not loop, ram, zram, sr) goes through `forensicsre-setro` |
| Live medium by label only | `usr/lib/live/boot/9999-forensicsre-label`, `liveusb/medium_label.sh` | Replaces live-boot's `find_livefs`: only `/dev/disk/by-label/${FRE_MEDIUM_LABEL}` is tried, no other disk is mounted. The label is unique per build: `FRE-<commit in upper case>` (for example `FRE-935DD72`), used as the ISO volume name, in the boot line and in `/etc/live/boot/forensicsre-label.conf` (read by live-boot, copied into the initramfs). Without a label nothing is mounted. Needed because live-boot has no label-only option (section 5) |
| Floppy | `etc/modprobe.d/forensicsre-floppy.conf` | Legacy PC floppy driver blacklisted (found by boot test 2) |
| Menu | `usr/local/bin/forensicsre-menu`, `etc/profile.d/forensicsre.sh` | Started on tty1: list disks, choose an **output drive** (made writable only after typing YES), look at a suspect partition (`-o ro,noload`), ForensicsRE shell, power off. Every suspect partition opened in this session is listed with its whole disk in a RAM folder; that disk can never be chosen as the output drive in the same session (REFUSED, nothing changed) |
| Self-test | `usr/local/sbin/forensicsre-selftest` + `.service` | Runs only with `forensicsre.selftest=1`; prints `FRE-CHECK` lines to the serial console; write test only on a disk labelled `FRE-TESTDISK*` |
| Boot tests | `liveusb/qemu_boot_test.sh` (kernel, cdrom), `liveusb/qemu_uefi_test.sh` (OVMF plain, secure), `make_test_disk.sh`, `parse_selftest.py`, `qemu_keys.py` | Two virtio test disks and three suspects attached as removable USB disks: ext4 whose journal needs recovery (copied while mounted; `needs_recovery` checked with dumpe2fs), FAT32, NTFS. Kernel and UEFI modes attach the ISO as the last USB stick. Host SHA-256 of all five disks before and after; `parse_selftest.py --guard` checks that the guard reached every disk before its first mount |
| Tests | `tests/test_live_usb.py` (26 tests) | Static checks (rules, boot options, fail-safe entry, label-only search, packages, no mkfs/fsck, UEFI script), log parser and guard-order cases, and the real menu functions run in bash with stub lsblk/sudo/findmnt |

## 2. The ISO

- `lab/out/forensicsre-live-935dd72-20261214-133138.iso` (Windows: `D:\ForensicsRE\lab\out\`), volume id and live-medium
  label `FRE-935DD72`.
- **SHA-256 `9c9e9ab543fcb0c82f0936fb22a820307f6a0c3a4b22b994023f4dc06d37b3e5`** (VM and after the copy, `sha256sum -c` OK).
- Contains ForensicsRE commit `935dd72` (zip SHA-256 `4f83d54d...c3cf`), Debian 13, kernel 6.12.121+deb13-amd64,
  Python 3.13.5, live-boot 1:20250815~deb13u1. BIOS (isolinux) and UEFI (shim, GRUB) boot; every boot entry (normal,
  fail-safe, verify) in both menus carries our options (checked in the extracted `grub.cfg` and `live.cfg`).
- Build log tail: `docs/oracle/live-usb/build-935dd72.log`. The round-2 ISO `69976db` (SHA-256 `ea8bbc5c...5a5e`, label
  `FORENSICSRE`) is still in `lab/out`; earlier ISOs stay in the VM.

## 3. Boot tests (QEMU 10.2.1 in the Ubuntu VM, software emulation, no KVM, 2 GB RAM, 2 CPUs)

| Test | ISO | Mode | Result |
|---|---|---|---|
| 1 | `f97a4e6` | kernel | did not start: helper script without execute bit; fixed |
| 2 | `f97a4e6` | kernel | **FAIL**: `ro fd0 ro=0` (empty legacy floppy); floppy driver blacklisted |
| 3 | `65d7e4c` | kernel | **PASS** (virtio disks only) |
| 4 | `65d7e4c` | cdrom | ok: our options, `forensicsre login:` |
| G50 before | `65d7e4c` | kernel, suspects on USB | self-test PASS, hashes equal, **guard order FAIL**: live-boot mounted the journal suspect while looking for its medium (`EXT4-fs (sdb): recovery required on readonly filesystem ... write access unavailable`); no guard log lines. The disk stayed unchanged only because the udev rule had been copied into the initramfs by initramfs-tools (unlogged, not by design) |
| G50 after | tree `2a3f87a` | kernel, suspects on USB | **PASS**; guard order PASS; suspects read-only at 9.63 to 10.03 s; medium found by label; **no suspect mounted in the initramfs** |
| 5 | tree `2a3f87a` | UEFI (OVMF), no Secure Boot | **PASS**; `efi: EFI v2.7`, `Secure boot disabled` |
| 6 | tree `2a3f87a` | UEFI, Secure Boot (Microsoft keys) | **PASS**; `Secure boot enabled`, `Kernel is locked down`, Debian Secure Boot CA loaded |
| 7 | `69976db` | kernel | **PASS**; guard order PASS; medium by label `sdc1` |
| 8 | `69976db` | cdrom (isolinux, Enter via monitor) | ok: our options and login prompt; guard order PASS; medium by label `sr0` |
| 9 | `69976db` | UEFI, no Secure Boot | **PASS**; guard order PASS |
| 10 | `69976db` | UEFI, Secure Boot | **PASS**; guard order PASS; Secure boot enabled |
| 11 | `935dd72` | kernel | **PASS**; guard order PASS; medium by label `FRE-935DD72` (`sdc`) |
| 12 | `935dd72` | cdrom | ok: `live-media=/dev/disk/by-label/FRE-935DD72` and login prompt; guard order PASS; medium `sr0` |
| 13 | `935dd72` | UEFI, no Secure Boot | **PASS**; guard order PASS; medium `sdc1` |
| 14 | `935dd72` | UEFI, Secure Boot | **PASS**; guard order PASS; Secure boot enabled; medium `sdc1` |

In tests 7 to 14: the ext4 suspect needed journal recovery in every run; all five disk hashes equal before and after;
no EXT4, FAT or NTFS mount of any `sd*` device in the whole log. Journal suspect, G50 after-run: SHA-256
`15da6fef30ca38889dca89a249312bfbae5c17b77501f342c31cef1e32838471` before and after; test 7:
`eb3a3db1c69ab989e3f4d0a13270119b91d98c1799e1b38934dd875480d9effc` before and after; test 11:
`9208c4030f4be15386e1cb06b956923b8e7780259221be986282e8b5adf04fc7` before and after (each run makes a new disk).
UEFI under OVMF: the firmware itself tried the three suspects as boot devices and reported "Not Found" (it reads
them looking for an EFI loader; hashes unchanged). In UEFI mode GRUB's command line was used to type the ISO's own
first `linux` line plus `forensicsre.selftest=1` (GRUB has no timeout and no serial output); the menu entry itself
was not chosen by Enter under UEFI. Evidence: `docs/oracle/live-usb/` (`g50-*`, `uefi-*`, `final-*`, `label-*`).

## 4. Commits (branch `live-usb`, from `main` at `32e2945`)

Round 1: `f97a4e6` scripts and tests; `65d7e4c` build fix, floppy; `766f17d` boot tests 3 and 4; `4dd3e3c` report.
Round 2 (backup bundle first: `D:\Backups\ForensicsRE-live-usb-2026-12-14.bundle`, `git bundle verify` okay):
`58a3432` G50 early guard, label-only medium, fail-safe entry (tests first: three failing runs in
`g50-tests-first-2026-12-14.txt`); `159de99` menu output drive (tests first: 5 failures); `69976db` UEFI test (the
two scripts were written before their tests; the failing run used a scratch copy without them, see
`uefi-tests-first-2026-12-14.txt`); then this report. Tests at `69976db`: **1024 OK** on Windows 11 and on Ubuntu
26.04.1 (2 skipped each). `shellcheck -S warning` clean on every script.
Round 3: `935dd72` label per build (tests first: 4 failures; after the code 3 fixes, see
`label-tests-first-2026-12-14.txt`); then this report; leak check `leak-check-2026-12-14.txt` (no `sudo -S` in the
repo, its history or the VM home; `NOPASSWD` only in Debian package files and `/etc/cloud/cloud.cfg`).

## 5. Decisions taken without asking

- **Label only needs a live-boot override.** `man live-boot` (live-boot-doc 1:20250815~deb13u1, read from the
  package, the image has no man pages): "`live-media`|`bootfrom`=DEVICE: If you specify one of this two equivalent
  forms, live-boot will first try to find this device for the "/live" directory where the read-only root filesystem
  should reside. If it did not find something usable, the normal scan for block devices is performed. Instead of
  specifying an actual device name, the keyword 'removable' can be used to limit the search of acceptable live media
  to removable type only." So no option means "this label only"; `removable` still mounts every removable disk. Our
  `9999-forensicsre-label` file replaces `find_livefs` (live-boot loads `/lib/live/boot/????-*` in name order).
- The ISO is attached in the kernel and UEFI tests as a USB stick after the suspects (not as a CD-ROM), so live-boot
  meets the suspects as it would on a real PC.
- Fail-safe entry: our options plus `noapic noapm nodma nomce nosmp nosplash` (live-build's `memtest` and
  `vga=788` dropped).
- `printk.devkmsg=on` on the boot line so no guard line is dropped by the kernel's rate limit.
- The output-drive refusal list lives in RAM (`$XDG_RUNTIME_DIR/forensicsre`), so it covers one boot only.
- Debian 13 build chroot, no `noswap`, floppy blacklist, isolinux `timeout 0` (round 1, unchanged).

## 6. Not done or not verified

- **(Round 3; since then T7 was run in part, see the last section.) Not booted on real hardware or from a real USB stick**; plan tests T7 to T9 (real PC, NVMe, BitLocker,
  hibernated Windows) not run. UEFI and Secure Boot were tested only with OVMF in QEMU, with Microsoft keys; real
  firmware (vendor keys, revocation lists such as SBAT or DBX updates, the 2023 Microsoft CA change) not tested.
- **The guard is still a race in principle:** a disk that appears after init-top is set read-only by the udev rule
  when its event is processed; live-boot mounts only the labelled medium, so nothing else mounts it in the
  initramfs, but the kernel or firmware may read (not write) disks before that.
- A suspect disk carrying exactly this build's label (`FRE-935DD72`) would still be mounted (read-only, after the
  guard) as if it were the medium; a disk with another build's label or the old `FORENSICSRE` is not.
- The menu was tested through its functions with stubs, not on a booted system with a keyboard; automatic login on
  tty1 not exercised; the output-drive path (setrw, mount, copy) not run on a real disk.
- Swap check weak (no swap partition on the test disks); imaging not built (Stage 4 copier); ISO not reproducible
  byte for byte; software guard only (root can undo it; HPA/DCO not covered).
- The Windows full test run at `69976db` took 619 s instead of about 200 s while the ISO build ran in the VM on the
  same PC (likely CPU contention; not investigated further).

## Self-test on real hardware (branch `selftest-realhw`, 2026-12-15)

- `forensicsre-selftest` prints `FRE-SELFTEST MODE qemu|real`: qemu when the DMI vendor or product says QEMU or
  virtio disks exist; the kernel option `forensicsre.selftest.mode=real|qemu` overrides. New check `no-mount` (no
  evidence disk mounted). Real mode: the seven QEMU-only checks (write-refused, mount-ro, touch-refused,
  image-copy, analyze, report, custody) print `skipped (not in QEMU)`, a plain PASS/FAIL summary follows (every disk
  read-only, no suspect mounted, swap off, ForensicsRE starts, release file), and the machine is **never powered
  off**. The result is kept in `/run/forensicsre/` and copied to `<output drive>/forensicsre/selftest/` when an
  output drive is mounted; the menu shows the boot result, saves it when an output drive is chosen, and option
  7 runs the test again (`--run`, never powers off). `parse_selftest.py` knows both modes.
- Tests first: `tests/test_selftest_realhw.py` (the real script in bash with recording stubs; nothing is mounted,
  written or powered off), 7 failures and 2 errors before the change
  (`docs/oracle/selftest-realhw-tests-first-2026-12-15.txt`).
- ISO `lab/out/forensicsre-live-665cb4b-20261215-010831.iso`, label `FRE-665CB4B`, **SHA-256
  `d6aa5ede1077bb36f658594a96f334ee70ff6de02ccce134b697aff2f9236ea9`** (VM, and the copy on Windows); ForensicsRE
  `665cb4b`, kernel 6.12.121+deb13-amd64, Python 3.13.5. Build log `docs/oracle/live-usb/build-665cb4b.log`.

| Test | Mode | Time | Result |
|---|---|---|---|
| 15 | kernel (qemu mode detected: `DMI: QEMU ... i440FX`) | 66 s | **PASS**, 12 checks passed; guard order PASS; all disk hashes equal |
| 16 | kernel + `forensicsre.selftest.mode=real` (new) | 117 s | **PASS**, 5 checks passed, 7 skipped; `HOST-CHECK no-poweroff ok` (still running 60 s after the result); guard order PASS; hashes equal |
| 17 | cdrom | 88 s | ok: `live-media=/dev/disk/by-label/FRE-665CB4B` and login prompt; guard order PASS; hashes equal |
| 18 | UEFI, no Secure Boot | 164 s | **PASS** (qemu mode, `Q35`); `Secure boot disabled`; guard order PASS; hashes equal |
| 19 | UEFI, Secure Boot | 169 s | **PASS**; `Secure boot enabled`; guard order PASS; hashes equal |

Logs: `docs/oracle/live-usb/st665-*`. Limit: the real mode ran in QEMU only because it was forced by the kernel
option; detection of a real PC (DMI vendor not QEMU, no virtio disks) is tested only with stubs. The real-PC run
is still the owner's test T7 (`docs/REAL_BOOT_TEST.md`, G50).

## First real PC (T7, partial) and the tty1 login (branch `fix-autologin`, 2026-12-16)

**Test T7, partial. Reported by the owner; not seen by Claude, no photos or log in the repository yet.**

| Item | Result |
|---|---|
| PC | HP EliteBook 840r G4, BIOS Q80 01.29.01, UEFI mode |
| ISO | `665cb4b` (SHA-256 `d6aa5ede...6ea9`) |
| Boot | **PASS** |
| Early write guard | **PASS**: `FRE-GUARD initramfs` set `nvme0n1`, `nvme0n1p1` to `p3`, `sda`, `sda1`, `sda2`, `sdb`, `sdb1`, `sdb2` read-only, each "ok" |
| Automatic login on tty1 | **FAIL**: "Authentication failure" |
| Login as `examiner` / `live` (with `live-config.noautologin`) | **FAIL**: "Login incorrect" |
| Menu, self-test `MODE real`, list of disks | **not run** (needs the login) |
| Not reported | Secure Boot on or off; BIOS/legacy mode |

A kernel panic with `init=/bin/bash` came from the test method, not from the ISO.

**Cause.** live-config makes the account in `0030-user-setup`, which needs the package `user-setup` and stops without
a message when it is missing. `user-setup` is only a *Recommends* of live-config, and the image is built with
`--apt-recommends false`. So no ISO up to `665cb4b` had an `examiner` account. The boot tests did not see it: the
self-test runs as root, and the serial console shows a login prompt with or without the account.

**Fix.** `user-setup` is in `packages.list`, and the build stops when its program is missing. New modes of
`qemu_boot_test.sh`: `tty1` (automatic login) and `tty1-password` (`examiner` / `live`). They type on tty1: menu choice 5,
then a command that copies the screen text of tty1 to the serial console, then menu choice 6, which must power off.
Tests first: 8 tests, 3 failures and 5 errors (`docs/oracle/autologin-tests-first-2026-12-16.txt`).

**New ISO:** `lab/out/forensicsre-live-066132b-20261216-180357.iso`, label `FRE-066132B`, **SHA-256
`9cec51141fdb9c8990f0e49b372e7b3109a8760c52090eafe17baad65a181786`** (VM, and the copy on Windows). A first build (`4f3d7f3`) stopped
because `/sys` stayed mounted in the new chroot while the VM's file indexer read there (likely cause, not proven);
`build.sh` now keeps the indexer out of its folder.

| Test | ISO | Mode | Time | Result |
|---|---|---|---|---|
| 20 | `665cb4b` (old) | tty1 | - | **FAIL as expected**: "Authentication failure", as on the real PC |
| 21 | `665cb4b` (old) | tty1-password | - | **FAIL as expected**: "Login incorrect", as on the real PC |
| 22 | `066132b` | tty1 | 127 s | **PASS**: menu on tty1, shell as `examiner`, sudo works, power off from the menu |
| 23 | `066132b` | tty1-password | 145 s | **PASS**: the same after a login with the password |
| 24 | `066132b` | kernel | 67 s | **PASS** |
| 25 | `066132b` | real (forced) | 117 s | **PASS**; still running 60 s after the result |
| 26 | `066132b` | cdrom | 93 s | ok: our options and login prompt |
| 27 | `066132b` | UEFI, no Secure Boot | 164 s | **PASS** |
| 28 | `066132b` | UEFI, Secure Boot | 168 s | **PASS**; `Secure boot enabled` |

Guard order PASS and all five disk hashes equal in tests 20 to 28. Logs and screens: `docs/oracle/live-usb/st665-tty1*`, `st066-*`.

**Limits.** The new ISO has not been started on a real PC: T7 must be repeated with it. The tty1 tests start the kernel
directly, not through GRUB. Other packages that live-config only recommends are still left out (for example `locales`
and `keyboard-configuration`, so the keyboard layout is US).

## Three failures on the second real PC (branch `fix-realpc-bugs`, 2026-12-16)

Reported by the owner from an HP EliteBook 820 G3 with ISO `066132b` (`docs/REAL_BOOT_TEST.md`, section 9). All three were
first repeated in QEMU with that same ISO and gave the same error texts (`docs/oracle/live-usb/st066-menu-*`).

**1. Output drive stays read-only (option 2).** `blockdev --setrw` did run and returned 0, but only on the partition. The kernel
treats a partition as read-only while its whole disk is read-only. The udev rule did not undo it: no event came. Trace
with the flags after each step: `docs/oracle/live-usb/st066-setrw-trace.txt`; kernel source 6.12.60, `get_disk_ro` and
`bdev_read_only` in `include/linux/blkdev.h`. Behind it was a second fault: `chown` is refused on exFAT, so the copy would
have failed too. Now: whole disk and chosen partition, flags read back (error and stop when still 1), `mount -w` (no silent
read-only mount), the examiner as owner on exFAT/FAT/NTFS, a warning for a volume with the dirty flag, the disk table after
mounting. Nothing is checked, repaired or formatted. The live stick itself is refused; a second choice releases the first drive.

**2. Nothing undone after a failure, wrong banner.** Any failure now unmounts the drive and sets disk and partition read-only
again; if that is not possible, an ERROR line says so. The banner reads the mount table and the read-only flags each time, for
example `Mounted: sdb1 (output, rw), nvme0n1p1 (suspect, ro)`, and warns about a writable disk that nobody chose.

**3. NTFS (option 3).** Opened with `-t ntfs3 -o ro`. Journal: with `ro`, ntfs3 skips the replay and the rewriting of `$LogFile`
(source 6.12.60, `fs/ntfs3/fslog.c`, `fsntfs.c`). Test: two NTFS partitions marked dirty, one with a used `$LogFile`, one whose
log says it is still in use; disk hash equal before and after. Control, so that this shows something: a read-write mount of a
copy changes the first one and is refused for the second (VM kernel 7.0).

**Also:** `/usr/sbin` and `/sbin` in the examiner's PATH; self-test text `skipped (QEMU-only check, real hardware)`; the build stops
when the drivers `ntfs3` or `exfat` are missing.

**Tests first:** 32 tests, 17 failures (`docs/oracle/realpc-tests-first-2026-12-16.txt`). New QEMU test
`liveusb/qemu_menu_test.py`: the real menu on the serial console, an NVMe disk with NTFS, an exFAT stick plugged in after the
start (dirty flag, FAT32 neighbour partition), a stick without a file system. 30 checks, among them: only the output disk and its
partition are writable, the neighbour partition and every other disk stay RO 1, seven other disk images keep their SHA-256.

**New ISO:** `lab/out/forensicsre-live-ec24cb1-20261216-232526.iso`, label `FRE-EC24CB1`, kernel 6.12.122, **SHA-256
`05134aeb4b8af9faaaf4558a5b44f6bacd31dc8d994a0807d4effbedd84e58ae`** (VM, and the copy on Windows).

| Test | ISO | Mode | Time | Result |
|---|---|---|---|---|
| 29 | `066132b` (old) | menu | - | **FAIL as expected**: 14 of 28 checks failed, the three failures of the real PC |
| 30 | `ec24cb1` | menu (new) | 122 s | **PASS**, 30 of 30 checks |
| 31 | `ec24cb1` | kernel | 68 s | **PASS** |
| 32 | `ec24cb1` | real (forced) | 122 s | **PASS**; still running 60 s after the result |
| 33 | `ec24cb1` | cdrom | 93 s | ok |
| 34 | `ec24cb1` | tty1 | 122 s | **PASS** |
| 35 | `ec24cb1` | tty1-password | 150 s | **PASS** |
| 36 | `ec24cb1` | UEFI, no Secure Boot | 167 s | **PASS** |
| 37 | `ec24cb1` | UEFI, Secure Boot | 159 s | **PASS**; `Secure boot enabled` |

Guard order PASS and all disk hashes equal in tests 31 to 37. In test 30 the self-test (option 7) says FAIL for "No suspect disk
mounted", correctly: option 3 had mounted two suspect partitions before. Logs: `docs/oracle/live-usb/stec2-*`. A trial ISO
(`0921df5`) passed the menu test too; it was replaced because the banner listed `sdb1 sdb` in another order on Ubuntu.

**Confidence.** Cause of 1: high (trace and source agree). Fixes work in QEMU: high. Fixes work on the 820 G3: medium, not run there.

**Not checked:** the new ISO on any real PC; an output drive with FAT32, NTFS or ext4 on a booted system (exFAT only); a stick with a
write-protect switch; an NTFS volume written by Windows, with real pending changes in its log, hibernated or with BitLocker (the log
pages in the test were made by `liveusb/ntfs_test_state.py`); the menu test through GRUB or on tty1 (it uses the serial console).
**Known limit:** the kernel does not block a file system's writes to a read-only device, it only logs a warning (6.12.60,
`bio_check_ro`); the read-only mount is what keeps a driver from writing. A later udev "change" event on the output drive sets its
flag to 1 again while it stays mounted read-write; writing goes on and the banner then no longer lists it as writable.
