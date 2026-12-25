# Real-PC boot test of the live USB (tests T7 to T9)

Written 2026-12-15 (branch real-boot-test); self-test on real hardware since branch selftest-realhw (same day). First run on a real PC: 2026-12-16, HP EliteBook
840r G4, old ISO `665cb4b`, T7 partial (`docs/LIVE_USB_REPORT.md`): it started and the disks were read-only, but the
login on tty1 failed. Fixed in ISO `066132b` (branch fix-autologin). Second real PC, same
evening, with ISO `066132b`: HP EliteBook 820 G3, start, login, menu and self-test PASS, three failures (section 9,
machine by machine), fixed in the ISO below (branch fix-realpc-bugs): **write the stick again**. This is the owner's
checklist for tests T7 to T9 of `docs/LIVE_USB_PLAN.md` (gap G50). The QEMU tests of the ISO
below are in `docs/LIVE_USB_REPORT.md`. No step below is automatic; the owner does each one.

**The ISO:** `D:\ForensicsRE\lab\out\forensicsre-live-ec24cb1-20261216-232526.iso`, volume label `FRE-EC24CB1`,
SHA-256 `05134aeb4b8af9faaaf4558a5b44f6bacd31dc8d994a0807d4effbedd84e58ae` (Debian 13, kernel 6.12, ForensicsRE
`ec24cb1`, BIOS and UEFI with Secure Boot).

**2026-12-19:** the demo stick still holds ISO `ec24cb1`. The newer ISO `eefc497` is planned for it; after writing it, use **section 11** (its own name, hash, label and banner); the
`ec24cb1` values below stay for the fallback ISO.

## 1. Safety first (read before plugging anything in)

- Writing an ISO **erases the whole stick**. Picking the wrong disk erases that disk. So: unplug every other USB
  drive, external disk and SD card before you start, and use a stick with nothing you need on it (2 GB or more).
- Test on **your own laptop** (or one you are allowed to test), not on a real suspect's PC. The live system makes
  every disk read-only, but this test is what checks that claim; keep a backup of anything important on the laptop.
- **BitLocker:** changing the boot order or the Secure Boot setting can make Windows ask for the BitLocker recovery
  key at the next start. Find the key first (Microsoft account, `manage-bde -protectors -get C:` as administrator, or
  your organisation). Without the key, do not change firmware settings on that laptop.
- Shut Windows down fully (hold Shift while clicking Shut down), so no hibernated Windows is left on the disk, unless
  you are doing the hibernation part of T9 on purpose.

## 2. Check the ISO, then write it to the stick (Windows)

1. Check the ISO's fingerprint, in PowerShell:
   `Get-FileHash D:\ForensicsRE\lab\out\forensicsre-live-ec24cb1-20261216-232526.iso -Algorithm SHA256`
   It must print `05134AEB4B8AF9FAAAF4558A5B44F6BACD31DC8D994A0807D4EFFBEDD84E58AE`. If not, copy it again from the VM.
2. Plug in only the stick. Find it, in PowerShell from `D:\ForensicsRE`: `py -3.14 lab/find_usb.py`
   Example output:
   ```
   Disk number        Size  Bus        Model
   1              28.6 GiB  USB        SanDisk Ultra USB 3.0
   ```
   The script only reads; it never shows the system or boot disk. Check that the **size and model** match the stick
   in your hand. If it shows more than one line, unplug the others and run it again. If it shows none, try another
   port.
3. Get **Rufus** from its official site (rufus.ie). Before running it, right-click the file, Properties, Digital
   Signatures: the signer must be "Akeo Consulting".
4. In Rufus: Device = the stick (same size and model as step 2); Boot selection = SELECT, the ISO above; leave the
   partition scheme as Rufus sets it. Press START. When Rufus asks **"ISO Image mode or DD Image mode"**, choose
   **DD Image mode**. Reason: the live system finds itself only by the label `FRE-EC24CB1`, which is kept when the ISO
   is copied byte for byte (DD mode); ISO mode rebuilds the stick and the label is not guaranteed.
5. Rufus warns that all data on the device will be destroyed: read the device name in the warning once more, then
   OK. When it says READY, close Rufus and eject the stick.
6. **Read the stick back** (only reads; checks the disk's bus, serial number and that it is not the system disk
   before reading). Plug the stick in again, close any Explorer window that opens on it, then in an
   **administrator** PowerShell in `D:\ForensicsRE` (serial number from `Get-Disk -Number 1`):
   `py -3.14 lab/verify_usb.py --disk 1 --serial <serial> --iso lab\out\forensicsre-live-ec24cb1-20261216-232526.iso --sha256 05134aeb4b8af9faaaf4558a5b44f6bacd31dc8d994a0807d4effbedd84e58ae`
   It reads exactly as many bytes as the ISO has and must end with `READ-BACK RESULT: PASS`. FAIL: write again.
   `REFUSED` means nothing was read (wrong ISO, wrong disk, or not an administrator PowerShell).
7. Alternative: balenaEtcher (official site, etcher.balena.io) also writes byte for byte and checks the copy.

## 3. Start the laptop from the stick

Plug the stick into the switched-off laptop, switch it on and press the boot-menu key repeatedly at once:

| Maker | Boot menu | Firmware setup | Notes |
|---|---|---|---|
| Dell | F12 | F2 | |
| HP | Esc, then F9 | Esc, then F10 | |
| Lenovo ThinkPad | F12 (some: Enter, then F12) | F1 | |
| Lenovo IdeaPad / Yoga | F12, or the small Novo button with a pin | F2 | Fn+F12 on some models |
| Acer | F12 | F2 | F12 menu often must be switched on in setup first ("F12 Boot Menu: Enabled") |
| ASUS laptops | Esc | F2 | desktops: F8 |
| MSI | F11 | Del | |
| Toshiba / Dynabook | F12 | F2 | |
| Samsung | Esc or F10 | F2 | |
| Microsoft Surface | hold Volume Down, press and release Power | hold Volume Up + Power | needs "Allow third-party CA" with Secure Boot on (see 6) |

These are the usual keys; the laptop's manual wins. From Windows you can also use Settings, System, Recovery,
Advanced startup, Restart now, then "Use a device".

The boot menu may list the stick twice: "UEFI: <stick>" (UEFI mode) and the plain stick name (BIOS/legacy mode).
T7 asks for each mode: UEFI with Secure Boot on, UEFI with Secure Boot off, and BIOS mode if the laptop has one
(often called CSM or Legacy).

## 4. What to check on screen

1. **ForensicsRE boot menu.** UEFI shows a GRUB menu, BIOS mode a blue/grey isolinux menu. Entries: the normal
   live entry, a fail-safe entry and a verify entry. First time on a new stick: choose **verify** once (it checks
   every file on the stick against its checksums), then reboot and choose the normal entry.
2. **Start.** Text messages scroll; no desktop starts (by design). After about 20 to 60 seconds the menu appears:
   ```
   ForensicsRE live system  (commit=ec24cb1...)
   All disks are read-only.
   Mounted: nothing (the live stick is not listed)
   This is a software guard, not a hardware write blocker.
   1) List disks   2) Choose output drive   3) Look at a suspect partition (read-only)
   4) ForensicsRE shell   5) Shell   6) Power off   7) Self-test (read-only checks, no power-off)
   ```
3. **1) List disks:** every internal disk (`nvme0n1`, `sda` ...) must show **RO 1**. The live stick itself is the
   only disk allowed to show 0 or to be mounted.

## 5. The self-test

The self-test knows when it runs on a real PC (it reads the maker from the firmware and finds no virtual disks).
There it runs only the checks that apply, prints a plain PASS/FAIL summary, and **never powers the laptop off**.

**Way 1 (easiest): from the menu.** After the menu appears, choose **7) Self-test**. It takes about 10 seconds.

**Way 2: at boot.** At the ForensicsRE boot menu press `e` (UEFI/GRUB) or Tab (BIOS/isolinux), add
` forensicsre.selftest=1` at the end of the line that starts with `linux` (or of the shown line), then Ctrl+X or F10
(GRUB) or Enter (isolinux). The test runs during start-up; the menu waits for it and shows the summary first.

Expected on a real PC (disk names and the laptop name will differ):

```
FRE-SELFTEST MODE real (LENOVO 20XW)
...
FRE-CHECK write-refused skipped (QEMU-only check, real hardware)        (and 6 more "skipped" lines: they need the lab test disk)
==== ForensicsRE self-test summary (real (LENOVO 20XW)) ====
PASS  Every disk read-only         nvme0n1 ro=1
PASS  No suspect disk mounted      1 evidence disk(s), none mounted
PASS  Swap off
PASS  ForensicsRE starts           ForensicsRE 0.1.0; python 3.13.5
PASS  Release file                 commit=ec24cb1 ...
skipped (QEMU-only check, real hardware): write-refused mount-ro touch-refused image-copy analyze report custody
FRE-SELFTEST RESULT PASS (5 checks passed, 7 skipped)
No output drive chosen: the result stays in RAM (/run/forensicsre/selftest-....log). ...
Not powering off (real hardware or started from the menu). ...
```

The first line must say `MODE real`. If it says `MODE qemu` on a real laptop, record that (the laptop's firmware
calls itself QEMU, or it has virtio disks). Every summary line must say **PASS**. Any **FAIL**: see section 6.

**Saving the result (optional).** The result is kept in RAM and is lost at power-off. To keep it, plug in a
**second, empty USB stick** (never the laptop's own disk, never the ForensicsRE stick) and choose
**2) Choose output drive** with its partition (for example `sdb1`), then type `YES`. The menu makes
that partition and its disk writable (nothing else), prints the disk table (the output drive shows RO 0, every other
row RO 1) and warns when the stick was not properly unmounted before; it never repairs or formats. The banner must then
say `Mounted: sdb1 (output, rw)`. If anything fails, the stick is unmounted and read-only again. The menu copies every result
to `forensicsre/selftest/selftest-<date>-<time>.log` on that stick, and option 7 saves new results there too.
Back on Windows, check the saved file: `py -3.14 liveusb/parse_selftest.py E:\forensicsre\selftest\selftest-....log`
(use the stick's drive letter). It must end with `BOOT TEST RESULT: PASS` and `mode: real`.

**Extra checks the self-test does not do** (menu **5) Shell**, one line at a time; `exit` returns to the menu):

```
sudo dmesg | grep FRE-GUARD
sudo dmesg | grep -i 'secure boot'
[ -d /sys/firmware/efi ] && echo "started in UEFI mode" || echo "started in BIOS mode"
```

Expected: `FRE-GUARD ... ro <disk> ok` lines for every internal disk, starting with `FRE-GUARD initramfs init-top
begin` (the guard ran before anything could mount); the Secure Boot line says `enabled` or `disabled` as set in the
firmware; UEFI or BIOS as chosen in the boot menu.

**The three fixes of 2026-12-16 (please repeat on the 820 G3):** option 7 first, then option 2 with the exFAT stick, option 7
again (it must say `Saved to /mnt/output-drive/forensicsre/selftest/...`), option 3 on the NTFS partition, and a photo of
the banner after each step. Step by step with expected results: section 10, "Real-PC test 2".

## 6. If it does not work

| What you see | What to do |
|---|---|
| The stick is not in the boot menu | Try another USB port (a USB-A port on the laptop, not a hub); in setup, enable USB boot; for BIOS mode enable CSM/Legacy |
| "Secure Boot violation" or the stick is ignored only with Secure Boot on | Some laptops (Lenovo Secured-core, Surface) trust only Microsoft's own key by default: in setup, allow the "Microsoft 3rd-party UEFI CA" (Lenovo: "Allow Microsoft 3rd Party UEFI CA"). Record this as a T7 finding |
| tty1 says "Authentication failure" | The stick still has the old ISO `665cb4b` (no examiner account): write the new ISO. With the new ISO: photograph it and record it |
| A login prompt instead of the menu | User `examiner`, password `live`; record it |
| Black screen after choosing the entry | Reboot and choose the fail-safe entry |
| The self-test says FAIL for "No suspect disk mounted" after you used option 3 | Expected: the suspect partition is still mounted (read-only). For a full PASS run option 7 before option 3 |
| "Swap off" FAIL | Stop and record it: the live system must never use the laptop's swap partition |
| "ForensicsRE starts" or "Release file" FAIL | Write the stick again (section 2) and choose the verify entry once; if it stays, record it |
| Stops with a message about the live medium not found | The stick was written in ISO mode or the label is wrong: write it again in DD mode (section 2) |
| The self-test summary shows FAIL for "Every disk read-only" or "No suspect disk mounted", or an internal disk shows RO 0 | **Stop.** Do not open anything. Photograph the screen, power off with menu 6, and record it: it is a guard failure (G50) |

## 7. What to photograph (evidence of the test)

Take photos with the phone; put them in `D:\ForensicsRE\lab\out\real-boot\` (git-ignored), named
`T7-<laptop>-<mode>-NN.jpg` (mode: uefi-sb-on, uefi-sb-off, bios). Per mode:

1. The laptop's model label (cover any serial number before sharing the photo outside the project).
2. The firmware screen showing the Secure Boot setting (on or off) and the firmware boot menu with the stick.
3. The ForensicsRE boot menu (shows UEFI or BIOS).
4. The ForensicsRE menu banner.
5. **1) List disks** output with the RO column.
6. The whole self-test summary (section 5), from the `MODE` line to `FRE-SELFTEST RESULT`, and the extra checks
   (`FRE-GUARD`, the Secure Boot line, UEFI or BIOS). If you saved the result on a second stick, copy the
   `.log` file next to the photos too.
7. For T8 (BitLocker laptop): the `lsblk` line where `FSTYPE` shows `BitLocker` for the encrypted partition.
8. After the test: Windows starting normally from its own disk (or the BitLocker recovery prompt, if it appeared).

Then fill in a table like this in `docs/oracle/real-boot-<date>/README.md` (with the photo names):

| Test | Laptop | Mode | Boots | Self-test MODE real | Self-test RESULT | FRE-GUARD lines | Notes |
|---|---|---|---|---|---|---|---|
| T7 | | UEFI, Secure Boot on | | | | | |
| T7 | | UEFI, Secure Boot off | | | | | |
| T7 | | BIOS | | | | | |
| T8 | | | | | | | BitLocker shown? |
| T9 | | | | | | | NVMe, USB disk, hibernated Windows |

## 8. After the test

Power off with menu **6**, remove the stick, start Windows. If you suspended BitLocker or changed Secure Boot or the
boot order, put them back. Hashing the laptop's disk before and after (as in the QEMU tests) would need imaging,
which ForensicsRE does not have yet (Stage 4 evidence copier); the read-only checks above are what this test can show.

## 9. Results so far, machine by machine

Source of every line in this section: the owner's report (what the screen showed, with photos). Claude did not see the
machines or the photos, and no photo or log of these runs is in the repository (the run of 2026-12-17 has logs: section 10).

### Machine 1: HP EliteBook 840r G4 (2026-12-16, old ISO `665cb4b`)

BIOS Q80 01.29.01, UEFI. Boot and early write guard PASS; tty1 login FAIL (no `examiner` account in that ISO). Details:
`docs/LIVE_USB_REPORT.md`. **Not tested again** with ISO `066132b`. Tested again on 2026-12-17 with ISO `ec24cb1`: login and menu PASS (section 10).

### Machine 2: HP EliteBook 820 G3 (2026-12-16 evening, ISO `066132b`)

ISO SHA-256 `9cec51141fdb9c8990f0e49b372e7b3109a8760c52090eafe17baad65a181786`, written with Rufus in DD mode, started in
UEFI mode. Secure Boot: **not checked**.

| Item | Result | What the screen showed |
|---|---|---|
| Automatic login on tty1 | **PASS** | the menu, no login prompt |
| Option 1, list disks | **PASS** | every row RO 1 |
| Option 7, self-test | **PASS** | `MODE real`, `RESULT PASS` (5 passed, 7 skipped); the log stayed in RAM and is gone, the photos are the record |
| USB disk plugged in while running (`sdb`) | **PASS** | appeared with RO 1 |
| Option 3 on `nvme0n1p1` (vfat) | **PASS** | mounted ro, listed `EFI` and `System Volume Information` |
| Option 2, output drive `sdb1` (exFAT, dirty flag set), `YES` typed | **FAIL 1** | see below |
| State after that failure, and the menu banner | **FAIL 2** | see below |
| Option 3 on `nvme0n1p4` (NTFS) | **FAIL 3** | see below |
| `blockdev` typed as `examiner` | problem | `command not found` (`/usr/sbin` is not in the PATH) |

**FAIL 1: the output drive stays read-only.** Screen text:

```
exFAT-fs (sdb1): Volume was not properly unmounted... run fsck
mount: /mnt/output-drive: WARNING: source write-protected, mounted read-only.
mkdir: cannot create directory '/mnt/output-drive/forensicsre': Read-only file system
Case folder: not set (mount failed)
```

Nothing was written. Afterwards `/sys/block/sdb/ro` and `/sys/block/sdb/sdb1/ro` were both 1: neither the disk nor the
partition had become writable. Effect: no case folder and no saved self-test result on a real PC with this ISO.

**FAIL 2: the failed output drive stays mounted, and the banner is wrong.** `sdb1` stayed mounted (ro) at
`/mnt/output-drive`. The banner always says "Nothing is mounted", here while `sdb1` and `nvme0n1p1` were mounted.

**FAIL 3: NTFS cannot be opened.** `mount: /mnt/ro-nvme0n1p4: unknown filesystem type 'ntfs'` (kernel 6.12.121). `ntfs-3g`
is not installed; the kernel modules `ntfs3` and `exfat` are present under `/lib/modules/6.12.121/kernel/fs/`.

**How sure is each statement**

| Statement | Confidence | Why |
|---|---|---|
| Start, login, menu and self-test work on this laptop in UEFI mode | high | seen directly by the owner; one run |
| The guard set every listed disk read-only, also one plugged in later | high for the flag | the RO column and the self-test read the kernel's flag; the disks were not hashed before and after |
| Option 2 cannot give a writable drive with this ISO | high for this stick | error text and both `ro` values; one stick, one run |
| Option 3 cannot open NTFS with this ISO | high | error text; no `ntfs` driver under that name |
| The cause of FAIL 1 | not known from this run; found later in QEMU, high | `docs/LIVE_USB_REPORT.md`, branch `fix-realpc-bugs` |

**Not checked on machine 2:** Secure Boot state; BIOS/legacy mode; the `FRE-GUARD` lines in the kernel log; hashes of the
internal disk before and after; BitLocker (T8); hibernated Windows (T9); an output drive with FAT32, NTFS or ext4.

| Test | Laptop | Mode | Boots | Self-test MODE real | Self-test RESULT | FRE-GUARD lines | Notes |
|---|---|---|---|---|---|---|---|
| T7 | HP EliteBook 840r G4 | UEFI, Secure Boot not reported | yes (ISO `665cb4b`) | not run | not run | every disk "ok" | tty1 login failed; not repeated with `066132b` |
| T7 | HP EliteBook 820 G3 | UEFI, Secure Boot not checked | yes (ISO `066132b`) | yes | PASS (5 passed, 7 skipped) | not checked | FAIL 1 to 3 above |
| T7 | HP EliteBook 840r G4 | UEFI, Secure Boot off (legacy support on) | yes (ISO `ec24cb1`) | yes | PASS twice (5 passed, 7 skipped) | `sdc ok`, `sdc1 ok` (hot-plugged stick) | Real-PC test 2, section 10 |

## 10. Real-PC test 2 (checklist for ISO `ec24cb1`; run on the 840r G4, not yet on the 820 G3)

Purpose: show on a real PC that the three fixes work (section 9, FAIL 1 to 3). Done on the HP EliteBook 840r G4
on 2026-12-17 (PASS, result below the checklist); still to do on the 820 G3. Do the steps **in this order**: the self-test must run before
option 3, because after option 3 a suspect partition is mounted and "No suspect disk mounted" correctly says FAIL.

**You need:** the ForensicsRE stick written with ISO `ec24cb1` (sections 1 and 2, with `lab/verify_usb.py`), and **your own
spare stick** for the output, with nothing you need on it. Option 2 adds a folder `forensicsre` to it; it does not format it.
Disk names below (`sdb1`, `nvme0n1p1`, `nvme0n1p4`) are those of the last run on the 820 G3 and **can change**: read the
names, sizes and models in option 1 every time before typing one.

| Step | Do | Expected | Result | Photo |
|---|---|---|---|---|
| 1 | **Secure Boot state.** Photograph the setting in the firmware setup (do not change it). Start from the stick, then menu **5) Shell**: `sudo dmesg \| grep -i 'secure boot'`, then `exit` | menu without a login prompt; banner `commit=ec24cb1...`; the line `secureboot: Secure boot enabled` or `disabled`, the same as in the firmware | | |
| 2 | Plug in the spare stick, wait 5 seconds, menu **1) List disks** | every disk and partition RO 1, the spare stick too; banner `All disks are read-only.` and `Mounted: nothing (the live stick is not listed)` | | |
| 3 | Menu **7) Self-test** | `MODE real`, five PASS lines, `skipped (QEMU-only check, real hardware)`, `RESULT PASS (5 checks passed, 7 skipped)`; `No output drive chosen: the result stays in RAM` | | |
| 4 | Menu **2) Choose output drive**: the partition of **your own spare stick** (for example `sdb1`), then `YES` | no error; maybe the warning "was not properly unmounted" (it is used as it is, nothing is repaired); `Case folder: /mnt/output-drive/forensicsre`; `Self-test results saved in ...` (the result of step 3) | | |
| 5 | Menu **1) List disks** again | **RO 0 only for the chosen partition and its whole disk**; every other row RO 1; banner `Writable: sdb sdb1 (output drive)`, `Mounted: sdb1 (output, rw)`, no WARNING line | | |
| 6 | Menu **7) Self-test** again | `output drive: sdb (...)`, `RESULT PASS`, and `Saved to /mnt/output-drive/forensicsre/selftest/selftest-....log` | | |
| 7 | Menu **3)** on the **vfat** partition (EFI, for example `nvme0n1p1`) | a table line with `vfat` and `ro,...`; banner adds `nvme0n1p1 (suspect, ro)` | | |
| 8 | Menu **3)** on the **ntfs** partition (for example `nvme0n1p4`) | a table line with `ntfs3` and `ro,...`; banner adds `nvme0n1p4 (suspect, ro)`; the only writable devices are still those of step 5 | | |
| 9 | Menu **6) Power off** | the laptop switches off; only then pull both sticks | | |

**After the test (Windows):** open the spare stick; `forensicsre\selftest\` must hold **two** logs (steps 3 and 6). Check each:
`py -3.14 liveusb/parse_selftest.py E:\forensicsre\selftest\selftest-....log` (the stick's drive letter) must end with
`BOOT TEST RESULT: PASS` and `mode: real`. Copy the logs and photos to `D:\ForensicsRE\lab\out\real-boot\`. Then start the laptop
from its own disk and note whether Windows starts normally.

**Stop, photograph and power off (menu 6) when:**

- in step 2 any disk shows RO 0, or in steps 5 to 8 any row other than the output partition and its disk shows RO 0;
- the banner shows `WARNING: writable, but not the output drive`;
- a suspect partition is listed as `rw`.

**Not a guard failure, but record it:** step 4 ends with "The output drive could not be used" (the stick must then be
unmounted and RO 1 again: check with option 1); step 8 fails because the partition is `BitLocker` in the FSTYPE column,
or because Windows was hibernated or closed with Fast Startup (write down the exact error text).

**What this test cannot show:** that the internal disk is unchanged byte for byte (it is not hashed before and after);
BitLocker (T8), hibernated Windows (T9), BIOS mode, and output drives with FAT32, NTFS or ext4.

### Result: HP EliteBook 840r G4, 2026-12-17, ISO `ec24cb1`: PASS

Stick read back with `lab/verify_usb.py` before the test: PASS (SHA-256 `05134aeb...58ae`, reported by the owner). Firmware:
"Legacy Support Enable and Secure Boot Disable", so **Secure Boot OFF**; started in **UEFI** mode (owner). Source "log": the two self-test logs in
`docs/oracle/real-pc/840r-g4-2026-12-17/` (hashes in its README). Source "owner": the owner's report of the screen; Claude did not
see it.

| Step | Item | Result | What was seen | Source |
|---|---|---|---|---|
| 1 | Automatic login on tty1 | **PASS** | the menu, no login prompt (the failure of 2026-12-16 on this laptop is gone) | owner |
| 2 | Option 1, list disks | **PASS** | all RO 1: HDD `sda` 298G, live stick `sdb`, NVMe `nvme0n1` 238.5G | owner, log |
| 3 | Option 7 before option 2 | **PASS** | `MODE real (HP HP EliteBook 840r G4)`, 5 passed, 7 skipped; `sda ro=1`, `nvme0n1 ro=1` | owner, log |
| 4 | Output stick plugged in while running | **PASS** | `FRE-GUARD system ro sdc ok` and `sdc1 ok` | owner |
| 4 | Option 2, `sdc1` (exFAT), `YES` | **PASS** | warning about the dirty flag, nothing repaired; case folder `/mnt/output-drive/forensicsre`; the log of step 3 was saved | owner; saved log |
| 5 | Read-only flags after option 2 | **PASS** | only `sdc` and `sdc1` RO 0, all others RO 1 | owner, log |
| 6 | Option 7 after option 2 | **PASS** | `output drive: sdc (/dev/sdc1, made writable by the examiner; not an evidence disk)`, 5 passed, 7 skipped; saved as `selftest-20261217-023246.log` | owner, log |
| 7 | Option 3, `nvme0n1p1` | **PASS** | `vfat`, ro | owner |
| 8 | Option 3, `nvme0n1p4` | **PASS** | `ntfs3 ro,relatime,uid=0,gid=0,iocharset=utf8` | owner |
| 8 | Banner | **PASS** | `Mounted: sdc1 (output, rw), nvme0n1p1 (suspect, ro), nvme0n1p4 (suspect, ro)` | owner |
| 9 | Option 6, power off | **PASS** | the laptop switched off | owner |
| after | Windows from its own disk | **PASS** | started normally | owner |

**Confidence:** high that the login fix and the three fixes of 2026-12-16 work on this laptop with this stick (one run);
medium for other PCs and sticks.

**Not tested:** the 820 G3 with ISO `ec24cb1` (the laptop where the three failures were found); Secure Boot ON; output
drives other than exFAT; NTFS with hibernated Windows. Also not tested: legacy BIOS start. Not
checked: hashes of the internal disks before and after, BitLocker (T8).

## 11. Real-PC test 3 (checklist for ISO `eefc497`, the demo stick)

Written 2026-12-18 (late evening) for Saturday 2026-12-19. **Not run yet on a real PC**; QEMU boot tests: 8 of 8 PASS (2026-12-18). The files in `liveusb/` (guard, menu,
self-test) are the same in `ec24cb1` and `eefc497`; the ForensicsRE code inside is newer. Purpose: boot, login, write guard and menu.

| What | Value |
|---|---|
| ISO | `D:\ForensicsRE\lab\out\forensicsre-live-eefc497-20261218-030515.iso` (351,272,960 bytes) |
| SHA-256 | `5f2bcc7d69f8e6184e3003dcdbc5757d1dc5b7adfeb8fc28e3a3e2858453c323` |
| Label | `FRE-EEFC497` |
| Banner | `ForensicsRE live system  (commit=eefc497)` |

Read sections 1 and 3 first (safety, BitLocker key, boot-menu keys). Use your own laptop. **Every command here only reads.** Do not use
option 2 (it makes a stick writable), so the self-test result stays in RAM: photograph it. Disk names differ on each PC.

- Date and laptop: ______________________________
- **Secure Boot:** ON / OFF (from the firmware setup; only look, do not change it)
- Started in: UEFI / BIOS

**A. Read the stick back on Windows** (before the boot). PowerShell **as administrator**, in `D:\ForensicsRE`:

```
py -3.14 lab/find_usb.py
Get-Disk | Where-Object BusType -eq 'USB' | Format-Table Number, FriendlyName, SerialNumber, Size
py -3.14 lab/verify_usb.py --disk <NUMBER> --serial <SERIAL> --iso lab\out\forensicsre-live-eefc497-20261218-030515.iso --sha256 5f2bcc7d69f8e6184e3003dcdbc5757d1dc5b7adfeb8fc28e3a3e2858453c323
```

**B. On the laptop**

| Step | Do | Expected | Result |
|---|---|---|---|
| 1 | Read-back on Windows (A) | `READ-BACK RESULT: PASS` | PASS / FAIL  ____________ |
| 2 | **Boot:** start from the stick, choose the normal live entry | text scrolls, no desktop, no "live medium not found" | PASS / FAIL  ____________ |
| 3 | **tty1 login:** wait, type nothing | the menu appears by itself, no login prompt, no "Authentication failure" | PASS / FAIL  ____________ |
| 4 | **Banner** | `commit=eefc497`, `All disks are read-only.`, `Mounted: nothing (the live stick is not listed)`, no `WARNING` | PASS / FAIL  ____________ |
| 5 | Menu **1) List disks** | every internal disk and its partitions: RO `1`; the stick has label `FRE-EEFC497` | PASS / FAIL  ____________ |
| 6 | Menu **5) Shell**, then the commands in C, then `exit` | as listed in C | PASS / FAIL  ____________ |
| 7 | Menu **7) Self-test** (**before** option 3) | `MODE real`, five `PASS` lines, `FRE-SELFTEST RESULT PASS (5 checks passed, 7 skipped)`, release line `commit=eefc497` | PASS / FAIL  ____________ |
| 8 | Menu **3)** on the EFI partition (`vfat`, for example `nvme0n1p1`) | a line with `vfat` and `ro,...`; banner adds `nvme0n1p1 (suspect, ro)` and still says `All disks are read-only.` | PASS / FAIL  ____________ |
| 9 | Menu **6) Power off**, then pull the stick | the laptop switches off | PASS / FAIL  ____________ |
| 10 | Start the laptop from its own disk | Windows starts as usual (or asks for the BitLocker key: write it down) | PASS / FAIL  ____________ |

Why 7 before 8: option 3 mounts a partition, and after that the self-test says FAIL for "No suspect disk mounted". That FAIL is expected.

**C. Write guard, read-only commands** (menu 5, one line at a time)

| Command | Expected | Result |
|---|---|---|
| `cat /opt/forensicsre/RELEASE` | `commit=eefc497`, then `sha256=2c3e7f7e...361de7` | PASS / FAIL  ____________ |
| `lsblk -o NAME,SIZE,RO,TYPE,LABEL,MOUNTPOINTS` | RO `1` for every internal disk and partition, no mount point on them | PASS / FAIL  ____________ |
| `sudo dmesg \| grep FRE-GUARD` | first `FRE-GUARD initramfs init-top begin`, then one `ro <disk> ok` line for each disk and partition | PASS / FAIL  ____________ |
| `sudo dmesg \| grep FRE-GUARD \| grep FAIL` | no output | PASS / FAIL  ____________ |
| `swapon --show` | no output | PASS / FAIL  ____________ |
| `sudo dmesg \| grep -i 'secure boot'` | `Secure boot enabled` or `disabled`, the same as in the firmware (BIOS mode: maybe no line) | PASS / FAIL  ____________ |
| `ls -d /sys/firmware/efi` | the path is printed: UEFI mode; `No such file or directory`: BIOS mode | PASS / FAIL  ____________ |

In the table `\|` is a plain `|` when you type it.

**Stop, photograph and power off (menu 6) when:** an internal disk shows RO `0`; the banner shows `WARNING: writable`; a suspect
partition is listed as `rw`; or a guard line says `FAIL`.

**Overall result:** PASS / FAIL  Notes: ____________________________________________

**What this test does not show:** that the internal disk is unchanged byte for byte (it is not hashed before and after), and it is a
software guard, not a hardware write blocker. If `eefc497` fails, the fallback is ISO `ec24cb1` (PASS on the HP EliteBook 840r G4 with
Secure Boot off, section 10).
