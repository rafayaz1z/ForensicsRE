# Live USB plan (design only, Stage 8)

Written in the overnight session 2026-12-14b as the fallback task. **No code, nothing built, nothing tested.** Every
command below is a plan to check, not something that was run. Option names of outside tools must be checked against
their current manuals before use.

Analogy: the live USB is a clean, sealed toolbox brought to the scene. It boots its own system from the stick, so
nothing on the suspect computer's disk is started, and it treats every disk it finds as glass: look, copy, never
write.

## 1. Goal and done-check

- Boot a shut-down computer from our USB, keep every internal disk read only, copy (image) a disk to a separate
  evidence drive, and run ForensicsRE on the copy.
- Done-check (plan section 12, Stage 8): "Boot and examine a disk safely". Shown by: the SHA-256 of a test disk is the
  same before and after a full session, and the custody log records the boot mode and the tool version.

## 2. Base system

| Option | For | Against |
|---|---|---|
| **Debian 13 (trixie), live-build, command line only (chosen)** | Stable, documented `live-build`, signed shim and GRUB for Secure Boot, Python 3.13 (ForensicsRE needs 3.12 or newer), no desktop so nothing mounts by itself | Build needs a Debian or Ubuntu machine with sudo and network |
| Ubuntu live (casper) | Same family as the lab VM | Desktop, snap and udisks auto-mount by default; more to switch off |
| Existing forensic live systems (CAINE, Tsurugi, Kali forensic mode) | Already built | Not ours; may only be used as references (CLAUDE.md section 3) |
| Alpine | Very small | musl, different tools, less documentation for our needs |

Decision: Debian 13 amd64, command line only, `iso-hybrid` image (boots from USB and DVD, BIOS and UEFI).

## 3. Read only: three layers

1. **Hardware write blocker** (preferred when the owner has one): the only layer that does not depend on our software.
2. **Kernel and udev (software guard)**:
   - no desktop, no `udisks2`, no automounter in the package list;
   - a udev rule that marks every new block device read only when it appears, except the live medium and loop/RAM
     devices, for example (to verify): `ACTION=="add", SUBSYSTEM=="block", KERNEL!="loop*|ram*|sr*",
     RUN+="/usr/sbin/blockdev --setro /dev/%k"`;
   - the live medium itself is found by its filesystem label and left as it is;
   - swap: no swap partition on the internal disks is ever activated (boot option and no `swapon` in any script).
3. **ForensicsRE's own guard** (`forensicsre/platform/linux.py`, plan section 5): before reading a device it checks
   `/sys/block/<dev>/ro` is 1 and refuses otherwise ("not read only: make it read only first"); it never mounts.

Mounting is avoided: the tool reads images and raw devices directly. If the examiner must mount, the guide says:
`ro,noload` for ext3/ext4 (a plain read-only mount still replays the journal, which writes to the disk), `ro` for
FAT and NTFS, and only after the device is read only. Limits: the software guard does not stop a process with root
rights that resets the flag; firmware areas (HPA, DCO), SSD internals and RAID controllers are not covered.

## 4. How ForensicsRE starts

- ForensicsRE is copied into the image as a release zip, unpacked to `/opt/forensicsre`; its SHA-256 and version are
  printed on start and written into every custody entry made in boot mode ("boot mode: live USB, image vX").
- Automatic login on the first console to a user `examiner` (member of the `disk` group for read access; `sudo` only
  for the two actions that need it: marking a device read only and mounting the evidence drive).
- A small menu (`forensicsre-menu`, plain text) opens:
  1. authorization statement (ground rule 5) before anything else, recorded in the case;
  2. list disks (`lsblk` with model, serial, size and the read-only flag);
  3. choose the **evidence drive** (the only drive mounted read-write, chosen by the examiner, never one of the
     suspect's disks; the case folder lives there);
  4. image a disk to the evidence drive with hashing (Stage 4 evidence copier), then verify the copy;
  5. analyze the copy (`run.py analyze --addon disk`), report, chat helper (`run.py ask`), or the local page
     (`run.py serve`, 127.0.0.1 only, with a text browser if any);
  6. shut down (RAM of the live system is lost; nothing was written to the suspect disks).

## 5. Build steps that need the owner (sudo, downloads)

All of these need root rights or the network, so they are the owner's steps, done in the Debian or Ubuntu VM:

1. `sudo apt install live-build` (download).
2. `lb config` with: distribution trixie, architecture amd64, binary image iso-hybrid, no installer, archive area main,
   boot options for a quiet command-line live system without persistence (exact option names to check in the
   live-build manual).
3. Package list: `python3`, `util-linux` (lsblk, blockdev), `coreutils`, `e2fsprogs`, `pv`, `hdparm` (for HPA checks
   later), `less`; nothing with a desktop, no `udisks2`, no `ntfs-3g` automount.
4. Includes: the udev rule, `forensicsre-menu`, the ForensicsRE release zip and its SHA-256.
5. `sudo lb build` (downloads packages, builds the ISO); record the ISO's SHA-256 in `docs/`.
6. Write the ISO to a USB stick (Rufus on Windows or `dd` on Linux): the owner's step, after checking the device name
   twice (writing to the wrong disk destroys it).

## 6. Test plan

| Step | Where | Expected |
|---|---|---|
| T1 Boot the ISO in VMware with a second virtual disk holding a known ext4 + FAT test image | Lab VM | Menu appears; `lsblk` shows the second disk with RO = 1 |
| T2 Hash the second disk's VMDK before and after a whole session (VM powered off for both) | Host | Same SHA-256 |
| T3 Try to write to the read-only disk (`dd` of one sector, a `mkfs`) | Live system | Refused (read-only file system or permission error); hash unchanged |
| T4 ext4 disk with `needs_recovery` set, mounted `ro,noload` by the guide | Live system | Hash unchanged (a plain `ro` mount is shown to change it, as the reason for the rule) |
| T5 Image the second disk to an evidence disk, verify both hashes | Live system | Copy hash equals source hash; custody entries name boot mode and versions |
| T6 Run `run.py analyze --addon disk`, `report`, `ask` on the copy | Live system | Same findings as on Windows and Ubuntu for the same image |
| T7 Real hardware: an old laptop, UEFI with Secure Boot on and off, BIOS mode | Owner | Boots in each mode or says why not |
| T8 BitLocker disk | Owner | Shown as BitLocker; not readable without the recovery key (stated, never guessed) |
| T9 NVMe and USB disks, a disk with a hibernated Windows | Owner | Read only; hiberfil and pagefile only copied, never resumed |

## 7. Known limits and risks

- RAM is lost when the computer is restarted into the USB; memory traces only from hibernation, page and crash files.
- Secure Boot: Debian's signed shim should boot; some firmware still needs Secure Boot off (document, never change the
  suspect's settings without recording it).
- BitLocker and other encryption need the recovery key; without it only the encrypted volume is imaged.
- The software guard is not a hardware write blocker; HPA/DCO areas and SSD internals are not covered.
- Never reset or change a password on the suspect system (CLAUDE.md section 9.8).

## 8. Decisions for the owner

1. Debian 13 as the base (recommended) or Ubuntu.
2. Whether a hardware write blocker is part of the kit.
3. The evidence drive format (ext4 recommended for the case folder on Linux; exFAT if Windows must read it too).
4. When to build: after the Stage 4 evidence copier (imaging with hashing) exists, since the menu depends on it.
