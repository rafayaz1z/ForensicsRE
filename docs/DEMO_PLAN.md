# Demo plan: three scenarios (design only, no code)

Written 2026-12-14 against `main` `a41f8a8` (1026 tests). "Built" = code exists and is tested; "partly built" names the limit (gap id); "missing" = no code yet. Commands are `py -3.14 run.py ...` (Ubuntu: `python3`). Time estimates are guesses (tests first included), not measured.

**Safety for all three:** evidence is built only inside lab VMs on the host-only network (CLAUDE.md section 11), from a clean snapshot, with synthetic files. No real malware, no real personal data, nothing run on the host. Disk images are VMware virtual disks made as "single file, allocate all space now": the `*-flat.vmdk` file is then a plain raw image that ForensicsRE can read (G39: no VMDK, E01 or VHD reading). Hash the image right after the VM is shut down, and add a copy as evidence, never the VM's own file.

## Scenario 1: insider cover-up
**Built and run 2026-12-14 (branch demo-evidence)** on the Ubuntu VM, not the Windows guest: one 2 GiB image (NTFS data disk + FAT32 stick) from `lab/demo/a_build.py`, run by `lab/demo/ab_run.sh 1`; files 69/69, deleted 10/12, planted actions 11/11; event log and USB history not planted. Results: `docs/oracle/scenario1-2026-12-14/`.

**Story.**
1. An employee ("Sam", synthetic) is leaving for a competitor.
2. On the last day they copy the folder `D:\Projects\Falcon` to a USB stick.
3. They delete some copies from the stick and rename others.
4. Back on the PC, they change file dates with PowerShell to hide when the files were touched, and clear the Security event log.
5. The examiner must show what was copied and when, and point out the cover-up signs.

**Evidence to build (Windows suspect VM, 4 GB, snapshot "clean").**
- Add two preallocated virtual disks: `data` 512 MiB (NTFS, letter D:) and `usb` 256 MiB (FAT32, letter E:; a virtual disk stands in for the stick). Small, fresh volumes keep the user's files inside the first 200 MFT records (G41).
- A lab script (`lab/demo/a_build.ps1`, to write) creates 40 synthetic documents in `D:\Projects\Falcon`, copies them to E:, deletes 10 and renames 5 on E:, sets `CreationTime`/`LastWriteTime` on 8 files in D: to 2025 dates (changes $STANDARD_INFORMATION only, not $FILE_NAME), then runs `wevtutil cl Security`.
- Ground truth (every planted action with time and path) goes to `ground_truth_a.json` outside the evidence disks. Shut down; hash `data-flat.vmdk` and `usb-flat.vmdk`; copy them to the git-ignored `lab/out/demo/a/` as `data.img` and `usb.img`; hash again. The system disk (for registry and event logs) needs NTFS content extraction first (build list item 7).

#### Live demo steps
| Step | Command (existing) |
|---|---|
| Open case, confirm authorization | `run.py init --case-id DEMO-A --examiner "..." --title "Insider" --authorized` |
| Fingerprint the evidence | `run.py evidence add lab\out\demo\a\usb.img --case DEMO-A` (E001), same for `data.img` (E002) |
| USB stick: files, deleted entries, times | `run.py analyze --case DEMO-A --evidence E001 --addon disk` |
| Data disk: $SI vs $FN date mismatch, deleted records | `run.py analyze --case DEMO-A --evidence E002 --addon disk` |
| Review | `run.py finding list --case DEMO-A --min-severity medium`, `run.py finding show --case DEMO-A F0003` |
| What next? | `run.py ask --case DEMO-A "what should I do next?"` |
| Proof, report, web page | `run.py evidence verify` / `custody verify` / `report` / `serve`, each `--case DEMO-A` |
| Timeline | `run.py timeline --case DEMO-A` (built 2026-12-14, item 4) |
| USB history, cleared log | built 2026-12-17 (items 8, 9) for single files: `--addon windows_activity` on a copy of the SYSTEM hive or an .evtx file (runbook scenario 4); this image holds neither |

#### Needed vs built
| Needed | State | Module |
|---|---|---|
| Case, authorization, fingerprints, custody | built | `core/case.py`, `core/hashing.py`, `core/custody.py` |
| Partition tables of the raw images | built | `engines/disk/mbr.py`, `gpt.py`, `partitions.py` |
| USB FAT32: files, deleted entries, times, extraction | built | `engines/disk/fat.py`, add-on `disk` |
| NTFS: $SI/$FN date indicators, records not in use | partly built (200 records, no paths, G41) | `engines/disk/ntfs.py` |
| NTFS file content (to read hives and logs) | missing | `engines/disk/ntfs.py` |
| USB device history (SYSTEM hive, USBSTOR) | missing | add-on `windows_activity` |
| Cleared event log (Security.evtx) | missing | add-on `windows_activity` / `anti_cover_up` |
| One timeline across both images | missing | core "Timeline and search" |
| Read budget big enough for real images | partly built (64 MiB, 10 s, G39) | `engines/disk/reader.py` |
| Report, chat helper, web page | built | `report/`, `helper/`, `web/` |

Counts (at planning time, before the build list below): **built 4, partly built 2, missing 4.** Since then built: the timeline,
NTFS paths and file content, the read budget options, USB history and cleared event logs (the last two for single files).

## Scenario 2: ransomware with double extortion
**Built and run 2026-12-14 (branch demo-evidence)**: one 2 GiB image (ext4 share + FAT32 staging) from `lab/demo/b_build.py` with the lab simulator `lab/demo/ransom_sim.py` (openssl AES, no network) in place of the random-bytes writer below; no attacker VM, no pcap, no sample program. Files 64/64, carved archive 1/1, deleted 1/61 (G51), planted actions 2/3 (exfiltration log line not checked). Results: `docs/oracle/scenario2-2026-12-14/`.

**Story.**
1. An attacker logs in to a small Linux file server with a stolen password.
2. They pack the shared documents into an archive and upload it to their own server ("we have your data").
3. They delete the archive.
4. A program then replaces every document with an unreadable `.locked` file and leaves a ransom note.
5. The examiner must show what was taken, where it went, what the program is, and when it all happened.

**Evidence to build (Linux sandbox guest 2 GB, plus a second lab VM as the "attacker server"; host-only network only).**
- Add a preallocated 1 GiB disk with an MBR: partition 1 ext4 (`/srv/share`), partition 2 FAT32 (`/mnt/stage`, the attacker's staging area, so carving can find the deleted archive: ext free space is not carved, G48).
- `lab/demo/b_build.py` (to write) creates 60 synthetic documents. It zips them to `/mnt/stage/x.zip`, uploads the zip with `curl` to `python3 -m http.server` on the attacker VM while `tcpdump -w exfil.pcap` records, and deletes the zip.
- Then, **instead of any encryptor**, it writes a `.locked` file of random bytes for each document, deletes the original and writes `README_RESTORE.txt`. No program that encrypts existing files is ever written.
- The "ransomware program" is a harmless C program compiled in the VM: it contains the ransom-note text and a `vssadmin delete shadows /all` string as data and only prints "demo sample, does nothing" (like the detection guard samples). It is never run on the host.
- Ground truth goes to `ground_truth_b.json` outside the image. Shut down, hash, copy the `-flat.vmdk` as `server.img`, and keep `exfil.pcap` and the program file as separate evidence.

#### Live demo steps
| Step | Command (existing) |
|---|---|
| Case and evidence | `run.py init --case-id DEMO-B ... --authorized`; `run.py evidence add server.img` (E001), `sample.elf` (E002), `exfil.pcap` (E003) |
| Disk: ext4 files, deleted entries, extraction; FAT staging | `run.py analyze --case DEMO-B --evidence E001 --addon disk` |
| Recover the deleted archive | `run.py analyze --case DEMO-B --evidence E001 --addon disk --carve` |
| The program: strings, rules, plain summary | `run.py analyze --case DEMO-B --evidence E002` (programs_malware) |
| Ransomware guide and next steps | `run.py ask --case DEMO-B "what should I do next?"` |
| Report, custody, web page | `run.py report --case DEMO-B`, `run.py custody verify --case DEMO-B`, `run.py serve --case DEMO-B` |
| Upload in the pcap, timeline, "many files encrypted" | **no command yet** (items 4, 5, 6) |

#### Needed vs built
| Needed | State | Module |
|---|---|---|
| Case, fingerprints, custody | built | `core/` |
| ext4 files, leftover entries, extraction with SHA-256 | built (journal not replayed, G47) | `engines/disk/ext4.py` |
| Deleted archive on FAT recovered by carving | built (FAT free clusters, opt-in, G48) | `engines/carve/carver.py`, `engines/disk/fat.py` |
| Program analysis: ransom note and shadow-copy rules | built (static only) | add-on `programs_malware`, `engines/binary/`, rule pack 0.5.0 |
| "Many high-entropy `.locked` files plus a note" indicator | missing | `engines/disk/checks.py` |
| Upload in the network recording (pcap) | missing | add-on `network` |
| One timeline (disk times + pcap times) | missing | core "Timeline and search" |
| Read budget for a 1 GiB image | partly built (G39) | `engines/disk/reader.py` |
| Memory of the running program; safe run against canary files | missing (Stages 9 and 7, not in this demo) | add-ons `memory`, `safe_run_box` |
| Report, ransomware guide, chat | built | `report/`, `helper/`, guide pack 0.3.1 |

Counts: **built 5, partly built 1, missing 4.**

## Scenario 3: tool comparison (ForensicsRE against Autopsy/FTK-style results)
**Story.**
1. One lab image holds a FAT32, an NTFS and an ext4 partition plus raw space.
2. Planted in it: known files, deleted files and pictures to carve, all recorded in a ground-truth list.
3. ForensicsRE and Autopsy (Sleuth Kit) analyze the same image.
4. Each tool is scored against the planted truth: found, missed, wrong.
5. The point is not "we win", but that every number is measured and every miss is shown.

**Evidence to build (Ubuntu VM, sudo, loop devices; the image is only written before it becomes evidence).**
- `lab/demo/c_build.sh` (to write) makes a 1 GiB sparse image with `sfdisk`, runs `mkfs.vfat`/`mkntfs`/`mkfs.ext4`, mounts each partition, copies 30 known files (text, JPEG, PNG, PDF, ZIP), deletes 10, and writes 5 pictures into the raw space after the last partition. It writes `ground_truth_c.json` (partition, path, size, SHA-256, deleted yes/no, carve offset).
- Unmount, `sha256sum`, read-only copy; the same image goes to Autopsy on Windows (Sleuth Kit `mmls`/`fls -r -p`/`icat`/`tsk_recover` on Ubuntu as the scriptable oracle).
- "FTK-style": FTK proper is licensed, so it is **not** claimed. FTK Imager (free) can list files and hashes, and is used only if the owner has it installed.

#### Live demo steps
| Step | Command (existing) |
|---|---|
| Case and image | `run.py init --case-id DEMO-C ... --authorized`; `run.py evidence add compare.img --case DEMO-C` |
| Our analysis with carving, results, report | `run.py analyze --case DEMO-C --evidence E001 --addon disk --carve`; `run.py finding list --case DEMO-C`; `run.py report --case DEMO-C` |
| Sleuth Kit side (lab), scoring, sheet | `lab/tsk_compare.py` (lab only); `run.py score --case DEMO-C --evidence E001 --truth GT --compare "Sleuth Kit=FILE"` (built 2026-12-14; whole run: `lab/demo/c_run.sh`) |

#### Needed vs built
| Needed | State | Module |
|---|---|---|
| FAT32 and ext4 listing, deleted entries, hashes | built (oracles 185/185, 21236/21236) | `engines/disk/fat.py`, `ext4.py` |
| NTFS listing with paths and hashes | partly built (paths since item 2; no content, so no hashes, G41) | `engines/disk/ntfs.py` |
| Carving of planted pictures | partly built (raw and FAT space only, G48) | `engines/carve/carver.py` |
| Image builder with ground truth | built (item 3) | `lab/demo/c_build.py` |
| Sleuth Kit run and export (Autopsy GUI not run) | built (item 3) | `lab/tsk_compare.py` (oracle, never product) |
| Planted-versus-found scoring | built (item 3) | add-on `accuracy_scoring` |
| Comparison sheet (per tool, per category, misses listed) | built (item 3, Markdown; finding in the report) | `accuracy_scoring` |
| Report and custody of our side | built | `report/`, `core/custody.py` |

Counts at planning: built 2, partly built 3, missing 3. **After items 1 to 3 (2026-12-14): built 6, partly built 2, missing 0**; run end to end, results in `docs/oracle/scenario3-2026-12-14/`.

## Build list (smallest work that makes all three demos run end to end)
Every item is tests first, checked against an oracle, and run on Windows and Ubuntu (section 15).

| # | Item | Unblocks | Oracle | Estimate |
|---|---|---|---|---|
| 1 | Read and time budgets as options (`analyze --max-read`, `--max-seconds`; defaults unchanged) | 1, 2, 3 | n/a | 2 to 3 h |
| 2 | NTFS paths from parent record numbers; record limit as an option | 1, 3 | ntfs-3g `ntfsls` | 3 to 4 h |
| 3 | Ground-truth format, `accuracy_scoring` add-on (found/missed/wrong per category), Sleuth Kit lab script, comparison sheet; `lab/demo/c_build.sh` | 3 | Sleuth Kit, Autopsy | 1 to 1.5 days |
| 4 | `run.py timeline --case ID`: one sorted list from the FAT, NTFS, ext and picture work files (later pcap), each line with source and finding id; report section (**done 2026-12-14**: CSV and a timeline finding in the report, no separate report section; 339 equal with Sleuth Kit, every difference explained) | 1, 2 | `fls -m` + `mactime` | 1 day |
| 5 | Encrypted-files indicator: many extracted files with high entropy, a shared new extension and a note file (**done 2026-12-14**, disk 0.7.0; hand count 6 of 6, negative control no finding) | 2 | hand count | 3 to 4 h |
| 6 | Minimal `network` add-on: pcap and pcapng reader, IPv4/TCP/UDP flows, DNS names, HTTP host and bytes sent per destination | 2 | tshark | 2 days |
| 7 | NTFS file content: resident and non-resident $DATA extraction with SHA-256 (**done 2026-12-14**, disk 0.6.0; compressed not read) | 1 | Sleuth Kit `icat` (1,236/1,236) | 1 day |
| 8 | Registry hive reader (regf) for USBSTOR and MountedDevices (**done 2026-12-17**, windows_activity 0.1.0; limits G56) | 1 | hivex (`hivexsh`) | 1.5 days |
| 9 | EVTX reader, headers and records only: record numbers, times, gaps, a log that starts after the period of interest (event ids later) (**done 2026-12-17**, windows_activity 0.2.0: overview and "log was cleared" events 1102 and 104; limits G57) | 1 | `evtxexport` (libevtx-utils) | 1 day |
| 10 | Owner: build the three evidence sets in the VMs with the lab scripts (`a_build.ps1`, `b_build.py`, `c_build.sh`) | 1, 2, 3 | ground-truth files | half a day each |

Scenario 3 runs end to end after items 1 to 3 (+10), scenario 2 after 1, 4, 5, 6 (+10), scenario 1 after 1, 2, 4, 7, 8, 9 (+10). Total about 10 to 12 working days plus VM time. Oracles other than ntfs-3g (Sleuth Kit, hivex, libevtx-utils, tshark) are not installed in the Ubuntu VM yet. Not in these demos: memory, Safe Run Box, threat intelligence (Stages 9, 7, 3b); the demo says so.

## What can be shown honestly today
- Case, authorization, fingerprints, a custody chain that detects edits; an honesty-checked HTML/PDF report, chat helper and web page per case.
- Scenario 1 (part): the USB FAT32 image (copied, deleted and renamed files, times) and, on a small fresh NTFS volume, $SI-versus-$FN date mismatches as indicators (not proof), without paths.
- Scenario 2 (part): ext4 listing and extraction, the deleted archive carved from FAT free space, and a static, plain-language summary of the harmless sample program with the ransomware rules that fire.
- Scenario 3 (part): our FAT, ext4 and NTFS readers against dosfstools, e2fsprogs and ntfs-3g (185/185, 21236/21236, 490/490), not yet against Autopsy.
- Scenarios 1 to 3: one timeline (`run.py timeline`). Scenario 4: USB history from a registry hive and cleared event logs, from single files, not from inside a disk image.
- Not shown: network, memory, sandbox, scoring against Autopsy.
