# Demo runbook: scenarios 1 to 8, the tour and the GUI

For a live demo of ForensicsRE 1.2 on a Windows 11 PC, from the project folder (here `D:\ForensicsRE`), in PowerShell.
`py -3.14 run.py --version` must print `ForensicsRE 1.2.0`. **Scenario 8** (E01, copying, search, network recording, live collector) has a
file of its own: `docs/DEMO_RUNBOOK_8.md`.

**What the demos need.** The disk images, Windows traces and the CVE list are large or personal and **do not come with the public package**. From the package alone these
run: scenario 6, scenario 8 (steps 11 to 13 also need the Ubuntu VM) and, after you built a CVE list (`docs/USER_GUIDE.md`, section 4), 7-offline. The expected CVE lines belong to the
list of 2026-12-19; a newer list gives more entries.

**One-command check before the audience arrives:** `py -3.14 lab/demo_run.py 1` (then 2, 3, 4, 4b, 5, 6, 7 or 7-offline, 8 and tour). It checks the
files, runs every command below in a new case, and prints `PASS` or `FAIL` (scenarios 1 to 3: about 35 to 45
seconds each). Full output goes to `lab\out\demo-run-s<N>-<time>.log`. Nothing is deleted; old demo cases stay in
`cases\` (git-ignored).

## Which version runs where

| Where | Version | Use it for |
|---|---|---|
| **USB stick** | ISO `ec24cb1` (`forensicsre-live-ec24cb1-20261216-232526.iso`), SHA-256 `05134aeb4b8af9faaaf4558a5b44f6bacd31dc8d994a0807d4effbedd84e58ae`; passed on the 840r G4 with Secure Boot off | **boot, write guard and menu ONLY**: the tool on it is older than 1.0 |
| **Windows PC** | ForensicsRE 1.2.0 (tag `v1.2.0`) in `D:\ForensicsRE` | scenarios 1 to 8, 4b, 7-offline, tour, GUI and workbench |

Newer ISOs exist (one with each release). They passed the tests in QEMU, are **not** on the stick, and were never started on a real PC. Do not follow the runbook inside an ISO:
its finding numbers are older. **Follow this file.**

## 0. Before the demo (once)

The images are in `lab\demo\` (git-ignored, 2 GiB each, built in the Ubuntu lab VM, no real malware):

| File | SHA-256 | Ground truth |
|---|---|---|
| `scenario1.img` | `3a3323bcce89948d57c21da08a2e307d712d68cf2cc972374b5b2d4751b8c761` | `lab\demo\truth\scenario1.json` |
| `scenario2.img` | `5a898ec90439cb970f60054b6135337297fbb82d0c6c585b03113a46115592b3` | `lab\demo\truth\scenario2.json` |
| `scenario3.img` | `1868cf0220e7ff9ed7e5e4c9456f2288cfb6f71ec23a352b23f5cd914bf2083e` | `lab\demo\truth\scenario3.json` |

Check: in Git Bash, `cd /d/ForensicsRE/lab/demo && sha256sum -c images.sha256` gives `scenarioN.img: OK` three
times (about 15 seconds).

Check the files of scenarios 4, 4b and 5 too. `traces.sha256` has Windows line endings, so plain `sha256sum -c` fails on it. This
removes them on the way and does not change the file (Git Bash):

```
cd /d/ForensicsRE/lab/demo && tr -d '\r' < traces.sha256 | sha256sum -c - ; sha256sum -c programs.sha256
```

Expected: 7 lines `OK` for the traces (checked 2026-12-18: 7 of 7), then 3 lines `OK` for the programs.

**If this fails:** copy the image again from the VM (the builds are in `~/forensicsre-6e3/demo-a-f5b4c1f/`,
`demo-b-f5b4c1f/`, `demo-c-f5b4c1f/compare.img`):
`scp -C forensicsre-vm:forensicsre-6e3/demo-b-f5b4c1f/scenario2.img lab/demo/scenario2.img.new`, check the hash,
then rename. A **new build** has a new hash and needs its own ground truth (`ground_truth_*.json` from the same build
folder) and new `images.sha256` lines; never mix an image with another build's ground truth (`score` refuses it).

**Case names.** The commands use `DEMO-A-LIVE`, `DEMO-B-LIVE`, `DEMO-C-LIVE`, `DEMO-P4-LIVE`, `DEMO-P5-LIVE`, `DEMO-P6-LIVE`, `DEMO-P7-LIVE`, `DEMO-P7F-LIVE`, `DEMO-P8-LIVE`,
`DEMO-P4X` (optional 4b) and `DEMO-T-LIVE` (tour). A name can be used once: for a rehearsal or a second demo use another ending, for example `-TEST` or a date, in every command. Never delete a case
folder to reuse a name. `lab/demo_run.py` makes its own names. `lab/rehearse_runbook.py` would use up the names of scenarios 1 to 3: give it an ending, for example `--suffix r1`.

## Scenario 1: insider cover-up (about 40 s of commands)

Story: an employee copied the Falcon project to a USB stick, deleted and renamed copies, deleted 2 originals, edited
a photo in GIMP and set the dates of 8 files back to 2025. One image: NTFS data disk (partition 1) and FAT32 stick
(partition 2).

| # | Command | Time | Expected lines |
|---|---|---|---|
| 1 | `py -3.14 run.py init --case-id DEMO-A-LIVE --examiner "Your name" --title "Insider" --authorized` | 0.5 s | `Case DEMO-A-LIVE created ...`, `Authorization recorded in the custody log.` |
| 2 | `py -3.14 run.py evidence add lab\demo\scenario1.img --case DEMO-A-LIVE` | 7 s | `E001 added`, `sha256 3a3323bc...b8c761` |
| 3 | `py -3.14 run.py analyze --case DEMO-A-LIVE --evidence E001 --addon disk --carve --max-read-mib 8192 --max-seconds 1800 --ntfs-records 100000` | 14 s | `Disk image: MBR, 2 partitions.`; FAT: `Files 30, folders 1, deleted entries 12, extracted 30`; NTFS: `File contents ($DATA): 50 of 50 files read and hashed (deleted 2 ...)`; `Exfiltration-traces check ... 5 archives and 0 lines`; `Attention: low` |
| 4 | `py -3.14 run.py evidence add cases\DEMO-A-LIVE\work\E001-disk-001-files\V1-0048.bin --case DEMO-A-LIVE` | 0.6 s | `E002 added`, `size 431 bytes` (the photo /Pictures/site_photo.jpg, stored under a generated name) |
| 5 | `py -3.14 run.py analyze --case DEMO-A-LIVE --evidence E002` | 0.6 s | `Add-on chosen by content (first bytes, not the file name): pictures (the content is a picture). Content type: jpeg.` |
| 6 | `py -3.14 run.py finding list --case DEMO-A-LIVE --min-severity low` | 0.5 s | `$STANDARD_INFORMATION and $FILE_NAME times disagree: 21 records`; `Possible exfiltration traces: 5 archives ...`; `Editing software named in the metadata: GIMP 2.10.38`; `The metadata's modified date is later than the original date` |
| 7 | `py -3.14 run.py finding show --case DEMO-A-LIVE F0006` | 0.5 s | 8 lines `/Projects/Falcon/...: $STANDARD_INFORMATION modified 2025-03-04 10:00:00.0000000 UTC is earlier than $FILE_NAME modified 2026-12-14 ...` (the other 13 lines are NTFS system files) |
| 8 | `py -3.14 run.py ask --case DEMO-A-LIVE "what should I do next?"` | 0.6 s | `Guide image-tampering ...`, `Finding ids used: F0012, F0010` |
| 9 | `py -3.14 run.py timeline --case DEMO-A-LIVE` | 0.5 s | `Timeline: ...\timeline-001.csv` (600 lines; the photo's EXIF times are in it) |
| 10 | `py -3.14 run.py score --case DEMO-A-LIVE --evidence E001 --truth lab\demo\truth\scenario1.json --compare "Sleuth Kit=lab\demo\truth\scenario1-tsk.json"` | 0.6 s | `ForensicsRE found 79 of 81 planted items. files: 69 of 69 found; 69 of 69 hashes equal; deleted files: 10 of 12 found ...`; `Against Sleuth Kit: 78 of 78 files with the same path, 78 of 78 compared hashes equal ...`; `Planted actions (indicators): 11 found, 0 missed, 0 wrong, of 11.` |
| 11 | `py -3.14 run.py evidence verify --case DEMO-A-LIVE` | 7 s | `E001  OK  fingerprints match`, `E002  OK ...` |
| 12 | `py -3.14 run.py custody verify --case DEMO-A-LIVE` | 0.6 s | `OK: chain intact (13 entries)` (finding show does not write to the log) |
| 13 | `py -3.14 run.py report --case DEMO-A-LIVE --share` | 8 s | `Report R0001 saved in ...` (report.html and report.pdf) |
| 14 | `py -3.14 run.py serve --case DEMO-A-LIVE` | stays running | a `http://127.0.0.1:...` address with a key; open it in the browser; Ctrl+C to stop |

What to say about the misses: 2 deleted copies on the stick (U03, U06) are found by neither ForensicsRE nor Sleuth
Kit, because the 5 renames reused their folder slots and overwrote their long names. Not shown (no Windows guest):
the cleared Security event log and the USB device history.

**If this fails:**
- step 4: the stored name differs (another build): `((Get-Content cases\DEMO-A-LIVE\work\E001-disk-001.json -Raw | ConvertFrom-Json).ntfs_volumes.extracted | Where-Object path -eq '/Pictures/site_photo.jpg').stored_as`, or run `py -3.14 lab/demo_run.py 1`, which looks it up;
- step 3 is slow or stops early (`incomplete`): check the limit options were typed; the analysis itself takes about 13 s;
- step 10 says `the ground truth is for another image`: the image and ground truth are from different builds (see 0);
- anything else: show `py -3.14 lab/demo_run.py 1` and the saved results in `docs/oracle/scenario2-exfil-2026-12-14/scenario1-control/` (`README` in `docs/oracle/scenario1-content-detect-2026-12-14/`).

## Scenario 2: ransomware with double extortion (about 38 s)

Story: an attacker packed the share's 60 documents into `x.zip` on a staging volume, logged an upload with curl,
encrypted every document to `.locked` (AES, by the lab simulator `lab/demo/ransom_sim.py`), left 3 ransom notes and
deleted the archive. One image: ext4 share (partition 1) and FAT32 staging (partition 2).

| # | Command | Time | Expected lines |
|---|---|---|---|
| 1 | `py -3.14 run.py init --case-id DEMO-B-LIVE --examiner "Your name" --title "Ransomware" --authorized` | 0.6 s | `Case DEMO-B-LIVE created ...` |
| 2 | `py -3.14 run.py evidence add lab\demo\scenario2.img --case DEMO-B-LIVE` | 6 s | `sha256 5a898ec9...5592b3` |
| 3 | `py -3.14 run.py analyze --case DEMO-B-LIVE --evidence E001 --addon disk --carve --max-read-mib 8192 --max-seconds 1800 --ntfs-records 100000` | 14 s | `Carving: 1 possible file ...`; `Exfiltration-traces check ... 1 log or script files read; 1 archives and 1 lines`; `Encrypted-file check ...: 60 checked ... high entropy without a known file header 60 (most common extension '.locked': 60) ... possible ransom notes 3`; `Attention: medium` |
| 4 | `py -3.14 run.py finding list --case DEMO-B-LIVE --min-severity medium` | 0.6 s | `medium disk Possible exfiltration traces: 1 archive in a staging place, deleted or carved; 1 log or script line naming an upload tool`; `medium disk Possible encrypted files: 60 high-entropy files without a known header, 60 ending in .locked, 3 possible ransom notes` |
| 5 | `py -3.14 run.py finding show --case DEMO-B-LIVE F0006` | 0.4 s | `/x.zip (V2): zip, 21,346 bytes, deleted, by name; also carved at byte 1,470,308,352 (same start and size)`; `/logs/transfer.log (V1), line 1: ... upload x.zip ... with curl -T, status 200` |
| 6 | `py -3.14 run.py ask --case DEMO-B-LIVE "what should I do next?"` | 0.5 s | `Guide ransomware (pack starter-guides 0.3.1): "Signs that point to ransomware"`, suggestions Ransomware Investigator, Memory, Network (planned add-ons: shown, not runnable) |
| 7 | `py -3.14 run.py timeline --case DEMO-B-LIVE` | 0.5 s | `Timeline: ...\timeline-001.csv` (298 lines) |
| 8 | `py -3.14 run.py score --case DEMO-B-LIVE --evidence E001 --truth lab\demo\truth\scenario2.json --compare "Sleuth Kit=lab\demo\truth\scenario2-tsk.json"` | 0.5 s | `files: 64 of 64 found; 64 of 64 hashes equal; deleted files: 1 of 61 found ...; carved files: 1 of 1 found; 1 of 1 hashes equal`; `Against Sleuth Kit: 67 of 67 ...`; `Planted actions (indicators): 3 found, 0 missed, 0 wrong, of 3.` |
| 9 | `py -3.14 run.py evidence verify --case DEMO-B-LIVE` | 7 s | `E001  OK  fingerprints match` |
| 10 | `py -3.14 run.py custody verify --case DEMO-B-LIVE` | 0.5 s | `OK: chain intact (9 entries)` |
| 11 | `py -3.14 run.py report --case DEMO-B-LIVE --share` | 8 s | `Report R0001 saved in ...` |

**Say (the score):** "We found 66 of 126 planted items. The 60 we missed are the deleted original documents on the ext4 disk. Their names are
left only in the ext4 journal, and our tool does not read the journal. Sleuth Kit misses the same 60." (66 = 64 files, 1 deleted archive
and 1 carved archive.)

What to say about the misses: the 60 deleted original documents are found by neither tool: Linux wipes the folder
entry of a deleted ext4 file (gap G51); their names survive only in the ext4 journal, which neither tool reads.
Both findings say "possible": encrypted containers and ordinary archives look the same, and nothing on the disk shows
that data left the computer. Not shown: a network recording (this scenario has none; scenario 8 reads one) and a sample program.

**If this fails:** step 3 without `--carve` gives `Carving: not run` and the archive is listed only by name;
`finding show` ids can differ if steps were run in another order: use `finding list` and pick the
"Possible exfiltration traces" line; anything else: `py -3.14 lab/demo_run.py 2` and the saved results in
`docs/oracle/scenario2-exfil-2026-12-14/`.

## Scenario 3: tool comparison (about 47 s)

Story: one image with FAT32, NTFS and ext4 and the same planted files on each, 3 deleted per volume and 6 files
written into unpartitioned space; ForensicsRE is scored against the plan and compared with Sleuth Kit.

| # | Command | Time | Expected lines |
|---|---|---|---|
| 1 | `py -3.14 run.py init --case-id DEMO-C-LIVE --examiner "Your name" --title "Tool comparison" --authorized` | 0.5 s | `Case DEMO-C-LIVE created ...` |
| 2 | `py -3.14 run.py evidence add lab\demo\scenario3.img --case DEMO-C-LIVE` | 8 s | `sha256 1868cf02...bf2083e` |
| 3 | `py -3.14 run.py analyze --case DEMO-C-LIVE --evidence E001 --addon disk --carve --max-read-mib 8192 --max-seconds 1800 --ntfs-records 100000` | 18 s | `Disk image: MBR, 3 partitions.`; `Carving: 8 possible files in 5 regions searched ...`; `Exfiltration-traces check ... no signs found (this does not mean nothing was taken).`; `Attention: low` |
| 4 | `py -3.14 run.py timeline --case DEMO-C-LIVE` | 0.6 s | `Timeline: ...` |
| 5 | `py -3.14 run.py score --case DEMO-C-LIVE --evidence E001 --truth lab\demo\truth\scenario3.json --compare "Sleuth Kit=lab\demo\truth\scenario3-tsk.json"` | 0.4 s | `ForensicsRE found 33 of 36 planted items. files: 21 of 21 found; 21 of 21 hashes equal; deleted files: 6 of 9 found; 3 of 3 hashes equal; carved files: 6 of 6 found; 6 of 6 hashes equal.`; `Against Sleuth Kit: 30 of 30 files with the same path, 30 of 30 compared hashes equal; folders 23 of 23; deleted 6 of 6.` |
| 6 | `py -3.14 run.py evidence verify --case DEMO-C-LIVE` | 9 s | `E001  OK  fingerprints match` |
| 7 | `py -3.14 run.py custody verify --case DEMO-C-LIVE` | 0.6 s | `OK: chain intact (8 entries)` |
| 8 | `py -3.14 run.py report --case DEMO-C-LIVE --share` | 9 s | `Report R0001 saved in ...` |

`lab/demo_run.py 3` also runs `finding list` and `ask` (not needed for the story). What to say: the 3 missed
items are the deleted ext4 files (G51, same for Sleuth Kit); Sleuth Kit does not carve, ForensicsRE found all 6
carving targets; Sleuth Kit's results were made in the lab VM from the same image
(`lab/demo/truth/scenario3-tsk.json`), because Sleuth Kit is a lab oracle and is not installed on Windows.

**If this fails:** as scenario 2; saved results in `docs/oracle/scenario2-exfil-2026-12-14/scenario3-control/`.

## Before scenarios 4 and 5 (once)

**They run on Windows**, from `D:\ForensicsRE`, not from the live USB: the demo files are not on the stick, and its tool is older.
Versions in ForensicsRE 1.2.0: windows_activity 0.9.1, web_activity 0.1.0, code_viewer 0.32.0, vulnerability_check 0.44.2 and
programs_malware 0.64.0. `py -3.14 run.py board` shows them.

**One-command check:** `py -3.14 lab/demo_run.py 4` (then 5). It checks the files against their SHA-256, runs every command
below in a new case and checks every expected line. PASS or FAIL: about 5 seconds for 4, about 15 for 5.

The files are in `lab\demo\` (git-ignored; SHA-256 in `lab/demo/traces.sha256` and `lab/demo/programs.sha256`). All were made
on purpose for this demo: the Windows traces on the owner's own Windows 10 lab VM, the scan of the owner's own lab VM. No
program is ever run, only read.

## Scenario 4: Windows traces (about 6 s of commands)

(Names: in this document the computer is called LAB-PC, the account labuser and the USB stick LABSTICK. The real evidence files are not in
the repository and show other names; `...` in the tables stands for them.)

Story: three kinds of traces from one Windows 10 computer (LAB-PC). A USB stick was connected, two event logs were
cleared 45 seconds after it was removed, and 86 minutes after the clearing someone used the browser. Case `DEMO-P4-LIVE`.

**Commands for scenario 4: copy from here, one line at a time** (rehearsal: another ending instead of `-LIVE`):

```
py -3.14 run.py init --case-id DEMO-P4-LIVE --examiner "Your name" --title "Windows traces" --authorized  # step 1
py -3.14 run.py evidence add lab\demo\windows\SYSTEM.hiv --case DEMO-P4-LIVE  # step 2
py -3.14 run.py analyze --case DEMO-P4-LIVE --evidence E001 --addon windows_activity  # step 3
py -3.14 run.py finding show --case DEMO-P4-LIVE F0001  # step 4
py -3.14 run.py evidence add lab\demo\windows\Security.evtx --case DEMO-P4-LIVE  # step 5
py -3.14 run.py analyze --case DEMO-P4-LIVE --evidence E002 --addon windows_activity  # step 6
py -3.14 run.py finding show --case DEMO-P4-LIVE F0003  # step 7
py -3.14 run.py evidence add lab\demo\windows\System.evtx --case DEMO-P4-LIVE  # step 8
py -3.14 run.py analyze --case DEMO-P4-LIVE --evidence E003 --addon windows_activity  # step 9
py -3.14 run.py evidence add lab\demo\web\History --case DEMO-P4-LIVE  # step 10
py -3.14 run.py analyze --case DEMO-P4-LIVE --evidence E004 --addon web_activity  # step 11
py -3.14 run.py finding show --case DEMO-P4-LIVE F0006  # step 12
py -3.14 run.py finding list --case DEMO-P4-LIVE --min-severity low  # step 13
py -3.14 run.py evidence verify --case DEMO-P4-LIVE  # step 14
py -3.14 run.py custody verify --case DEMO-P4-LIVE  # step 15
py -3.14 run.py report --case DEMO-P4-LIVE --share  # step 16
```

The table below gives the expected lines for each step. **Do not copy its commands:** they keep the name `DEMO-P4`, because
`lab/demo_run.py 4` and a test read them, and the case `DEMO-P4` already exists. Where it prints `DEMO-P4`, you see `DEMO-P4-LIVE`.

| # | Command | Time | Expected lines |
|---|---|---|---|
| 1 | `py -3.14 run.py init --case-id DEMO-P4 --examiner "Your name" --title "Windows traces" --authorized` | 0.4 s | `Case DEMO-P4 created ...`, `Authorization recorded in the custody log.` |
| 2 | `py -3.14 run.py evidence add lab\demo\windows\SYSTEM.hiv --case DEMO-P4` | 0.4 s | `E001 added`, `sha256 e8d3755c...ff28311` |
| 3 | `py -3.14 run.py analyze --case DEMO-P4 --evidence E001 --addon windows_activity` | 0.5 s | `USB storage history: 1 device in ControlSet001 of computer ...`; `HP USB Flash Drive USB Device, serial ..., last connected 2026-12-18 01:13:33 UTC, drive letter E:` |
| 4 | `py -3.14 run.py finding show --case DEMO-P4 F0001` | 0.4 s | `Last connected: 2026-12-18 01:13:33 UTC`, `Last removed: 2026-12-18 01:15:02 UTC`, `whether any file was copied to or from the device: the registry does not record that` |
| 5 | `py -3.14 run.py evidence add lab\demo\windows\Security.evtx --case DEMO-P4` | 0.3 s | `E002 added`, `sha256 46b26581...5e0e7b` |
| 6 | `py -3.14 run.py analyze --case DEMO-P4 --evidence E002 --addon windows_activity` | 0.4 s | `Event log Security: 1 event`, `Windows event log was cleared: Security, by account ..., 2026-12-18 01:15:47 UTC` |
| 7 | `py -3.14 run.py finding show --case DEMO-P4 F0003` | 0.3 s | `The first event has number 1130, so 1129 earlier events are not in this file (cleared, overwritten or left out by an export)` |
| 8 | `py -3.14 run.py evidence add lab\demo\windows\System.evtx --case DEMO-P4` | 0.4 s | `E003 added`, `sha256 bce2f1a7...b2da62` |
| 9 | `py -3.14 run.py analyze --case DEMO-P4 --evidence E003 --addon windows_activity` | 0.5 s | `Event log System: 294 events, 2026-12-18 00:34:06 UTC to 2026-12-18 01:15:47 UTC`, `Windows event log was cleared: Application, by account ..., 2026-12-18 01:15:47 UTC` |
| 10 | `py -3.14 run.py evidence add lab\demo\web\History --case DEMO-P4` | 0.4 s | `E004 added`, `sha256 c0bf616b...193332` |
| 11 | `py -3.14 run.py analyze --case DEMO-P4 --evidence E004 --addon web_activity` | 0.5 s | `Browser history read: 17 visits to 13 addresses, 2026-12-18 02:41:54 UTC to 2026-12-18 02:43:50 UTC`, `File was downloaded in the browser: Paro_Taktsang,_Bhutan_(edited).jpg, 84259 bytes, 2026-12-18 02:43:56 UTC`, `Search terms in the browser history: 1` |
| 12 | `py -3.14 run.py finding show --case DEMO-P4 F0006` | 0.4 s | `http://example.com/ (Example Domain; typed or chosen in the address bar)`, `https://nmap.org/ (Nmap: the Network Mapper - Free Security Scanner; automatic redirect)` |
| 13 | `py -3.14 run.py finding list --case DEMO-P4 --min-severity low` | 0.3 s | `F0001 low`, `F0002 medium`, `F0004 medium`, `F0007 low` |
| 14 | `py -3.14 run.py evidence verify --case DEMO-P4` | 0.4 s | `E001  OK  fingerprints match`, `E004  OK  fingerprints match` |
| 15 | `py -3.14 run.py custody verify --case DEMO-P4` | 0.3 s | `OK: chain intact (18 entries)` |
| 16 | `py -3.14 run.py report --case DEMO-P4 --share` | 0.5 s | `Report R0001 saved in ...` |

**What to say** (one line per step):

- Steps 3 and 4: "The registry remembers the stick: name, serial number, drive letter, connected and removed. It does not say that files were copied."
- Step 6: "Clearing the Security log leaves one event behind: event 1102, with the account and the time."
- Step 7: "The only event left has number 1130. So 1,129 earlier events are not in this file."
- Step 9: "The Application log was cleared too. The System log wrote that down as event 104."
- Steps 11 and 12: "The browser was used 86 minutes **after** the clearing: two typed addresses, one search, one saved picture. 'Save image as' counts as a download."
- Step 15: "Every step is in the custody log, and the chain is intact."

**Say (two limits):**

- "The stored times are 13 hours ahead. The computer was set to Pacific time, UTC-8, but its clock showed Pakistan time, UTC+5. So Windows stored every UTC time 13 hours ahead."
- "The USB history shows that a stick was connected. It does not show which files were copied."

**The lesson: always check the source clock.** Every time above comes from the computer itself, and its clock was wrong. The
VM was set to Pacific time (UTC-8), but its clock showed Pakistan time (UTC+5). So Windows stored every UTC time
8 + 5 = 13 hours ahead. The tool shows the stored times, because that is what the evidence says, and lists the clock under
"Not checked". The examiner corrects them, and writes down why:

| What happened | Stored in the file (UTC) | Corrected, minus 13 hours (UTC) | Pakistan time |
|---|---|---|---|
| Stick connected | 2026-12-18 01:13:33 | 2026-12-17 12:13:33 | 17:13:33 |
| Stick removed | 2026-12-18 01:15:02 | 2026-12-17 12:15:02 | 17:15:02 |
| Security and Application logs cleared | 2026-12-18 01:15:47 | 2026-12-17 12:15:47 | 17:15:47 |
| First visit in the browser | 2026-12-18 02:41:54 | 2026-12-17 13:41:54 | 18:41:54 |
| Picture saved (download ended) | 2026-12-18 02:44:06 | 2026-12-17 13:44:06 | 18:44:06 |

One line to say: "The order and the gaps between events are right; the date and the hour are not. That is why an examiner
compares the computer's clock with a trusted one and notes the difference." (Here the difference was known from the file copy:
files written at 17:15 VM clock showed 18 December, 06:15, on the host.)

**Likely questions:**

- *Were files copied to the stick?* "The registry does not record that. The stick itself or other traces would be needed."
- *Did the owner of this account clear the logs?* "The log names an account, not a person."
- *Is clearing a log always a bad sign?* "No. It can be normal maintenance. It matters together with the other traces, and the order alone does not show a reason."
- *Can the 1,129 events be brought back?* "Not from this file. Older copies, backups or a log server may have them. We did not search unused disk space."
- *What if someone deletes the log file instead of clearing it?* "Then there is no event 1102. Only gaps may show it. That is a known limit (G57)."
- *Why does the history show a redirect to nmap.org, not a click?* "The search page first opens its own address, which sends the browser on. The tool says 'automatic redirect' so nobody reads it as typed."
- *What about private windows?* "They are not written to this file."
- *How do you know the reader is right?* "The registry was compared with hivex: 33,681 keys and 75,212 values equal. All 295 events are equal to Windows' own reader. The browser rows are equal to the sqlite3 program."

**If this fails:** a wrong SHA-256 in step 2, 5, 8 or 10 means another file: use the copy with the hash in
`lab/demo/traces.sha256`. Finding numbers differ if steps were run in another order: use `finding list`. Anything else:
`py -3.14 lab/demo_run.py 4`, or show the saved output in `docs/oracle/runbook-rehearsal-4-5-2026-12-17.txt`.

## Scenario 4b (optional): a program, a file and a stick (about 4 s of commands)

Not part of the five scenarios: skip it when time is short. It has its own case `DEMO-P4X`, so scenario 4 keeps its finding
numbers and custody count. Check: `py -3.14 lab/demo_run.py 4b`.

Story: the same Windows 10 computer, about nine hours later on its own clock. Notepad opened a file. Which file, and where was it?

| # | Command | Time | Expected lines |
|---|---|---|---|
| 1 | `py -3.14 run.py init --case-id DEMO-P4X --examiner "Your name" --title "Program, file and stick" --authorized` | 0.4 s | `Case DEMO-P4X created ...` |
| 2 | `py -3.14 run.py evidence add lab\demo\windows\prefetch\NOTEPAD.EXE-C5670914.pf --case DEMO-P4X` | 0.4 s | `E001 added`, `sha256 5f6cc747...1e68006` |
| 3 | `py -3.14 run.py analyze --case DEMO-P4X --evidence E001 --addon windows_activity` | 0.5 s | `Windows recorded runs of a program: NOTEPAD.EXE, 5 runs, last 2026-12-18 10:03:10 UTC`, `}\FORENSICSRE\DOCS\GAPS.MD`, `}\USERS\...\DESKTOP\TEST.TXT`, `volume serial ...` |
| 4 | `py -3.14 run.py finding show --case DEMO-P4X F0001` | 0.4 s | `Run count: 5`, `2026-12-18 10:00:04 UTC`, `The list does not say at which start a file was touched.`, `who started the program: a Prefetch file does not name a person` |
| 5 | `py -3.14 run.py evidence add lab\demo\windows\recent\GAPS.md.lnk --case DEMO-P4X` | 0.4 s | `E002 added`, `sha256 1e1cbd6a...359878b` |
| 6 | `py -3.14 run.py analyze --case DEMO-P4X --evidence E002 --addon windows_activity` | 0.5 s | `Shortcut points to a file: E:\forensicsre\docs\GAPS.md, removable drive ..., volume serial ...` |
| 7 | `py -3.14 run.py finding show --case DEMO-P4X F0002` | 0.4 s | `Drive: removable; label: ...; volume serial: ...`, `when the shortcut was made or used: that is in the file dates of the shortcut, not inside it` |
| 8 | `py -3.14 run.py evidence verify --case DEMO-P4X` | 0.4 s | `E001  OK  fingerprints match`, `E002  OK  fingerprints match` |
| 9 | `py -3.14 run.py custody verify --case DEMO-P4X` | 0.3 s | `OK: chain intact (10 entries)` |

**What to say:**

- Step 3: "Windows keeps a small card for each program it starts. This one says: Notepad, five runs, and it touched GAPS.MD on a volume with this serial number." (Point at it.)
- Step 6: "The shortcut points to the same file, on a removable drive with the same serial number, and here is its label." (Point at both.)
- Then: "So Prefetch and the shortcut link a program, a file and a stick by one volume serial. The registry in scenario 4 fits: it lists a USB stick as drive E:. This is a consistent story, not proof: no trace names the person."

**Do not say that the registry shows this volume serial.** It does not: it holds the serial number of the *device* (scenario 4, step 3),
not of the *volume*, and that file was copied hours before Notepad opened GAPS.md. It fits by the drive letter E: only, and
Windows gives letters to other sticks too.

**Clock:** the same 13 hours as in scenario 4: 10:03:10 stored is 21:03:10 UTC on 17 December, 02:03:10 on 18 December in Pakistan.

**Likely questions:**

- *Was GAPS.md changed?* "These files do not say. The shortcut keeps the dates from the moment it was written; a later save would not show in it."
- *Which of the five runs opened it?* "Prefetch does not say. The examiner noted the last one, but that note is not in the file."
- *How do you know the reader is right?* "Windows' own unpacker gives the same bytes, and two other readers agree in 149 of 149 fields."

**If this fails:** skip it and go on with scenario 5; nothing else depends on it.

## Optional extra after scenario 4: ask the local AI (EXPERIMENTAL)

Not part of the five scenarios: skip it when time is short. Only **after** step 16, because each question adds entries to the
custody log (so `custody verify` then shows more than 18). Before the demo: start LM Studio with `meta-llama-3-8b-instruct`
on port 1234, and close the browser and other large programs (the model needs much memory).

```
py -3.14 run.py ask --case DEMO-P4-LIVE --ai-chat "was the log cleared and by whom?"
```

- **Say first:** "This part is optional and experimental. It takes about 90 seconds, and the answer can have a wrong meaning, so we check it against the findings."
- **It takes about 90 s** (seen: 83 to 121 s). Start it, then **keep talking while it works**: show the clock table above, or
  say what the AI gets: the findings and their "Not checked" lists, never the evidence files, and nothing leaves this computer.
- **See:** `Written by AI, must be checked`; cleared at 2026-12-18 01:15:47 UTC by account LAB-PC\labuser, with F0002
  and F0004; the answer time; what was cut; the cited findings. Below it the rule-made answer:
  `I cannot answer that from this case.` The exact words of the AI can differ.
- **Say:** "The rule helper is reliable but rigid: it knows only a few questions. The AI understands the question, but its
  answer must be checked. So the tool shows the findings it cites, and the rule-made answer, below it."
- **Known risk: a wrong meaning can pass.** The checks compare finding ids, numbers and words, not the meaning. In a test the
  AI gave the time of removal of the USB stick as the time of installation, and it passed. Read the cited findings aloud.
- **Use only this question.** The server question is usually refused, the password question gets no answer, and the signature
  answer was partly wrong (gap G60).
- **If it fails** (`AI answer not used: ...`): that is the planned fallback. Say: "The tool refuses an AI answer it cannot
  check, and the rule-made answer stays." Then go on with scenario 5.

## Scenario 5: program check (about 20 s of commands)

Story: four questions about programs, answered without running anything: is this file still as it was signed, what does one
changed byte do, what is inside a .NET program, and what does a scan of our own lab server list. Case `DEMO-P5-LIVE`.

**Commands for scenario 5: copy from here, one line at a time** (rehearsal: another ending instead of `-LIVE`):

```
py -3.14 run.py init --case-id DEMO-P5-LIVE --examiner "Your name" --title "Program check" --authorized  # step 1
py -3.14 run.py evidence add lab\demo\program_signed.bin --case DEMO-P5-LIVE  # step 2
py -3.14 run.py analyze --case DEMO-P5-LIVE --evidence E001 --addon programs_malware  # step 3
py -3.14 run.py evidence add lab\demo\program_changed.bin --case DEMO-P5-LIVE  # step 4
py -3.14 run.py analyze --case DEMO-P5-LIVE --evidence E002 --addon programs_malware  # step 5
py -3.14 run.py finding show --case DEMO-P5-LIVE F0007  # step 6
py -3.14 run.py evidence add lab\demo\dotnet\DemoLogin.bin --case DEMO-P5-LIVE  # step 7
py -3.14 run.py analyze --case DEMO-P5-LIVE --evidence E003 --addon code_viewer  # step 8
py -3.14 run.py evidence add lab\demo\vuln\scan-20261217.xml --case DEMO-P5-LIVE  # step 9
py -3.14 run.py analyze --case DEMO-P5-LIVE --evidence E004 --addon vulnerability_check  # step 10
py -3.14 run.py finding show --case DEMO-P5-LIVE F0013  # step 11
py -3.14 run.py finding list --case DEMO-P5-LIVE --min-severity low  # step 12
py -3.14 run.py evidence verify --case DEMO-P5-LIVE  # step 13
py -3.14 run.py custody verify --case DEMO-P5-LIVE  # step 14
py -3.14 run.py report --case DEMO-P5-LIVE --share  # step 15
```

The table below gives the expected lines for each step. **Do not copy its commands:** they keep the name `DEMO-P5`, because
`lab/demo_run.py 5` and a test read them, and the case `DEMO-P5` already exists. Where it prints `DEMO-P5`, you see `DEMO-P5-LIVE`.

| # | Command | Time | Expected lines |
|---|---|---|---|
| 1 | `py -3.14 run.py init --case-id DEMO-P5 --examiner "Your name" --title "Program check" --authorized` | 0.3 s | `Case DEMO-P5 created ...` |
| 2 | `py -3.14 run.py evidence add lab\demo\program_signed.bin --case DEMO-P5` | 0.4 s | `E001 added`, `sha256 0f88c0d8...eb66bd5` |
| 3 | `py -3.14 run.py analyze --case DEMO-P5 --evidence E001 --addon programs_malware` | 6 s | `the file matches the hash stored in it (certificate chain checked as far as the file goes: 2 certificates, 2 expired by now, time stamp 2026-08-25`, `An expired certificate alone does not mean that something is wrong with the file`, `Attention level: NONE FOUND` |
| 4 | `py -3.14 run.py evidence add lab\demo\program_changed.bin --case DEMO-P5` | 0.4 s | `E002 added`, `size 311488 bytes`, `sha256 13b4e7bb...9a3980c` |
| 5 | `py -3.14 run.py analyze --case DEMO-P5 --evidence E002 --addon programs_malware` | 6 s | `the file does NOT match the hash stored in it: changed after signing, or the signature is from another file`, `Attention level: MEDIUM` |
| 6 | `py -3.14 run.py finding show --case DEMO-P5 F0007` | 0.4 s | `SHA-256 stored in the signature: ea9c1c60...46f7b26`, `SHA-256 of the file now: 4bb9255e...0115acc` |
| 7 | `py -3.14 run.py evidence add lab\demo\dotnet\DemoLogin.bin --case DEMO-P5` | 0.4 s | `E003 added`, `sha256 cd01b80c...65c5598` |
| 8 | `py -3.14 run.py analyze --case DEMO-P5 --evidence E003 --addon code_viewer` | 0.4 s | `.NET code listing: 4 types, 11 methods, 85 instructions (IL instructions, not source code)`, `public static bool CheckPassword(string password) ... ldstr "falcon-2026"` |
| 9 | `py -3.14 run.py evidence add lab\demo\vuln\scan-20261217.xml --case DEMO-P5` | 0.4 s | `E004 added`, `sha256 953c6b23...9b3705f` |
| 10 | `py -3.14 run.py analyze --case DEMO-P5 --evidence E004 --addon vulnerability_check` | 0.4 s | `Nmap scan read: 1 host, 1 open port`, `22/tcp open: ssh, OpenSSH 10.2p1 Ubuntu 2ubuntu3.8`, `28 CVE ids for ssh ... listed by version match from the vulners database, not tested on the target`, `59 exploit database ids for ssh ... not tested on the target` |
| 11 | `py -3.14 run.py finding show --case DEMO-P5 F0013` | 0.4 s | `Highest score in the list: 9.4`, `Score 9.4 (1): CVE-2026-60002`, `distributions such as Ubuntu backport fixes without changing the version` |
| 12 | `py -3.14 run.py finding list --case DEMO-P5 --min-severity low` | 0.3 s | `F0007 medium`, `F0013 low`, `F0014 low` |
| 13 | `py -3.14 run.py evidence verify --case DEMO-P5` | 1.8 s | `E001  OK  fingerprints match`, `E004  OK  fingerprints match` |
| 14 | `py -3.14 run.py custody verify --case DEMO-P5` | 0.3 s | `OK: chain intact (18 entries)` |
| 15 | `py -3.14 run.py report --case DEMO-P5 --share` | 0.6 s | `Report R0001 saved in ...` |

**What to say** (one line per step; steps 3 and 5 take about 6 seconds, so start talking while they work):

- Step 3: "This is a copy of a signed Windows program. The file still matches the hash in its signature. The tool also followed the certificates inside the file: the signer is named Microsoft Windows. Those certificates have ended since the file was signed. That is normal, and Windows normally keeps such a signature valid when it carries a trusted timestamp. The tool read that timestamp: 25 August 2026, before the end dates. It gives no verdict on signer trust."
- Steps 5 and 6: "Same size, one byte changed out of 311,488. Now the two hashes differ, and the attention level goes to medium."
- Step 8: "This is our own small login program. We read its password, falcon-2026, without running it. Never store a password inside a program."
- Step 10: "A scan of our own lab server lists 28 CVE ids and 59 exploit database ids for this version of SSH. That is a list to check, not a result about the server."
- Step 11: "Every line says it: matched by version, not tested. Ubuntu repairs old versions without changing the version number."

**Say (limits):**

- Timestamp, what the tool verifies now: "Our tool read the time stamp itself: 25 August 2026, by the Microsoft Time-Stamp Service. It checked that the stamp belongs to this signature, that the stamp's own signature fits, and that its root certificate is in the trust list of this Windows PC. Microsoft's signtool shows the same date."
- Timestamp, what it still does not verify: "It did not ask whether a certificate was withdrawn, because that needs the internet. It cannot know whether the clock of the stamping service was right. It read only the first stamp of the first signature, and another PC can have another trust list. So it gives no verdict on signer trust."
- **Do not use `ask` in scenario 5:** its answer is not part of the rehearsal. (The old guide wording about signatures was corrected on 2026-12-19.)

**UPX (only if someone asks; scenario 6 shows it). Say:** "The tool unpacks UPX programs in memory with our own code, and accepts the result
only when both checksums fit. The label in the header alone is not enough, and other packers are not unpacked."

**Likely questions:**

- *Does a matching signature mean the program can be trusted?* "No. It means the file is as it was when it was signed. The certificate chain is checked only as far as the file goes, and the root is only looked up in the list of this PC. Signer trust is still your decision: the tool gives no verdict."
- *Why are the certificates expired?* "Certificates are only valid for a limited time, and these ended in October 2026, after the file was signed. Windows normally keeps a signature valid after that when it carries a trusted timestamp, which shows when it was signed. Our tool read it: 25 August 2026, before the end dates. Windows' own check gives the same date. So the expiry does not mean that something is wrong with the file."
- *Who changed the byte?* "We did, for the demo: one letter in the text at the start of the file. The tool cannot say who or why; damage while copying looks the same."
- *Is that the source code?* "No, it is IL, the instruction language of .NET. Comments and most local names are gone."
- *Does this work on every program?* "Only on .NET programs, and renamed or hidden code stays renamed or hidden (G55). It was compared with .NET's own reader: 48 of 48 files equal."
- *So is the server vulnerable?* "We cannot say that from this list. The next step is to compare the installed package version with Ubuntu's security notices."
- *Did you attack the server?* "No. It was one Nmap scan of our own lab machine on a host-only network, and the tool only reads the saved file."
- *Why does the list hold more exploit ids than CVE ids?* "Several entries can belong to one CVE. They are names in a database; none was opened or run."

**If this fails:** a wrong SHA-256 means another file: see `lab/demo/programs.sha256` and `lab/demo/traces.sha256`. Windows
Defender or a copy tool may have moved a `.bin` file: copy it again from the backup. Finding numbers differ if steps were run
in another order: use `finding list`. Anything else: `py -3.14 lab/demo_run.py 5`, or the saved output in
`docs/oracle/runbook-rehearsal-5-2026-12-18.txt`.

## Scenario 6: reverse engineering (about 8 s of commands)

Story: a small program looks suspicious: packed, with hidden text and odd jumps. What is inside, without running it? It is **our own
harmless program** (source: `lab\demo_files\hello_puzzle.c`; it only prints two lines, and the demo never runs it). Case `DEMO-P6-LIVE`.
Check: `py -3.14 lab/demo_run.py 6`.

**Commands for scenario 6: copy from here, one line at a time** (rehearsal: another ending instead of `-LIVE`):

```
py -3.14 run.py init --case-id DEMO-P6-LIVE --examiner "Your name" --title "Reverse engineering" --authorized  # step 1
py -3.14 run.py evidence add lab\demo_files\hello_puzzle.bin --case DEMO-P6-LIVE  # step 2
py -3.14 run.py analyze --case DEMO-P6-LIVE --evidence E001 --extract-unpacked  # step 3
py -3.14 run.py evidence add cases\DEMO-P6-LIVE\work\E001-programs_malware-001-unpacked.bin --case DEMO-P6-LIVE  # step 4
py -3.14 run.py analyze --case DEMO-P6-LIVE --evidence E002  # step 5
py -3.14 run.py finding show --case DEMO-P6-LIVE F0014  # step 6
py -3.14 run.py finding show --case DEMO-P6-LIVE F0015  # step 7
py -3.14 run.py finding show --case DEMO-P6-LIVE F0016  # step 8
py -3.14 run.py analyze --case DEMO-P6-LIVE --evidence E002 --addon code_viewer  # step 9
(Get-Content cases\DEMO-P6-LIVE\work\E002-code_viewer-001-pseudo.txt)[50..71]  # step 10
py -3.14 run.py finding list --case DEMO-P6-LIVE --min-severity low  # step 11
py -3.14 run.py evidence verify --case DEMO-P6-LIVE  # step 12
py -3.14 run.py custody verify --case DEMO-P6-LIVE  # step 13
py -3.14 run.py report --case DEMO-P6-LIVE --share  # step 14
```

The table gives the expected lines. **Do not copy its commands:** they keep the name `DEMO-P6`, because `lab/demo_run.py 6` and a
test read them. Where it prints `DEMO-P6`, you see `DEMO-P6-LIVE`.

| # | Command | Time | Expected lines |
|---|---|---|---|
| 1 | `py -3.14 run.py init --case-id DEMO-P6 --examiner "Your name" --title "Reverse engineering" --authorized` | 0.5 s | `Case DEMO-P6 created ...` |
| 2 | `py -3.14 run.py evidence add lab\demo_files\hello_puzzle.bin --case DEMO-P6` | 0.4 s | `E001 added`, `size   30000 bytes`, `sha256 d0bc04f1...75e5855` |
| 3 | `py -3.14 run.py analyze --case DEMO-P6 --evidence E001 --extract-unpacked` | 1.8 s | `UPX packer marker 'UPX!' found: the real code is compressed.`, `UPX: unpacked in memory (59560 bytes, both UPX checksums fit); saved as work/E001-programs_malware-001-unpacked.bin` |
| 4 | `py -3.14 run.py evidence add cases\DEMO-P6\work\E001-programs_malware-001-unpacked.bin --case DEMO-P6` | 0.5 s | `E002 added`, `size   59560 bytes`, `sha256 09c0e7a4...78826b3` |
| 5 | `py -3.14 run.py analyze --case DEMO-P6 --evidence E002` | 1.1 s | `A 64-bit Linux/Unix dynamically linked program (PIE) for x86-64`, `Abilities found: none matched the rules.`, `Attention level: NONE FOUND: no warning signs matched. This does not mean the file is safe.` |
| 6 | `py -3.14 run.py finding show --case DEMO-P6 F0014` | 0.5 s | `Hello from the demo program: nothing here is harmful`, `XOR key 0x5A at offset 57376: http://demo.invalid/library-at-14-00` |
| 7 | `py -3.14 run.py finding show --case DEMO-P6 F0015` | 0.5 s | `Functions looked up while running (possible): 1`, `Name stands right before the call of dlsym (1): ptrace`, `whether the lookup happens: the program was not run` |
| 8 | `py -3.14 run.py finding show --case DEMO-P6 F0016` | 0.5 s | `Signs of obfuscation: 2 kinds`, `Pairs of opposite conditional jumps to the same place: together they always jump, which confuses disassemblers (confidence medium; 4 found`, `Indicators, not proof.` |
| 9 | `py -3.14 run.py analyze --case DEMO-P6 --evidence E002 --addon code_viewer` | 1.0 s | `Machine code listing: 7 functions, 119 x86-64 instructions (not source code)`, `check_key:    // at 0x11b6, 5 blocks, 1 loops`, `cmp edx,0x7c9e704f` |
| 10 | `(Get-Content cases\DEMO-P6\work\E002-code_viewer-001-pseudo.txt)[50..71]` | 0.4 s | `u64 check_key(u64 rdi)`, `while (1) {`, `rdx = (u64)(((u32)rdx + ((u32)rdx << 5)) + (u32)(i32)(i8)(u8)rax);`, `return (u64)(u8)((u32)rdx == 0x7c9e704f);` |
| 11 | `py -3.14 run.py finding list --case DEMO-P6 --min-severity low` | 0.4 s | `F0014 low`, `F0015 low`, `F0016 low` |
| 12 | `py -3.14 run.py evidence verify --case DEMO-P6` | 0.5 s | `E001  OK  fingerprints match`, `E002  OK  fingerprints match` |
| 13 | `py -3.14 run.py custody verify --case DEMO-P6` | 0.4 s | `OK: chain intact (12 entries)` |
| 14 | `py -3.14 run.py report --case DEMO-P6 --share` | 0.6 s | `Report R0001 saved in ...` |

**What to say:**

- First: "We wrote this program for the demo. It is harmless, but it uses the same tricks that real malware uses to hide."
- Step 3: "The program is packed with UPX, like a vacuum bag. Our own code opened the bag in memory. Both checksums that UPX stored fit. Nothing was run."
- Step 5: "Now something important: no rule matches, and the tool still says: this does not mean the file is safe. The interesting parts are in the separate findings."
- Step 6: "Two texts were hidden: one in base64, one changed with a one-byte key. The address is invented and does not exist."
- Step 7: "The program asks for the function ptrace while it runs, so ptrace is not in the list of functions it uses. Debuggers use ptrace, and ordinary programs look functions up this way too."
- Step 8: "Four pairs of jumps that always jump. They are there only to confuse a reader. The sign says: look here. It does not say why."
- Steps 9 and 10: "This is the machine code, and this is our simple pseudo-C. It shows the idea of the password check: multiply by 33, add the next letter, compare with one number. It is not the original source."

**Say (limits):**

- "Static reading only: the program was not run. What it would do with other input or later, we do not say."
- "UPX only: other packers (Themida, VMProtect, MPRESS) are not unpacked."
- "The pseudo-C is for Intel programs, function by function. What the tool cannot turn into C stays as assembly. Names such as check_key are visible only because this program exports them."
- "Simple hiding only: a one-byte key here. Text with real encryption, or made while running, stays hidden."

**Likely questions:**

- *Is the program malicious?* "The tool does not say that about any file. It shows signs. We know this one is harmless because we wrote it."
- *How do you know the unpacked file is right?* "UPX stores two checksums and both fit. In the lab, our unpacker was also compared with the original programs."
- *How do you know the pseudo-C is right?* "In the lab we compiled our pseudo-C again and compared the answers with the original functions (numbers in `docs/oracle`). That was done for test functions, not for every program."
- *Can you find the password?* "Not from the code alone: it keeps only a number made from the password. Many texts could give the same number."

**If this fails:** a wrong SHA-256 in step 2 means another file: the right value is in `lab/demo_files/files.sha256`. If step 10 shows
other lines, open the file in `cases\DEMO-P6-LIVE\work\` and look for `check_key`. Anything else: `py -3.14 lab/demo_run.py 6`.

## Scenario 7: vulnerability check of our own lab server (about 60 s of commands)

Story: an old server stands in our lab. What does it offer, what is weak, and what is only possible? The target is **Metasploitable 2**,
a practice VM that is weak on purpose. It is our own VM on the closed network VMnet2. One address only, safe checks only. Case
`DEMO-P7-LIVE`. Check: `py -3.14 lab/demo_run.py 7`.

**Before this scenario (10 minutes earlier):** start the VM "Metasploitable2" in VMware and wait 3 minutes: while it starts, some
services are missing and the finding numbers differ. Its address comes from VMware and can change. Find it in PowerShell:

```
arp -a | findstr 00-0c-29-e3-ed-40
```

Expected: `192.168.20.128`. Empty output: type `ping 192.168.20.128` and look again. Another address: use it in step 2 (and
`py -3.14 lab/demo_run.py 7 --target ADDRESS`). It must begin with 192.168.20. If it does not, use scenario 7-offline.
Never scan an address that is not your own lab VM. Step 2 also needs the CVE list `lab\out\cve-index-3.sqlite` (on this PC, not in git).

**Commands for scenario 7: copy from here, one line at a time** (rehearsal: another ending instead of `-LIVE`):

```
py -3.14 run.py init --case-id DEMO-P7-LIVE --examiner "Your name" --title "Vulnerability check" --authorized  # step 1
py -3.14 run.py vuln run --case DEMO-P7-LIVE --target 192.168.20.128 --data lab\out\cve-index-3.sqlite --authorized  # step 2
py -3.14 run.py finding list --case DEMO-P7-LIVE --min-severity low  # step 3
py -3.14 run.py finding show --case DEMO-P7-LIVE F0027  # step 4
py -3.14 run.py finding show --case DEMO-P7-LIVE F0018  # step 5
py -3.14 run.py finding show --case DEMO-P7-LIVE F0001  # step 6
py -3.14 run.py custody verify --case DEMO-P7-LIVE  # step 7
py -3.14 run.py report --case DEMO-P7-LIVE --share  # step 8
```

The table gives the expected lines. **Do not copy its commands:** they keep the name `DEMO-P7` for `lab/demo_run.py 7` and a test.

| # | Command | Time | Expected lines |
|---|---|---|---|
| 1 | `py -3.14 run.py init --case-id DEMO-P7 --examiner "Your name" --title "Vulnerability check" --authorized` | 0.5 s | `Case DEMO-P7 created ...`, `Authorization recorded in the custody log.` |
| 2 | `py -3.14 run.py vuln run --case DEMO-P7 --target 192.168.20.128 --data lab\out\cve-index-3.sqlite --authorized` | 55 s | `Scope: 192.168.20.128 (1 address, 164 TCP ports, 31 UDP ports). Answering: 1.`, `FTP answers without encryption`, `The SSH server offers a key exchange with a group of 1,024 bits`, `The server shows lists of its folders`, `3 CVE entries for vsftpd 2.3.4 on 192.168.20.128:21/tcp: possible, based on the version; not tested on the target` |
| 3 | `py -3.14 run.py finding list --case DEMO-P7 --min-severity low` | 0.5 s | `medium   vulnerability_check VNC (remote screen) answers without encryption`, `CVE entries for openssh 4.7 p1 on 192.168.20.128:22/tcp: possible, based on the version; not tested on the target` |
| 4 | `py -3.14 run.py finding show --case DEMO-P7 F0027` | 0.5 s | `CVE-2011-2523 (CVSS 3.1 9.8 critical): listed version: 2.3.4`, `names only, nothing was opened or run`, `whether the version is right: it comes from what the service says about itself` |
| 5 | `py -3.14 run.py finding show --case DEMO-P7 F0018` | 0.5 s | `How it was found: safe active check.`, `diffie-hellman-group1-sha1`, `Who advises against it: RFC 9142`, `What helps: Take these names out of the kexalgorithms setting of the SSH server.` |
| 6 | `py -3.14 run.py finding show --case DEMO-P7 F0001` | 0.5 s | `weaknesses that only show when they are tried out: nothing was tried` |
| 7 | `py -3.14 run.py custody verify --case DEMO-P7` | 0.4 s | `OK: chain intact (7 entries)` |
| 8 | `py -3.14 run.py report --case DEMO-P7 --share` | 0.8 s | `Report R0001 saved in ...` |

**What to say:**

- Step 1: "This is our own practice server, on a network without internet. We have permission, and the tool writes that into the custody log."
- Step 2, while it works (about 55 seconds; up to about 70 seconds more when the IRC server of the VM refuses because of too many connections, then the tool waits and asks it again): "The tool may contact only this one address. It knocks on 164 usual ports and 31 UDP ports, reads what the services say, and asks harmless questions. It tries no attack and no password."
- Step 2, result: "Every line says how it was found. 'Safe active check' means the server really offers it. 'Version match' means: this version is on a list."
- Step 4: "The server says it runs vsftpd 2.3.4. The list names CVE-2011-2523 for this version. The tool says 'possible, based on the version; not tested'. It does not say that the server is vulnerable."
- Step 5: "This one is not a guess: the server itself offers an old key exchange. The finding names the source and what helps."
- Step 6: "And this is what we did not check."

**Say (limits):**

- "Safe checks only: no exploits, no password guessing, no overload. Weaknesses that only show in an attack are not seen."
- "The CVE entries are a match by version. Distributions repair old versions without changing the number, and a server can give a wrong version."
- "Only 164 usual TCP ports and 31 UDP ports were asked; `--ports all` asks all 65,535 (about 7 minutes, see the tour). Services that greet slowly are waited for and asked in their own language; a few (rlogin, distccd) still stay 'not recognised'."
- "The offline list is from 19 December 2026. Nothing was sent to the internet."

**Likely questions:**

- *Is this server vulnerable?* "This VM is made to be weak, so probably yes. But our tool did not test that. It says 'possible' and shows why."
- *Why only 'low' for a CVE with a score of 9.8?* "Because a version match alone is weak evidence. The score of the CVE stands in the finding."
- *Why do you not run the exploit to be sure?* "An exploit can break a system or change it. A forensic tool must not do that."
- *How do you know the scan is right?* "In the lab, each part was compared with a second tool on our own Ubuntu server: ports with nmap, SSH with ssh-audit, TLS with openssl. On this old VM the same scan gave the same result four times in a row, and Nmap saw the same 22 TCP ports, plus 8 that our list does not ask. Versions were equal where both tools read one."

**If this fails:** no answer means the VM is off, still starting or has another address: go to scenario 7-offline, or show the saved output in `docs/oracle/demo-scenario7-2026-12-20.txt`. Finding numbers differ
if the VM was still starting: use `finding list`.

## Scenario 7-offline: the same lab server from a saved scan (about 12 s of commands)

Use this **instead of scenario 7** when the VM does not start or has no address. It contacts nothing. It reads our own Nmap file of the
same VM, made on 20 December 2026 (`lab/demo_files/metasploitable-nmap.xml`; one address, all TCP ports, only Nmap scripts of the group
"safe"). Case `DEMO-P7F-LIVE`. Check: `py -3.14 lab/demo_run.py 7-offline`. It needs the CVE list `lab\out\cve-index-3.sqlite` too.

**Commands for scenario 7-offline: copy from here, one line at a time** (rehearsal: another ending instead of `-LIVE`):

```
py -3.14 run.py init --case-id DEMO-P7F-LIVE --examiner "Your name" --title "Vulnerability check, saved scan" --authorized  # step 1
py -3.14 run.py evidence add lab\demo_files\metasploitable-nmap.xml --case DEMO-P7F-LIVE --note "our own Nmap scan of our lab server"  # step 2
py -3.14 run.py analyze --case DEMO-P7F-LIVE --evidence E001 --addon vulnerability_check  # step 3
py -3.14 run.py vuln match --case DEMO-P7F-LIVE --evidence E001 --data lab\out\cve-index-3.sqlite  # step 4
py -3.14 run.py finding show --case DEMO-P7F-LIVE F0003  # step 5
py -3.14 run.py finding show --case DEMO-P7F-LIVE F0001  # step 6
py -3.14 run.py evidence verify --case DEMO-P7F-LIVE  # step 7
py -3.14 run.py custody verify --case DEMO-P7F-LIVE  # step 8
py -3.14 run.py report --case DEMO-P7F-LIVE --share  # step 9
```

The table gives the expected lines. **Do not copy its commands:** they keep the name `DEMO-P7F` for `lab/demo_run.py 7-offline` and a test.

| # | Command | Time | Expected lines |
|---|---|---|---|
| 1 | `py -3.14 run.py init --case-id DEMO-P7F --examiner "Your name" --title "Vulnerability check, saved scan" --authorized` | 0.5 s | `Case DEMO-P7F created ...`, `Authorization recorded in the custody log.` |
| 2 | `py -3.14 run.py evidence add lab\demo_files\metasploitable-nmap.xml --case DEMO-P7F --note "our own Nmap scan of our lab server"` | 0.5 s | `sha256 eb8f6b70...adf7a705` |
| 3 | `py -3.14 run.py analyze --case DEMO-P7F --evidence E001 --addon vulnerability_check` | 0.5 s | `Nmap scan read: 1 host, 30 open ports`, `21/tcp open: ftp, vsftpd 2.3.4`, `445/tcp open: netbios-ssn, Samba smbd 3.0.20-Debian` |
| 4 | `py -3.14 run.py vuln match --case DEMO-P7F --evidence E001 --data lab\out\cve-index-3.sqlite` | 7 s | `CVE list: 430168 entries, as of 2026-12-19`, `3 CVE entries for vsftpd 2.3.4 on 192.168.20.128 port 21/tcp: possible, based on the version; not tested on the target`, `65 CVE entries for openssh 4.7 p1` |
| 5 | `py -3.14 run.py finding show --case DEMO-P7F F0003` | 0.5 s | `CVE-2011-2523 (CVSS 3.1 9.8 critical): listed version: 2.3.4`, `names only, nothing was opened or run`, `whether the version is right: it comes from what the service says about itself` |
| 6 | `py -3.14 run.py finding show --case DEMO-P7F F0001` | 0.5 s | `Nmap version: 7.98`, `ports and services the scan did not reach` |
| 7 | `py -3.14 run.py evidence verify --case DEMO-P7F` | 0.4 s | `E001  OK  fingerprints match` |
| 8 | `py -3.14 run.py custody verify --case DEMO-P7F` | 0.4 s | `OK: chain intact (7 entries)` |
| 9 | `py -3.14 run.py report --case DEMO-P7F --share` | 0.8 s | `Report R0001 saved in ...` |

**What to say:**

- Step 1: "The practice server is not running now, so I use a scan that we saved. This step contacts no computer."
- Step 2: "The scan file is evidence like any other file: it gets a fingerprint first."
- Step 3: "This file was made with Nmap, a well-known scanner, not with our tool. Our tool reads it: 30 open ports."
- Step 4: "Now each version is compared with an offline list. Every line says 'possible, based on the version; not tested on the target'."
- Step 5: "The server said it runs vsftpd 2.3.4. The list names CVE-2011-2523 for it. That does not say that the server is vulnerable."
- Step 6: "And this is what we did not check."

**Say (limits):**

- "The scan is from 20 December 2026 and was made with Nmap. It shows the server at that time, not today."
- "The CVE entries are a match by version. Distributions repair old versions without changing the number, and a server can give a wrong version."
- "A service without a readable version gets no useful match. Samba is an example: Nmap shows 3.0.20-Debian, but our match does not use this text yet."
- "The checks of scenario 7 that ask the server itself, such as weak SSH settings, are not part of this: a saved scan cannot answer them."
- "Nmap's safe scripts were used: no exploits, no password guessing, no overload. One of them logged in to FTP as 'anonymous', which this server allows to everybody."

**Likely questions:**

- *Why use Nmap if you have your own scanner?* "Scenario 7 uses our own. This is the plan B. It also was our check: on 20 December Nmap saw all 22 TCP ports that our tool had found, and the versions were equal where both tools read one. Nmap saw 8 more, because it asked all 65,535 ports and ours asks 160."
- *Zero entries for a service: is it safe?* "No. It only means that nothing in the list fits. The tool does not say 'safe'."

**If this fails:** show the saved output in `docs/oracle/demo-scenario7-offline-2026-12-20.txt`.

## Capabilities tour (optional, about 15 s of commands)

Not one of the scenarios: single commands to show a feature when someone asks. Every line ran and gave PASS on 2026-12-20
(`py -3.14 lab/demo_run.py tour`; it starts and stops the TLS test server itself). The files are our own and harmless
(`lab\demo_files\tour`, made by `lab\demo_files\make_tour.py`). Signatures are in scenario 5, unpacking and pseudo-C in scenario 6.
Case `DEMO-T-LIVE`; the finding numbers are right only when the steps are run in this order.

**Before the TLS step,** start the small test server in a second PowerShell window, and stop it afterwards with Ctrl+C:
`py -3.14 lab/demo_files/tls_server.py`. **The SSH step** needs the VM "Ubuntu ForensicsRE" (192.168.10.137) to be running. **The
packages step** needs Ubuntu's list in `lab\out\va-data` (it is on the owner's PC, not in git).

**Steps 23 to 47 (added 2026-12-21, run 5; the custody check, then step 48, is step 57 since run 2026-12-21e).** Steps 41 to 47 need Metasploitable (192.168.20.128, VMnet2) running; step 44 needs
`lab\out\cve-index-3.sqlite`; step 46 needs our own SNMP test server in the VM and its two made-up test passwords. Before step 46, in
PowerShell: `ssh forensicsre-vm bash vx11_snmpd.sh start`, then `$env:FRE_SNMP_AUTH = "vx11-auth-pass"` and `$env:FRE_SNMP_PRIV = "vx11-priv-pass"`;
afterwards `ssh forensicsre-vm bash vx11_snmpd.sh stop`. Step 47 takes about 7 minutes: show it only if there is time.
(`lab/demo_run.py tour` does all of this itself.) Files over 16 GiB are not in the tour: a big file does not fit in a demo.

**Steps 90 to 100 (added in run 2026-12-22f, tour-3; the custody check is now step 101):** 90 to 92 an Excel 5/95 macro sheet as text (rx-28); 93 to 95 an AES key that the code writes (rx-29); 96 to 98 an ARM64 XOR decoding loop: one sign alone makes no finding, so step 98 shows it in the saved report (rx-31); 99 weak Debian TLS and OpenVPN keys in a copy of a system (vx-19); 100 needs Metasploitable: a version, or "version not shown by the service" (vx-21). The files are copies of the test files (`make_tour.py`). Not in the tour: a 20 GiB file (rx-30), Level 2 over a login (vx-18, needs the VM with sudo), DHCP for IPv6 (vx-20, needs administrator rights in the VM and our own test service).

**Steps 57 to 89 (added in run 2026-12-22, tour-2).** One step or a few per new item: 57 to 59 Excel 4 text rebuilt from pieces (xlm-03);
60 to 62 a text behind AES-CFB1 (rx-15); 63 and 64 MIPS16e (rx-16); 65 and 66 ARM64 SVE (rx-17); 67 to 69 adcx, adox and XOP (rx-18); 70 and 71 C library functions in a stripped
MIPS program (rx-19); 72 to 77 PPMd inside ZIP and an Inno Setup installer with its own password (rx-20); 78 to 80 C# attributes and events (rx-21); 81 and 82 an old UPX 32-bit
library (rx-22); 83 to 85 a Python finally part with a try of its own (rx-23, partly done); 86 CIS Level 2 and a weak Debian key of 2008 (vx-13, vx-15); 87 flatpaks (vx-14,
needs `lab\out\cve-index-3.sqlite`); 88 SQL Server asked safely (vx-16); 89 SNMPv3 with Cisco's AES-256 (vx-17). rx-24 (big files faster) has no step: its results are the same
as before by design, and a big file does not fit in a demo. **Before step 88,** start our SQL Server stand-in in a second PowerShell window (it answers only the question before
a login, and stops by itself after 10 minutes): `py -3.14 lab/fake_mssql.py 1433 14340 15.0.2000.5 0 600`. **Before step 89,** start our own net-snmp in the VM (it needs the
build in /tmp/vx17 of `lab/vx17_snmpd.sh build`, which is lost when the VM restarts): `scp lab/vx17_snmpd.sh forensicsre-vm:/run/user/1000/` and
`ssh forensicsre-vm bash /run/user/1000/vx17_snmpd.sh start`, with the same two test passwords in `$env:FRE_SNMP_AUTH` and `$env:FRE_SNMP_PRIV` as step 46; afterwards
`ssh forensicsre-vm bash /run/user/1000/vx17_snmpd.sh stop`. (`lab/demo_run.py tour` does all of this itself.)

**Steps 48 to 56 (added in run 2026-12-21e).** 48 to 50: a text behind AES-CFB8, its key in the same file (rx-13); 51 to 53: Excel 4 formulas in a .xlsb file (xlm-02); 54 and 55: MIPS vector code (MSA, rx-14); 56: four more service names from greetings, Metasploitable running (vx-12; ports 512 and 514 get half a minute each). Steps 50 and 53 read the saved finding text, because finding numbers depend on every step before them.
**Commands for the tour: copy from here, one line at a time** (rehearsal: another ending instead of `-LIVE`):

```
py -3.14 run.py init --case-id DEMO-T-LIVE --examiner "Your name" --title "Capabilities tour" --authorized  # step 1: Start
py -3.14 run.py evidence add lab\demo_files\tour\shapes.class --case DEMO-T-LIVE  # step 2: Java
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E001 --addon code_viewer  # step 3: Java
(Get-Content cases\DEMO-T-LIVE\work\E001-code_viewer-001-source.txt)[22..35]  # step 4: Java source
py -3.14 run.py evidence add lab\demo_files\tour\round.dex --case DEMO-T-LIVE  # step 5: Android (DEX)
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E002 --addon code_viewer  # step 6: Android (DEX)
py -3.14 run.py evidence add lab\demo\dotnet\DemoLogin.bin --case DEMO-T-LIVE  # step 7: .NET
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E003 --addon code_viewer  # step 8: .NET
(Get-Content cases\DEMO-T-LIVE\work\E003-code_viewer-001-source.txt)[11..14]  # step 9: C# source
py -3.14 run.py evidence add lab\demo_files\tour\bundle.zip --case DEMO-T-LIVE  # step 10: Archive
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E004  # step 11: Archive
py -3.14 run.py finding show --case DEMO-T-LIVE F0010  # step 12: Archive
py -3.14 run.py evidence add lab\demo_files\tour\form_with_script.pdf --case DEMO-T-LIVE  # step 13: PDF
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E005  # step 14: PDF
py -3.14 run.py finding show --case DEMO-T-LIVE F0013  # step 15: PDF
py -3.14 run.py evidence add lab\demo_files\tour\letter_with_macro.doc --case DEMO-T-LIVE  # step 16: Macro
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E006  # step 17: Macro
py -3.14 run.py finding show --case DEMO-T-LIVE F0017  # step 18: Macro
py -3.14 run.py vuln scan --case DEMO-T-LIVE --target 127.0.0.1 --ports 8443 --authorized  # step 19: TLS
py -3.14 run.py vuln ssh --case DEMO-T-LIVE --target 192.168.10.137 --authorized  # step 20: SSH ciphers
py -3.14 run.py vuln packages --case DEMO-T-LIVE --system lab\demo_files\tour\linux_copy --list lab\out\va-data\com.ubuntu.resolute.usn.oval.xml.bz2  # step 21: Packages
py -3.14 run.py vuln settings --case DEMO-T-LIVE --system lab\demo_files\tour\linux_copy  # step 22: Hardening
py -3.14 run.py evidence add lab\demo_files\tour\hidden_aes.bin --case DEMO-T-LIVE  # step 23: AES-hidden text
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E007  # step 24: AES-hidden text
py -3.14 run.py finding show --case DEMO-T-LIVE F0041  # step 25: AES-hidden text
py -3.14 run.py evidence add lab\demo_files\tour\calc_arm --case DEMO-T-LIVE  # step 26: ARM code
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E008 --addon code_viewer  # step 27: ARM code
py -3.14 run.py evidence add lab\demo_files\tour\calc_mips --case DEMO-T-LIVE  # step 28: MIPS code
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E009 --addon code_viewer  # step 29: MIPS code
py -3.14 run.py evidence add lab\demo_files\tour\sample-3.12.pyc --case DEMO-T-LIVE  # step 30: Python
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E010 --addon code_viewer  # step 31: Python
py -3.14 run.py evidence add lab\demo_files\tour\async_demo.bin --case DEMO-T-LIVE  # step 32: C# async, lambdas
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E011 --addon code_viewer  # step 33: C# async, lambdas
(Get-Content cases\DEMO-T-LIVE\work\E011-code_viewer-001-source.txt)[55,421]  # step 34: C# async, lambdas
py -3.14 run.py evidence add lab\demo_files\tour\locked_program.zip --case DEMO-T-LIVE  # step 35: Locked archive
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E012 --addon programs_malware --password-file lab\demo_files\tour\zip_password.txt  # step 36: Locked archive
py -3.14 run.py finding show --case DEMO-T-LIVE F0051  # step 37: Locked archive
py -3.14 run.py evidence add lab\demo_files\tour\lantern.apk --case DEMO-T-LIVE  # step 38: Android native code
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E013 --addon code_viewer  # step 39: Android native code
py -3.14 run.py finding show --case DEMO-T-LIVE F0056  # step 40: Android native code
py -3.14 run.py vuln os --case DEMO-T-LIVE --target 192.168.20.128 --authorized  # step 41: OS guess
py -3.14 run.py vuln services --case DEMO-T-LIVE --target 192.168.20.128 --udp 53,111,137,161 --authorized  # step 42: UDP
py -3.14 run.py vuln services --case DEMO-T-LIVE --target 192.168.20.128 --ports 139,445 --authorized  # step 43: Samba version
py -3.14 run.py vuln match --case DEMO-T-LIVE --services --data lab\out\cve-index-3.sqlite  # step 44: Samba version
py -3.14 run.py vuln web --case DEMO-T-LIVE --target 192.168.20.128 --pages 60 --minutes 3 --probe --authorized  # step 45: Web checks
py -3.14 run.py vuln snmp --case DEMO-T-LIVE --target 192.168.10.137 --port 16161 --user fretestaes256 --auth SHA-256 --password-env FRE_SNMP_AUTH --privacy AES-256 --privacy-env FRE_SNMP_PRIV --authorized  # step 46: SNMPv3 encrypted
py -3.14 run.py vuln scan --case DEMO-T-LIVE --target 192.168.20.128 --ports all --rate 1000 --authorized  # step 47: All ports (about 7 min)
py -3.14 run.py evidence add lab\demo_files\tour\hidden_cfb8.bin --case DEMO-T-LIVE  # step 48: Text behind AES-CFB8
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E014 --addon programs_malware  # step 49: Text behind AES-CFB8
(Get-Content cases\DEMO-T-LIVE\findings.jsonl) -like '*AES-128-CFB8*'  # step 50: Text behind AES-CFB8
py -3.14 run.py evidence add lab\demo_files\xlm\xlm-basic.xlsb --case DEMO-T-LIVE  # step 51: Excel 4 in .xlsb
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E015  # step 52: Excel 4 in .xlsb
(Get-Content cases\DEMO-T-LIVE\work\E015-programs_malware-001.json) -like '*Macro1!A8: EXEC*'  # step 53: Excel 4 in .xlsb
py -3.14 run.py evidence add lab\demo_files\tour\calc_msa --case DEMO-T-LIVE  # step 54: MIPS vector code (MSA)
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E016 --addon code_viewer  # step 55: MIPS vector code (MSA)
py -3.14 run.py vuln services --case DEMO-T-LIVE --target 192.168.20.128 --ports 512,514,1099,6667 --authorized  # step 56: More service names
py -3.14 run.py evidence add lab\demo_files\xlm\xlm-chain.xls --case DEMO-T-LIVE  # step 57: Excel 4 text rebuilt
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E017  # step 58: Excel 4 text rebuilt
(Get-Content cases\DEMO-T-LIVE\work\E017-programs_malware-001.json) -like '*rebuilt text, not run*'  # step 59: Excel 4 text rebuilt
py -3.14 run.py evidence add lab\demo_files\tour\hidden_cfb1.bin --case DEMO-T-LIVE  # step 60: Text behind AES-CFB1
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E018 --addon programs_malware  # step 61: Text behind AES-CFB1
(Get-Content cases\DEMO-T-LIVE\findings.jsonl) -like '*AES-128-CFB1*'  # step 62: Text behind AES-CFB1
py -3.14 run.py evidence add lab\demo_files\mips16\m16prog --case DEMO-T-LIVE  # step 63: MIPS16e
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E019 --addon code_viewer  # step 64: MIPS16e
py -3.14 run.py evidence add lab\demo_files\tour\sve_demo --case DEMO-T-LIVE  # step 65: ARM64 SVE
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E020 --addon code_viewer  # step 66: ARM64 SVE
py -3.14 run.py evidence add lab\demo_files\tour\adx_xop.exe --case DEMO-T-LIVE  # step 67: adcx, adox, XOP
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E021 --addon code_viewer  # step 68: adcx, adox, XOP
(Get-Content cases\DEMO-T-LIVE\work\E021-code_viewer-001-pseudo.txt) -like '*functions rebuilt*'  # step 69: adcx, adox, XOP
py -3.14 run.py evidence add lab\demo_files\tour\musl_mips_stripped --case DEMO-T-LIVE  # step 70: C library in a stripped MIPS program
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E022 --addon code_viewer  # step 71: C library in a stripped MIPS program
py -3.14 run.py evidence add lab\demo_files\tour\ppmd.zip --case DEMO-T-LIVE  # step 72: PPMd inside ZIP
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E023  # step 73: PPMd inside ZIP
(Get-Content cases\DEMO-T-LIVE\findings.jsonl) -like '*hello_puzzle.bin*ppmd*'  # step 74: PPMd inside ZIP
py -3.14 run.py evidence add lab\demo_files\tour\inno_locked.exe --case DEMO-T-LIVE  # step 75: Inno Setup with a password
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E024 --addon programs_malware --password-file lab\demo_files\tour\inno_password.txt  # step 76: Inno Setup with a password
(Get-Content cases\DEMO-T-LIVE\findings.jsonl) -like '*Inno Setup package: opened*'  # step 77: Inno Setup with a password
py -3.14 run.py evidence add lab\demo_files\tour\attrs.dll --case DEMO-T-LIVE  # step 78: C# attributes and events
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E025 --addon code_viewer  # step 79: C# attributes and events
(Get-Content cases\DEMO-T-LIVE\work\E025-code_viewer-001-source.txt) -like '*public event*'  # step 80: C# attributes and events
py -3.14 run.py evidence add lab\demo_files\tour\upx_lib32.so --case DEMO-T-LIVE  # step 81: Old UPX, 32-bit library
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E026  # step 82: Old UPX, 32-bit library
py -3.14 run.py evidence add lab\demo_files\tour\finally_demo.pyc --case DEMO-T-LIVE  # step 83: Python finally with a try
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E027 --addon code_viewer  # step 84: Python finally with a try
(Get-Content cases\DEMO-T-LIVE\work\E027-code_viewer-001-source.txt) -like '*except KeyError*'  # step 85: Python finally with a try
py -3.14 run.py vuln settings --case DEMO-T-LIVE --system lab\demo_files\tour\linux_copy2 --level 2  # step 86: CIS Level 2, weak Debian keys
py -3.14 run.py vuln packages --case DEMO-T-LIVE --system lab\demo_files\tour\linux_copy2 --data lab\out\cve-index-3.sqlite  # step 87: Flatpak
py -3.14 run.py vuln services --case DEMO-T-LIVE --target 127.0.0.1 --ports 1433 --authorized  # step 88: SQL Server (safe question)
py -3.14 run.py vuln snmp --case DEMO-T-LIVE --target 192.168.10.137 --port 16163 --user fre17aes256c --auth SHA --password-env FRE_SNMP_AUTH --privacy AES-256-C --privacy-env FRE_SNMP_PRIV --authorized  # step 89: SNMPv3 Cisco AES-256
py -3.14 run.py evidence add lab\demo_files\tour\xlm_excel95.xls --case DEMO-T-LIVE  # step 90: Excel 5/95 macro sheet
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E028 --addon programs_malware  # step 91: Excel 5/95 macro sheet
(Get-Content cases\DEMO-T-LIVE\findings.jsonl) -like '*Excel 4 macro sheets*'  # step 92: Excel 5/95 macro sheet
py -3.14 run.py evidence add lab\demo_files\tour\aes_key_by_code --case DEMO-T-LIVE  # step 93: AES key written by the code
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E029 --addon programs_malware  # step 94: AES key written by the code
(Get-Content cases\DEMO-T-LIVE\findings.jsonl) -like '*message open never key*'  # step 95: AES key written by the code
py -3.14 run.py evidence add lab\demo_files\tour\arm64_xor_loop --case DEMO-T-LIVE  # step 96: ARM64 XOR loop
py -3.14 run.py analyze --case DEMO-T-LIVE --evidence E030 --addon programs_malware  # step 97: ARM64 XOR loop
(Get-Content cases\DEMO-T-LIVE\work\E030-programs_malware-001.json) -like '*change bytes in place with XOR*'  # step 98: ARM64 XOR loop
py -3.14 run.py vuln settings --case DEMO-T-LIVE --system lab\demo_files\tour\linux_copy3  # step 99: Weak Debian TLS and OpenVPN keys
py -3.14 run.py vuln services --case DEMO-T-LIVE --target 192.168.20.128 --ports 25,111 --authorized  # step 100: Versions, or none shown
py -3.14 run.py custody verify --case DEMO-T-LIVE  # step 101: End
```

The table gives the expected lines. **Do not copy its commands:** they keep the name `DEMO-T` for `lab/demo_run.py tour`.

| # | Command | Feature | Expected lines |
|---|---|---|---|
| 1 | `py -3.14 run.py init --case-id DEMO-T --examiner "Your name" --title "Capabilities tour" --authorized` | Start | `Case DEMO-T created ...` |
| 2 | `py -3.14 run.py evidence add lab\demo_files\tour\shapes.class --case DEMO-T` | Java | `E001 added` |
| 3 | `py -3.14 run.py analyze --case DEMO-T --evidence E001 --addon code_viewer` | Java | `Java code listing: 1 classes, 14 methods, 282 instructions (bytecode, not source code)` |
| 4 | `(Get-Content cases\DEMO-T\work\E001-code_viewer-001-source.txt)[22..35]` | Java source | `static int gcd(int a, int b) {`, `t = a % b;` |
| 5 | `py -3.14 run.py evidence add lab\demo_files\tour\round.dex --case DEMO-T` | Android (DEX) | `E002 added` |
| 6 | `py -3.14 run.py analyze --case DEMO-T --evidence E002 --addon code_viewer` | Android (DEX) | `Android code listing: 2 classes, 41 methods, 1099 instructions (Dalvik, not source code)` |
| 7 | `py -3.14 run.py evidence add lab\demo\dotnet\DemoLogin.bin --case DEMO-T` | .NET | `E003 added` |
| 8 | `py -3.14 run.py analyze --case DEMO-T --evidence E003 --addon code_viewer` | .NET | `Rebuilt C#-like source (not the original)` |
| 9 | `(Get-Content cases\DEMO-T\work\E003-code_viewer-001-source.txt)[11..14]` | C# source | `public static bool CheckPassword(string password)`, `return password == "falcon-2026";` |
| 10 | `py -3.14 run.py evidence add lab\demo_files\tour\bundle.zip --case DEMO-T` | Archive | `E004 added` |
| 11 | `py -3.14 run.py analyze --case DEMO-T --evidence E004` | Archive | `Findings saved: F0004, F0005, F0006, F0007, F0008, F0009, F0010` |
| 12 | `py -3.14 run.py finding show --case DEMO-T F0010` | Archive | `Files inside this archive analyzed: 1 program, 1 document` |
| 13 | `py -3.14 run.py evidence add lab\demo_files\tour\form_with_script.pdf --case DEMO-T` | PDF | `E005 added` |
| 14 | `py -3.14 run.py analyze --case DEMO-T --evidence E005` | PDF | `Findings saved: F0011, F0012, F0013, F0014` |
| 15 | `py -3.14 run.py finding show --case DEMO-T F0013` | PDF | `PDF document, version 1.7, 2 objects: 2 signs to look at` |
| 16 | `py -3.14 run.py evidence add lab\demo_files\tour\letter_with_macro.doc --case DEMO-T` | Macro | `E006 added` |
| 17 | `py -3.14 run.py analyze --case DEMO-T --evidence E006` | Macro | `Findings saved: F0015, F0016, F0017, F0018` |
| 18 | `py -3.14 run.py finding show --case DEMO-T F0017` | Macro | `Word document with macros: 1 of 1 modules hold code: 1 sign to look at` |
| 19 | `py -3.14 run.py vuln scan --case DEMO-T --target 127.0.0.1 --ports 8443 --authorized` | TLS | `The certificate has run out`, `The certificate is signed by itself`, `not checked: 3.` (one of them: the weak Debian keys of 2008, their list does not come with the tool) |
| 20 | `py -3.14 run.py vuln ssh --case DEMO-T --target 192.168.10.137 --authorized` | SSH ciphers | `Names that a source advises against: 4.`, `hmac-sha1: SHA-1 is being retired`, `Host key ssh-ed25519, 256 bits, SHA256:` |
| 21 | `py -3.14 run.py vuln packages --case DEMO-T --system lab\demo_files\tour\linux_copy --list lab\out\va-data\com.ubuntu.resolute.usn.oval.xml.bz2` | Packages | `3 installed packages compared with 850 entries of the distribution's list as of 2026-12-18.`, `repaired in 1:10.2p1-2ubuntu3.8` |
| 22 | `py -3.14 run.py vuln settings --case DEMO-T --system lab\demo_files\tour\linux_copy` | Hardening | `48 points compared`, `23 as recommended, 23 differ, 2 not known.`, `PermitRootLogin no: permitrootlogin yes`, `no weak ciphers: weak: 3des-cbc`, `others with 0: second` |
| 23 | `py -3.14 run.py evidence add lab\demo_files\tour\hidden_aes.bin --case DEMO-T` | AES-hidden text | `E007 added` |
| 24 | `py -3.14 run.py analyze --case DEMO-T --evidence E007` | AES-hidden text | `Add-on chosen by content`, `Findings saved:` |
| 25 | `py -3.14 run.py finding show --case DEMO-T F0041` | AES-hidden text | `base64, then AES-128-CBC, at offset 25: the meeting is moved to friday, bring the blue folder and tell nobody`, `(the text at offset 137)` |
| 26 | `py -3.14 run.py evidence add lab\demo_files\tour\calc_arm --case DEMO-T` | ARM code | `E008 added` |
| 27 | `py -3.14 run.py analyze --case DEMO-T --evidence E008 --addon code_viewer` | ARM code | `Machine code listing: 44 functions, 3029 ARM (32-bit) instructions (not source code)`, `Simple pseudo-C (not the source)` |
| 28 | `py -3.14 run.py evidence add lab\demo_files\tour\calc_mips --case DEMO-T` | MIPS code | `E009 added` |
| 29 | `py -3.14 run.py analyze --case DEMO-T --evidence E009 --addon code_viewer` | MIPS code | `Machine code listing: 43 functions, 15936 MIPS (32-bit) instructions (not source code)` |
| 30 | `py -3.14 run.py evidence add lab\demo_files\tour\sample-3.12.pyc --case DEMO-T` | Python | `E010 added` |
| 31 | `py -3.14 run.py analyze --case DEMO-T --evidence E010 --addon code_viewer` | Python | `Python code listing: 1 modules, 20 functions (Python 3.12 bytecode, not source code)`, `Rebuilt source (not the original)`, `from functools import reduce, wraps` |
| 32 | `py -3.14 run.py evidence add lab\demo_files\tour\async_demo.bin --case DEMO-T` | C# async, lambdas | `E011 added` |
| 33 | `py -3.14 run.py analyze --case DEMO-T --evidence E011 --addon code_viewer` | C# async, lambdas | `.NET code listing: 33 types, 163 methods, 3247 instructions`, `Rebuilt C#-like source (not the original)` |
| 34 | `(Get-Content cases\DEMO-T\work\E011-code_viewer-001-source.txt)[55,421]` | C# async, lambdas | `private static async System.Threading.Tasks.Task<int> Slow(int x)`, `x => x * 2` |
| 35 | `py -3.14 run.py evidence add lab\demo_files\tour\locked_program.zip --case DEMO-T` | Locked archive | `E012 added` |
| 36 | `py -3.14 run.py analyze --case DEMO-T --evidence E012 --addon programs_malware --password-file lab\demo_files\tour\zip_password.txt` | Locked archive | `Findings saved:` |
| 37 | `py -3.14 run.py finding show --case DEMO-T F0051` | Locked archive | `Files inside this archive analyzed: 1 program`, `hello_puzzle.bin: A 64-bit Linux/Unix shared library` |
| 38 | `py -3.14 run.py evidence add lab\demo_files\tour\lantern.apk --case DEMO-T` | Android native code | `E013 added` |
| 39 | `py -3.14 run.py analyze --case DEMO-T --evidence E013 --addon code_viewer` | Android native code | `Android code listing: 1 classes, 8 methods, 19 instructions (Dalvik, not source code)` |
| 40 | `py -3.14 run.py finding show --case DEMO-T F0056` | Android native code | `Machine code in the app: 4 libraries or programs, 5 of 5 native methods linked to their code` |
| 41 | `py -3.14 run.py vuln os --case DEMO-T --target 192.168.20.128 --authorized` | OS guess | `Operating system, a guess with medium confidence: Linux (Ubuntu 8.04` |
| 42 | `py -3.14 run.py vuln services --case DEMO-T --target 192.168.20.128 --udp 53,111,137,161 --authorized` | UDP | `53/udp open: domain, ISC BIND 9.4.2`, `137/udp open: netbios-ns, computer METASPLOITABLE` |
| 43 | `py -3.14 run.py vuln services --case DEMO-T --target 192.168.20.128 --ports 139,445 --authorized` | Samba version | `139/tcp open: smb, Samba smbd 3.0.20-Debian` |
| 44 | `py -3.14 run.py vuln match --case DEMO-T --services --data lab\out\cve-index-3.sqlite` | Samba version | `CVE entries for samba 3.0.20 on 192.168.20.128 port 139/tcp: possible, based on the version; not tested on the target` |
| 45 | `py -3.14 run.py vuln web --case DEMO-T --target 192.168.20.128 --pages 60 --minutes 3 --probe --authorized` | Web checks | `lists of files are shown (4): sign, not confirmed`, `/dav/: a list of files` |
| 46 | `py -3.14 run.py vuln snmp --case DEMO-T --target 192.168.10.137 --port 16161 --user fretestaes256 --auth SHA-256 --password-env FRE_SNMP_AUTH --privacy AES-256 --privacy-env FRE_SNMP_PRIV --authorized` | SNMPv3 encrypted | `with a password (SHA-256) and encryption (AES-256):`, `version 3: answers; description: Linux` |
| 47 | `py -3.14 run.py vuln scan --case DEMO-T --target 192.168.20.128 --ports all --rate 1000 --authorized` | All ports (about 7 min) | `65,535 questions`, `192.168.20.128: open 30,` |
| 48 | `py -3.14 run.py evidence add lab\demo_files\tour\hidden_cfb8.bin --case DEMO-T` | Text behind AES-CFB8 | `E014 added` |
| 49 | `py -3.14 run.py analyze --case DEMO-T --evidence E014 --addon programs_malware` | Text behind AES-CFB8 | `Findings saved:` |
| 50 | `(Get-Content cases\DEMO-T\findings.jsonl) -like '*AES-128-CFB8*'` | Text behind AES-CFB8 | `AES-128-CFB8, at offset 25: the meeting is moved to friday, bring the blue folder and tell nobody` |
| 51 | `py -3.14 run.py evidence add lab\demo_files\xlm\xlm-basic.xlsb --case DEMO-T` | Excel 4 in .xlsb | `E015 added` |
| 52 | `py -3.14 run.py analyze --case DEMO-T --evidence E015` | Excel 4 in .xlsb | `Findings saved:` |
| 53 | `(Get-Content cases\DEMO-T\work\E015-programs_malware-001.json) -like '*Macro1!A8: EXEC*'` | Excel 4 in .xlsb | `Macro1!A8: EXEC` |
| 54 | `py -3.14 run.py evidence add lab\demo_files\tour\calc_msa --case DEMO-T` | MIPS vector code (MSA) | `E016 added` |
| 55 | `py -3.14 run.py analyze --case DEMO-T --evidence E016 --addon code_viewer` | MIPS vector code (MSA) | `Machine code listing: 4 functions, 17 MIPS (32-bit) instructions (not source code)`, `addv.w $w0,$w1,$w0` |
| 56 | `py -3.14 run.py vuln services --case DEMO-T --target 192.168.20.128 --ports 512,514,1099,6667 --authorized` | More service names | `512/tcp open: exec, netkit-rsh rexecd`, `514/tcp open: shell, Netkit rshd`, `1099/tcp open: java-rmi, GNU Classpath grmiregistry`, `6667/tcp open: irc, UnrealIRCd` |
| 57 | `py -3.14 run.py evidence add lab\demo_files\xlm\xlm-chain.xls --case DEMO-T` | Excel 4 text rebuilt | `E017 added` |
| 58 | `py -3.14 run.py analyze --case DEMO-T --evidence E017` | Excel 4 text rebuilt | `Findings saved:` |
| 59 | `(Get-Content cases\DEMO-T\work\E017-programs_malware-001.json) -like '*rebuilt text, not run*'` | Excel 4 text rebuilt | `Macro1!A21 (rebuilt text, not run): GET.WORKSPACE` |
| 60 | `py -3.14 run.py evidence add lab\demo_files\tour\hidden_cfb1.bin --case DEMO-T` | Text behind AES-CFB1 | `E018 added` |
| 61 | `py -3.14 run.py analyze --case DEMO-T --evidence E018 --addon programs_malware` | Text behind AES-CFB1 | `Findings saved:` |
| 62 | `(Get-Content cases\DEMO-T\findings.jsonl) -like '*AES-128-CFB1*'` | Text behind AES-CFB1 | `AES-128-CFB1, at offset 25: the meeting is moved to friday, bring the blue folder and tell nobody` |
| 63 | `py -3.14 run.py evidence add lab\demo_files\mips16\m16prog --case DEMO-T` | MIPS16e | `E019 added` |
| 64 | `py -3.14 run.py analyze --case DEMO-T --evidence E019 --addon code_viewer` | MIPS16e | `sum16:    // at 0x400114 (MIPS16e), listing only: no blocks, loops or pseudo-C for this instruction set` |
| 65 | `py -3.14 run.py evidence add lab\demo_files\tour\sve_demo --case DEMO-T` | ARM64 SVE | `E020 added` |
| 66 | `py -3.14 run.py analyze --case DEMO-T --evidence E020 --addon code_viewer` | ARM64 SVE | `ptrue p0.b`, `ld1b {z1.b}, p0/z, [x1, x10]` |
| 67 | `py -3.14 run.py evidence add lab\demo_files\tour\adx_xop.exe --case DEMO-T` | adcx, adox, XOP | `E021 added` |
| 68 | `py -3.14 run.py analyze --case DEMO-T --evidence E021 --addon code_viewer` | adcx, adox, XOP | `adcx rcx,rdx`, `vpcmov ymm0,ymm0,ymm1,ymm2` |
| 69 | `(Get-Content cases\DEMO-T\work\E021-code_viewer-001-pseudo.txt) -like '*functions rebuilt*'` | adcx, adox, XOP | `// 1 functions rebuilt, 0 with ASM lines inside, 0 not` |
| 70 | `py -3.14 run.py evidence add lab\demo_files\tour\musl_mips_stripped --case DEMO-T` | C library in a stripped MIPS program | `E022 added` |
| 71 | `py -3.14 run.py analyze --case DEMO-T --evidence E022 --addon code_viewer` | C library in a stripped MIPS program | `exit (fits a known C library function)` |
| 72 | `py -3.14 run.py evidence add lab\demo_files\tour\ppmd.zip --case DEMO-T` | PPMd inside ZIP | `E023 added` |
| 73 | `py -3.14 run.py analyze --case DEMO-T --evidence E023` | PPMd inside ZIP | `Findings saved:` |
| 74 | `(Get-Content cases\DEMO-T\findings.jsonl) -like '*hello_puzzle.bin*ppmd*'` | PPMd inside ZIP | `'hello_puzzle.bin': 30000 bytes, ppmd`, `Files inside this archive analyzed: 1 program` |
| 75 | `py -3.14 run.py evidence add lab\demo_files\tour\inno_locked.exe --case DEMO-T` | Inno Setup with a password | `E024 added` |
| 76 | `py -3.14 run.py analyze --case DEMO-T --evidence E024 --addon programs_malware --password-file lab\demo_files\tour\inno_password.txt` | Inno Setup with a password | `Findings saved:` |
| 77 | `(Get-Content cases\DEMO-T\findings.jsonl) -like '*Inno Setup package: opened*'` | Inno Setup with a password | `An Inno Setup package: opened, 6 entries` |
| 78 | `py -3.14 run.py evidence add lab\demo_files\tour\attrs.dll --case DEMO-T` | C# attributes and events | `E025 added` |
| 79 | `py -3.14 run.py analyze --case DEMO-T --evidence E025 --addon code_viewer` | C# attributes and events | `.NET code listing: 10 types, 59 methods, 1389 instructions (IL instructions, not source code)` |
| 80 | `(Get-Content cases\DEMO-T\work\E025-code_viewer-001-source.txt) -like '*public event*'` | C# attributes and events | `public event System.EventHandler Opened;` |
| 81 | `py -3.14 run.py evidence add lab\demo_files\tour\upx_lib32.so --case DEMO-T` | Old UPX, 32-bit library | `E026 added` |
| 82 | `py -3.14 run.py analyze --case DEMO-T --evidence E026` | Old UPX, 32-bit library | `UPX: unpacked in memory (81012 bytes, both UPX checksums fit); 16372 bytes could not be restored (zeros).` |
| 83 | `py -3.14 run.py evidence add lab\demo_files\tour\finally_demo.pyc --case DEMO-T` | Python finally with a try | `E027 added` |
| 84 | `py -3.14 run.py analyze --case DEMO-T --evidence E027 --addon code_viewer` | Python finally with a try | `Python code listing: 1 modules, 2 functions (Python 3.14 bytecode, not source code)` |
| 85 | `(Get-Content cases\DEMO-T\work\E027-code_viewer-001-source.txt) -like '*except KeyError*'` | Python finally with a try | `except KeyError:` |
| 86 | `py -3.14 run.py vuln settings --case DEMO-T --system lab\demo_files\tour\linux_copy2 --level 2` | CIS Level 2, weak Debian keys | `Level 2: audit system: (Level 2) the package auditd is installed: not installed`, `Weak Debian keys of 2008: not checked (1 SSH key found, the list is not installed).` |
| 87 | `py -3.14 run.py vuln packages --case DEMO-T --system lab\demo_files\tour\linux_copy2 --data lab\out\cve-index-3.sqlite` | Flatpak | `Flatpak: 2 apps and 1 runtimes installed`, `Flatpak: 1 installed apps or runtimes are marked end of life by their maker` |
| 88 | `py -3.14 run.py vuln services --case DEMO-T --target 127.0.0.1 --ports 1433 --authorized` | SQL Server (safe question) | `1433/tcp open: ms-sql-s, Microsoft SQL Server 2019 15.00.2000.05 encryption off` |
| 89 | `py -3.14 run.py vuln snmp --case DEMO-T --target 192.168.10.137 --port 16163 --user fre17aes256c --auth SHA --password-env FRE_SNMP_AUTH --privacy AES-256-C --privacy-env FRE_SNMP_PRIV --authorized` | SNMPv3 Cisco AES-256 | `with a password (SHA) and encryption (AES-256-C):`, `version 3: answers; description: ForensicsRE vx-17 test agent` |
| 90 | `py -3.14 run.py evidence add lab\demo_files\tour\xlm_excel95.xls --case DEMO-T` | Excel 5/95 macro sheet | `E028 added` |
| 91 | `py -3.14 run.py analyze --case DEMO-T --evidence E028 --addon programs_malware` | Excel 5/95 macro sheet | `Findings saved:` |
| 92 | `(Get-Content cases\DEMO-T\findings.jsonl) -like '*Excel 4 macro sheets*'` | Excel 5/95 macro sheet | `Excel workbook with Excel 4 macro sheets: 5 signs to look at`, `=ALERT(...rx28 lab...,2)` |
| 93 | `py -3.14 run.py evidence add lab\demo_files\tour\aes_key_by_code --case DEMO-T` | AES key written by the code | `E029 added` |
| 94 | `py -3.14 run.py analyze --case DEMO-T --evidence E029 --addon programs_malware` | AES key written by the code | `Findings saved:` |
| 95 | `(Get-Content cases\DEMO-T\findings.jsonl) -like '*message open never key*'` | AES key written by the code | `AES-128-CBC, at offset 8288: message open never key garden quiet morning river people` |
| 96 | `py -3.14 run.py evidence add lab\demo_files\tour\arm64_xor_loop --case DEMO-T` | ARM64 XOR loop | `E030 added` |
| 97 | `py -3.14 run.py analyze --case DEMO-T --evidence E030 --addon programs_malware` | ARM64 XOR loop | `Findings saved:` |
| 98 | `(Get-Content cases\DEMO-T\work\E030-programs_malware-001.json) -like '*change bytes in place with XOR*'` | ARM64 XOR loop | `Short loops that change bytes in place with XOR` |
| 99 | `py -3.14 run.py vuln settings --case DEMO-T --system lab\demo_files\tour\linux_copy3` | Weak Debian TLS and OpenVPN keys | `Weak Debian keys of 2008 in TLS and OpenVPN files: not checked (3 keys found, the list is not installed).` |
| 100 | `py -3.14 run.py vuln services --case DEMO-T --target 192.168.20.128 --ports 25,111 --authorized` | Versions, or none shown | `25/tcp open: smtp, Postfix smtpd (version not shown by the service)`, `111/tcp open: rpcbind, version 2` |
| 101 | `py -3.14 run.py custody verify --case DEMO-T` | End | `OK: chain intact` |

**Say (limits):**

- Source code: "Rebuilt from the program, as a reading aid. It is not the original source, and a method the tool cannot rebuild says why."
- PDF and macro: "The tool lists signs, such as a script that starts by itself. Ordinary files have these too. Nothing was opened or run."
- TLS and SSH: "The tool only reads what the server offers. The list of weak names follows the CIS benchmark. It does not try to break anything."
- Packages: "This compares version numbers with Ubuntu's own list as of 18 December 2026. A match says a repaired version exists, not that the computer can be attacked."
- Hardening: "48 points compared, the server part of Level 1, not the whole benchmark, and this small copy was made for the demo. On Windows the rights of Linux files are not checked."
- AES-hidden text (23 to 25): "The key and the start value stand in the same file, so the tool could try them. A key built by code or typed in is not found. A hit can be chance."
- ARM, MIPS, Python, C# (26 to 34): "A listing and rebuilt code as a reading aid, not the original source. Python up to 3.14; C# async and lambdas are rebuilt as far as the patterns are known."
- Locked archive (35 to 37): "Only a password I give is tried, from a file, and it is never written down. No guessing. The file inside is read, never run."
- Android native code (38 to 40): "Java methods are linked to their machine code by name and by the list the library registers. The machine code itself is only listed."
- OS guess (41): "A guess from small signs with points, never a certain answer. Other systems keep their candidates."
- UDP and Samba (42 to 44): "Each port gets a question in its own language. The CVE list is a match by version, possible, not tested on the target; Debian may have repaired it without a new version."
- Web checks (45): "Only GET, only pages linked from the site, one harmless made-up word per value, never into password fields. Every finding is a sign, not confirmed."
- SNMPv3 (46): "Our own AES and DES, used only to talk to our own test server. Both passwords come from environment variables and are never written to the case."
- All ports (47): "65,535 connection questions at a set pace, only to this address. nmap found the same 30 ports. It does not send raw packets."
- Excel 4 rebuilt text (57 to 59): "Built-up text such as CHAR chains and joins is put together as text and labelled 'rebuilt text, not run'. Nothing is calculated or run."
- AES-CFB1 (60 to 62): "One more way of encrypting, tried with the key in the same file. A key built by code is not found."
- MIPS16e, SVE, adcx and XOP (63 to 69): "A listing, and pseudo-C where the tool can; MIPS16e is listed only. Not the original source."
- Stripped MIPS program (70 and 71): "Known C library functions are recognised by their bytes. A rebuilt or changed library is not."
- PPMd and Inno (72 to 77): "Only a password I give is tried; nothing inside is run."
- C# and Python (78 to 85): "Rebuilt as a reading aid. Python: a few rare forms of try and finally still come out in another but equal shape."
- Old UPX library (81 and 82): "Unpacked in memory; 16 KB that UPX threw away cannot come back, and the tool says so."
- Level 2, weak keys, flatpaks (86 and 87): "A copy of a system is read. It is compared with CIS Level 2. The SSH key is found, but Debian's list of weak keys of 2008 is not installed (it is GPL data), so the tool says 'not checked'. Flatpak names and end-of-life marks, no weakness list."
- Excel 5/95, AES key by code, ARM64 loop (90 to 98): "Read as text and tried with keys found in the file; nothing is run. One sign alone is not called a finding."
- Weak TLS keys and versions (99 and 100): "Three TLS and OpenVPN keys are found; without Debian's list of 2008 (GPL data, made by the user) the tool says 'not checked' and claims nothing. When a service does not tell its version, the tool says so instead of guessing."
- SQL Server and SNMP (88 and 89): "Only the question before any login, to our own stand-in and our own SNMP server. Cisco's AES form is tried only because I name it."

## The GUI (run.py serve --gui)

Added 2026-12-21 (branches `gui-01` to `gui-07`). The GUI is the same local web page as `run.py serve`, with a form for
every built feature. **Every button runs the same code as run.py** (`cli.run_args`), and every job page shows the
matching command line, so the GUI can never do something the command line cannot. It uses no scripts, no CDN and no
internet. It answers on 127.0.0.1 only, the key is in the address, and every button has a CSRF token.

**Start (PowerShell, from the project folder):** `py -3.14 run.py serve --gui`. It prints
`GUI on this computer only. Open: http://127.0.0.1:PORT/KEY/`. Open that address in Edge or Chrome. Ctrl+C stops it
(the line `Stopped.`). `--case DEMO-A-LIVE` opens the page of that case first. `--port 8765` gives a fixed port.

**One-command check:** `py -3.14 lab/demo_run.py gui-1 --image D:\ForensicsRE\lab\demo\scenario1.img` (then `gui-2`, `gui-3`
with their images, and `gui-4`, `gui-5`, `gui-6`, `gui-7`, `gui-8`). Each one drives a scenario through the GUI. It checks every expected
line of this runbook on the job page or the finding page. Then it runs the same rows with run.py in a second case and compares
the findings (and, for 1 to 3, the scores). Result: `PASS` or `FAIL`. `gui-7` is scenario 7-offline, `gui-8` is scenario 8. `gui-7live` is scenario 7
against the practice VM (about 80 s for the scan). Screenshots of every page: `docs/gui/` (made by `lab/gui_screenshots.py`).

**Everywhere:** the yellow box at the top of every page holds the honesty rules. The grey "Limits of this page" box says what the page
does not show. The left menu holds the pages of the open case. Tab moves through links and buttons; the first Tab
shows "Skip to the content". The Theme button switches between auto, light and dark.

**Say (once, at the start):** "This is the same tool with a face. Every button types the command you saw before; the job page
shows that command. The page uses no internet and no scripts. Only this computer can open it, and only with this key."

### Scenario 1 in the GUI (case name: your choice, for example `DEMO-A-GUI`)

| # | Page | What to click or type | Expected screen |
|---|---|---|---|
| 1 | Home and cases | New case: case id, examiner, title; tick the authorization box; **Create case** | Job page `finished (exit code 0)`, `Case ... created`, `Authorization recorded in the custody log.`; link **Open case** |
| 2 | Evidence | Full path `D:\ForensicsRE\lab\demo\scenario1.img`; **Add** | Job page: `E001 added`, `sha256 3a3323bc...` (about 7 s) |
| 3 | Analyze | Evidence E001, add-on `Disk images (disk)`, tick **also carve** and **the demo limits**; **Analyze** | Job page reloads every 2 s; after about 14 s: `Disk image: MBR, 2 partitions.`, `Attention: low` |
| 4 | Evidence | "Add a file that an analysis saved": search `site_photo`; **Add as evidence** on `/Pictures/site_photo.jpg` | `E002 added`, `size 431 bytes` |
| 5 | Analyze | Evidence E002, add-on "chosen by content"; **Analyze** | `Add-on chosen by content (first bytes, not the file name): pictures` |
| 6 | Findings | At least: `low`; **Show** | rows such as `$STANDARD_INFORMATION and $FILE_NAME times disagree: 21 records`, `Editing software named in the metadata: GIMP 2.10.38`; click `F0006` for the detail and its **Not checked** list |
| 7 | Disk explorer | tick **deleted only**; **Show**; choose the NTFS volume | the deleted entries of the stick; the files that were read and saved; carving |
| 8 | Pictures | (the photo's work file) | EXIF and XMP, `GIMP 2.10.38`; the AI-image estimate says "indicator score, not a probability" |
| 9 | Timeline | **Make the timeline**; back on Timeline: Source `EXIF tag` | job: `600 times from 4 work files, sorted`; page: `600 of 600 events`, then `3 of 600 events`; **Download the CSV** |
| 10 | Analyze | Score: evidence E001, ground truth `D:\ForensicsRE\lab\demo\truth\scenario1.json`, found list `...\scenario1-tsk.json`; **Score** | `ForensicsRE found 79 of 81 planted items`, `Planted actions (indicators): 11 found, 0 missed, 0 wrong, of 11.` |
| 11 | Ask | **Ask** (the question is filled in: what should I do next?) | `Guide image-tampering ...`, finding ids; the job page shows `<your question>`, never the question |
| 12 | Evidence, Custody log | **Verify all fingerprints**; **Verify the chain** | `E001  OK        fingerprints match` (and E002); `OK: chain intact` |
| 13 | Reports | tick **for sharing**; **Make a report** | `Report R0001 saved`; the list says `matches custody entry`; **download** |

**Say:** "The disk explorer is the same analysis as before, as a table: search a path, show only deleted entries. A file that the
analysis saved can become evidence with one click. The tool records where it came from."

### Scenarios 2 and 3 in the GUI

Rows 1 to 3, 6, 9, 10, 12 and 13 of scenario 1 with `scenario2.img` / `scenario3.img` and their truth files. Scenario 2: Findings
`At least: medium` shows `Possible exfiltration traces ...` and `Possible encrypted files: 60 ...`. In Disk explorer, open
**Encrypted-files check** and **Possible exfiltration traces**. Score: `64 of 64` files, `deleted files: 1 of 61`. Scenario 3: Disk
explorer shows three volumes (FAT32, NTFS, ext4) and **Carving**. Score: `33 of 36`.
**Say (scenario 2):** "Both findings say possible. An encrypted container and an ordinary archive look the same, and nothing on the disk
shows that data left the computer."

### Scenario 4 in the GUI (Windows traces)

Evidence: add `D:\ForensicsRE\lab\demo\windows\SYSTEM.hiv`, `...\Security.evtx`, `...\System.evtx` and `...\web\History`.
Analyze each one with add-on `windows_activity` (the History file with `web_activity`). **Windows traces** page: pick each work file.
SYSTEM shows `HP USB Flash Drive` under USB storage history, with `Last connected: 2026-12-18 01:13:33 UTC`. Security shows "log cleared". **Browser
history** shows the visits, among them `http://example.com/`. Findings `At least: low`: `F0001 low`, `F0002 medium`, `F0004 medium`, `F0007 low`.
**Say:** "Each file is read on its own. The registry does not record whether a file was copied to the stick, and the page says so."

### Scenarios 5 and 6 in the GUI (programs and reverse engineering)

Scenario 5: add `lab\demo\program_signed.bin` and `program_changed.bin`, analyze with `programs_malware`. **Programs** page:
the signature section shows the stored and the computed SHA-256 (they differ for the changed file). Add
`lab\demo\dotnet\DemoLogin.bin` and analyze it with `code_viewer`. In **Code Viewer**, search `falcon` (the string is marked) and use **Right
(side by side)** for the rebuilt C#. Scenario 6: add `lab\demo_files\hello_puzzle.bin`, analyze it with `programs_malware` and tick
**save the unpacked program**. Add the unpacked `.bin` from "Add a file that an analysis saved", then analyze it with `programs_malware` and with
`code_viewer`. In **Code Viewer**, put the listing on the left and the pseudo-C on the right.
**Say:** "The program is read, never run. Rebuilt source and pseudo-C are approximations: a part that could not be rebuilt stays as
instructions, and the page says so."

### Scenario 7 in the GUI (vulnerability check)

| # | Page | What to click or type | Expected screen |
|---|---|---|---|
| 1 | Vulnerability Assessment | Scope lock: `192.168.20.128`; **Set the scope** | `Scope of this case in this session: 192.168.20.128` |
| 2 | (same) | The whole check: target `192.168.20.128`, profile normal, CVE list `D:\ForensicsRE\lab\out\cve-index-3.sqlite`, tick **I am authorized**; **Run the check** | job page with progress lines, about 80 s; then the results by host with **How it was found** and **Confidence** for each row |
| 3 | (same) | open **By CVE id** | `possible, based on the version: nothing was tried out on the target` |
| 4 | Findings | open `F0027` and `F0018` | the CVE details and their **Not checked** lists |

Without a scope, or with a target outside it, or without the tick, the page says **Not done** and nothing is contacted. 7-offline:
add `lab\demo_files\metasploitable-nmap.xml`, analyze it with `vulnerability_check`, then use **Versions against the offline CVE list** with the
nmap evidence and the same CVE list file.
**Say:** "Two locks before anything is contacted: the scope of this case and the authorization tick. run.py's own lock stays on
too: private addresses only. A CVE id here is a possible match by version, not a tested weakness."

### The workbench (GUI v2), about 4 minutes

The same server, a second face: three panes, like the programs that professional examiners use. Start `py -3.14 run.py serve --gui`, open the address and click **Open the new workbench (GUI v2)**.
Every screen with a picture: `docs/GUI2_WALKTHROUGH.md`. The pages above (classic GUI) stay as they are and use no scripts; the workbench uses its own
small script, nothing from the internet.

| # | Where | What to click or type | Expected screen |
|---|---|---|---|
| 1 | Start | **New Case**; name and number (for example `DEMO-V2-LIVE`), examiner, tick the authorization, **Create case** | the workbench of the case, "No data source yet" |
| 2 | status bar | **Add Data Source**; Disk image; `D:\ForensicsRE\lab\demo\scenario1.img`; **Check**; **Add and hash** | `E001 added` with the same SHA-256 as on the command line |
| 3 | Choose analyses | **Disk** is ticked by itself; under Options tick **Carve unused space too** and the demo limits; **Start** | Jobs page, live; the timeline is made at the end |
| 4 | tree, Data | open the volumes, a folder, **Deleted** | the files; deleted entries in red |
| 5 | tree, Results | Findings; choose a line | tab **Finding**: severity, confidence, how it was found, not checked |
| 6 | Deleted, a deleted file | **Recover** | "recovered, possibly overwritten", or the reason why not; **Export** saves the copy |
| 7 | top bar | **Assistant**, "What should I do next?" | the answer of `run.py ask`, with finding ids |
| 8 | status bar | **Make report**; Reports; **Open** | the report with 14 sections (`report.pdf` is saved with it) |

Demo cases are hidden on the start page: tick **Show demo and test cases**. Jump lists and Recycle Bin `$I` files tick **Windows Activity** by themselves (since 1.1; the classic GUI's Analyze page ticks them too. Its add-on list "chosen by content" and `run.py analyze` without `--addon` still choose Programs and Malware for them).
**Say:** "Deleted does not mean gone, and recovered does not mean proven. The tool copies what is in that space now and says how sure it is."

### If the GUI fails during the demo

Stop it with Ctrl+C and use the command-line rows above: they are the same functions. The GUI's job pages and the custody log show
what was already done; nothing has to be repeated.

## If the whole demo machine fails

Open the saved reports (`report.html`) and score sheets (`E001-accuracy-001.md`) under `docs/oracle/` (they are in
git): scenario 1 `scenario2-exfil-2026-12-14/scenario1-control/`, scenario 2 `scenario2-exfil-2026-12-14/`,
scenario 3 `scenario2-exfil-2026-12-14/scenario3-control/`. They are from the same image builds as `lab/demo/`. Scenarios
4 and 5: `docs/oracle/runbook-rehearsal-4-5-2026-12-17.txt` (scenario 4) and `docs/oracle/runbook-rehearsal-5-2026-12-18.txt` (scenario 5), the full output of every command.
Scenario 6: `docs/oracle/demo-scenario6-2026-12-20.txt`; scenario 7: `docs/oracle/demo-scenario7-2026-12-20.txt`; tour: `docs/oracle/demo-tour-2026-12-20.txt`.
These files are from before 2026-12-20: version numbers differ.
