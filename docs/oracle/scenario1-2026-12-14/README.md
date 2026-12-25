# Demo scenario 1: insider cover-up (2026-12-14, branch demo-evidence)

Built and run on the Ubuntu 26.04.1 lab VM by `lab/demo/ab_run.sh 1` from the zip of commit `e87e367`
(Python 3.14.4, Sleuth Kit 4.12.1). Only synthetic files; no Windows guest.

**Image:** `scenario1.img`, 2,147,483,648 bytes (2 GiB), SHA-256
`4e908ddb239c7a76d1529d880b895167c80bb70cfbb3c7e0676103dfda99fa85`, not committed (it stays in the VM,
`~/forensicsre-6e3/demo-a-e87e367/`). MBR: p1 NTFS 1,400 MiB (the data disk), p2 FAT32 600 MiB (the USB stick).
Planted (`lab/demo/a_build.py`, steps and times in `planted_actions_a.json`): 40 documents and a photo on the data
disk; the folder copied to the stick with its times; 10 copies deleted and 5 renamed on the stick; 2 originals
deleted; the photo rewritten with "GIMP 2.10.38" in EXIF; the modified and accessed times of 8 originals set back to
2025-03-04 10:00:00 with `touch` (on NTFS this changes $STANDARD_INFORMATION only).

**Commands** (DEMO_PLAN scenario 1, `run.log`): init, evidence add, `analyze --addon disk --carve` with raised
limits, evidence add of the extracted photo (E002) and `analyze` (the default add-on, Programs and Malware, reads it
as "not a program"), `ask` (suggests the Pictures add-on for E002), `analyze --addon pictures`, finding list,
timeline, score, evidence verify, custody verify, report `--share`.

## Score against the ground truth (`E001-accuracy-001.md`)

| Kind | ForensicsRE | Sleuth Kit (lab/tsk_compare.py) |
|---|---|---|
| files (NTFS and FAT, path and SHA-256) | 69 of 69 found, 69 hashes equal | 69 of 69, 69 equal |
| deleted files | 10 of 12 found (2 hashes compared, equal) | 10 of 12 (10 equal) |
| planted actions | **11 of 11 found, 0 missed, 0 wrong** | not compared (no findings) |
| ForensicsRE against Sleuth Kit | 78 of 78 files same path, 78 of 78 hashes equal; folders 5/5; deleted 14/14 | |

Planted actions found: deleted entries on the stick (F0003); both deleted originals named (ntfs_deleted); all
8 retimed files named in the $SI/$FN finding (F0006); "GIMP" named in the photo's metadata (F0014).

**Missed: U03 and U06** (two deleted copies on the stick), by both tools. `mv` on the stick wrote the 5 new
names into the free folder slots left by the deleted copies, so the long names of U03 and U06 were overwritten;
Sleuth Kit shows only the short name `_ALCON~1.PDF`, ForensicsRE `?ALCON~1.PDF`. This is FAT behaviour, not a
reader bug; matching by short name is not possible because the short names `FALCON~N` do not follow the long names.

**Extra lines (not wrong, but noise):** the $SI/$FN finding lists 21 records: the 8 planted ones and 13 NTFS
system files (`$MFTMirr`, `$LogFile`, ... `$Extend/$Reparse`) whose times have a zero fraction of a second because
`mkntfs` writes whole seconds. The finding's text already says zero fractions also happen in ordinary use.

## Timeline (`timeline-001.csv`, 600 lines; `timeline_oracle.txt`)

573 times equal with Sleuth Kit `fls -m` / `mactime`; 28 differences, all explained: 8 root folder, 16 NTFS
system files listed by Sleuth Kit only as named streams, 4 `$MFT` times that are raw 0 (we say "not set", Sleuth Kit
shows 2076). The photo's 3 EXIF times are in the timeline (from E002). The timeline oracle now compares the lost
first character of deleted FAT short names as `_` (ForensicsRE shows `?`): 3 times.

## Not done in this scenario

Cleared Security event log and USB device history (no Windows guest; add-ons windows_activity and anti_cover_up
not built); the renames themselves are not a scored item (only the new names); which stick files are copies of
data-disk files is visible from equal hashes but not reported by the tool.

## Files

`run.log`, `build.log`, `ground_truth_a.json`, `planted_actions_a.json`, `tsk_found.json`, `tsk_raw.txt`,
`timeline_oracle.txt`, `timeline-001.csv`, `E001-accuracy-001.md` and `.json`, `report.html` (shared version).
The VM home folder was replaced by `~` in:
- `run.log`: original SHA-256 `5bbc41b5300aec897f466c5c5cf096d6655ae344af2e252758adc0ce41962507`
- `E001-accuracy-001.json`: original SHA-256 `5cc04b327c973742d2282890ed39a45cce2f8a98d9fcc56e9e37087130c50f81`
