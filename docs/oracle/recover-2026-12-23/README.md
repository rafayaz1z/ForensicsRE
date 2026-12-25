# Deleted file recovery: oracle run of 2026-12-23 (GUI v2 round 3, item 3b, branch gui2-18)

ForensicsRE `run.py recover --all` compared file by file (SHA-256) with Sleuth Kit 4.12.1 and with the planted
ground truth, on the two demo images built by `lab/demo/a_build.py` and `b_build.py`:

| Image | SHA-256 |
|---|---|
| scenario1.img (p1 NTFS, p2 FAT32) | `3a3323bcce89948d57c21da08a2e307d712d68cf2cc972374b5b2d4751b8c761` |
| scenario2.img (p1 ext4, p2 FAT32) | `5a898ec90439cb970f60054b6135337297fbb82d0c6c585b03113a46115592b3` |

Both equal `lab/demo/images.sha256`. Windows: copies of the images in `lab/out/scen/` (read only), lab cases
`REC-S1` and `REC-S2` in `lab/out/rec-root`: `analyze --addon disk --ntfs-records 100000`, then `recover --all`.
Ubuntu lab VM: `lab/tsk_compare.py` (fls -r -p, then `icat -r` for every deleted file: Sleuth Kit's own recovery)
and `tsk_recover -o START` per partition. Comparison: `lab/recover_compare.py`.

## Results

| Image, file system | Deleted entries tried | ForensicsRE recovered | Same SHA-256 as Sleuth Kit | Different | Planted deleted | Planted SHA-256 recovered: ForensicsRE / Sleuth Kit |
|---|---|---|---|---|---|---|
| scenario1, NTFS | 2 | 2 (1 resident: medium, 1 non-resident: low) | 2 | 0 | 2 | 2 / 2 |
| scenario1, FAT32 | 12 | 8 (low) | 8 | 0 | 10 | 8 / 8 |
| scenario2, FAT32 | 1 | 1 (low) | 1 | 0 | 1 | 1 / 1 |
| scenario2, ext4 | 0 | 0 | - | - | 60 | 0 / 0 |

Every file both tools recovered has the same SHA-256 (11 of 11). Every planted file Sleuth Kit recovered with the
planted SHA-256, ForensicsRE recovered too (11 of 11), and the reverse.

## Where the tools differ, and why

- **scenario1 FAT32, 3 entries** (`falcon_design_08.txt`, `falcon_archive_11.zip`, `falcon_report_14.pdf` in /Falcon):
  ForensicsRE refuses ("clusters in use"); `icat -r` returns bytes. Those bytes are the content of live files that
  start at the same cluster (`backup_8.pdf`, `x11.txt`, `tmp_14.csv`): the scenario renamed these files, and a rename
  on FAT leaves the old entry deleted. ForensicsRE now names that live file in its reason.
- **scenario1 FAT32, `?ALCON~1.PDF`** (planted `falcon_report_06.pdf`, 474 bytes): its cluster is in use by
  `/Falcon/old_notes_2.txt`. ForensicsRE refuses; Sleuth Kit returns the 474 bytes there, which are another file's
  content (SHA-256 `6d46ac37...`, the same as `/Projects/Falcon/falcon_report_02.pdf`), not the planted file. So this
  is a wrong copy that ForensicsRE does not claim.
- **scenario1 FAT32, `falcon_archive_03.zip`**: no deleted entry left in the folder (its slot was reused); neither
  tool lists it.
- **scenario2 ext4, 60 planted deleted files**: ext4 clears the size and the block map of a deleted inode, and the
  scenario left no leftover folder entries for them. Neither tool recovers any (Sleuth Kit lists 0 deleted ext4
  files). Carving is the only way there (`--carve`, G48), and it gives no names.
- `tsk_recover` (all deleted files, no allocation check): scenario1 p1 2, p2 12; scenario2 p1 0, p2 1. The 12 on
  scenario1 p2 include the 4 entries above, whose bytes belong to live files.

## Files

- `scenario1-tsk.json`, `scenario2-tsk.json`: Sleuth Kit found lists (this run, made in the VM).
- `scenario1-truth-deleted.json`, `scenario2-truth-deleted.json`: the planted deleted files of the ground truth.
- `compare-scenario1.txt`, `compare-scenario2.txt`: file by file.
- End-to-end test: `tests/test_gui2_18.py` (runs when the images are in `lab/out/scen/` or `lab/demo/`, skipped
  otherwise; it compares with the files here).
