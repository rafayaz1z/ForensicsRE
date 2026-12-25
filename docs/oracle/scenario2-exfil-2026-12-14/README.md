# Scenario 2 rerun with the possible exfiltration traces check (2026-12-14, branch exfil-traces)

All three scenarios rerun from the zip of commit `f5b4c1f` (disk add-on 0.8.0) on Ubuntu 26.04.1 (Python 3.14.4,
Sleuth Kit 4.12.1, OpenSSL 3.5.5), each with a new build (new image times, so new image hashes).

## Scenario 2 (this folder): `scenario2.img`, SHA-256 `5a898ec90439cb970f60054b6135337297fbb82d0c6c585b03113a46115592b3`

| Kind | ForensicsRE | Sleuth Kit |
|---|---|---|
| files | 64 of 64, hashes equal | 64 of 64 |
| deleted files | 1 of 61 (G51: the 60 ext4 originals, Sleuth Kit the same) | 1 of 61 |
| carved archive | 1 of 1, hash equal | not attempted |
| planted actions | **3 of 3 found, 0 missed, 0 wrong** (was 2 of 3) | not compared |

New finding (severity medium, confidence medium: both kinds of sign): "Possible exfiltration traces: 2 archives in
a staging place, deleted or carved; 1 log or script line naming an upload tool". It lists the deleted `/x.zip`,
the carved copy of it and the line `/logs/transfer.log`, line 1 (`... upload x.zip ... with curl -T ...`).

## Controls

- `scenario1-control/` (`scenario1.img`, SHA-256 `3a3323bcce89948d57c21da08a2e307d712d68cf2cc972374b5b2d4751b8c761`):
  score unchanged (files 69/69, deleted 10/12, planted actions 11/11). The check adds one **low** finding,
  "Possible exfiltration traces: 7 archives in a staging place, deleted or carved": the deleted
  `falcon_archive_*.zip` copies on the stick (15, 27, and the old name of 11, left by its rename), the deleted
  original `falcon_archive_39.zip` on the data disk, and 3 carved copies of the stick's deleted archives. In the
  story these are real traces (archives copied to a stick and deleted), so they are not counted as false alarms;
  the same archive can appear twice (deleted by name and carved), noted in G54.
- `scenario3-control/` (tool-comparison image): no exfiltration finding ("no signs found"); score unchanged
  (33 of 36, 30/30 files and hashes equal with Sleuth Kit).

Files: as in the first runs; `HOME_REPLACED.txt` in each folder lists the original hashes of the changed copies.
