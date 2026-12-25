# Demo scenario 3 rerun after NTFS content (2026-12-14)

Same procedure as `../scenario3-2026-12-14/` (`bash lab/demo/c_run.sh ~/forensicsre-6e3/demo-c-ntfs-d2310da DEMO-C`),
from the zip of commit d2310da (branch `ntfs-content`, disk add-on 0.6.0) on Ubuntu 26.04.1 with Sleuth Kit 4.12.1.
The image was built again by `lab/demo/c_build.py`: same planted files and paths, new filesystem ids and times, so a
new image SHA-256 (in run.log). In run.log and E001-accuracy-001.json the VM home folder was replaced by `~` (original
SHA-256 values: run.log f38826f5...6568, E001-accuracy-001.json 0c2de405...0d59).

Result: ForensicsRE 33 of 36 planted (files 21/21 with 21/21 hashes equal, before 14/14 hashes because NTFS had none;
deleted 6/9 with the 3 NTFS deleted files hashed, 3/3 equal; carved 6/6). Against Sleuth Kit: files 30/30 same path and
30/30 hashes equal; folders 23/23; deleted 6/6 by path, 3/3 hashes equal (the FAT and ext deleted files have no
ForensicsRE hash). Missed by both: the 3 ext4 deleted files (gap G51).
