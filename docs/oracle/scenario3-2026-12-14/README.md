# Demo scenario 3 (tool comparison), run of 2026-12-14

Run on the Ubuntu 26.04.1 lab VM over ssh from the zip of exactly commit 9635c95 (folder
~/forensicsre-6e3/src-demo-c-9635c95) with `bash lab/demo/c_run.sh ~/forensicsre-6e3/demo-c-final DEMO-C`;
Python 3.14.4, The Sleuth Kit 4.12.1 (installed in the VM with apt for this check; a lab oracle, never part of the
product). The image itself (compare.img, 2,684,354,560 bytes, SHA-256 in run.log) stays in the VM.

| File | What it is |
|---|---|
| run.log | everything the run printed (build, Sleuth Kit, every run.py command) |
| build.log | what lab/demo/c_build.py planted |
| ground_truth_c.json | the ground truth (forensicsre-groundtruth/1), written by the build script |
| tsk_found.json, tsk_raw.txt | Sleuth Kit's found list (forensicsre-found/1) and the raw mmls/fsstat/fls output |
| E001-accuracy-001.md / .json | the comparison sheet and the full result written by `run.py score` |
| report.html | the case report saved with `run.py report --share` |

Copies only: in E001-accuracy-001.json (original SHA-256 11fecf3e1ab32dfcf6663a00c147246dba1ce6f61af211eb596c46bf532c4b45), run.log (original SHA-256 cfd2553bee7bc66f693b93a27fda9ae704376d367d0eda8d0d19f6469164da80) the VM home folder was replaced by `~` so that no account path is
committed; the originals in the VM are unchanged, and their SHA-256 values in the custody log refer to the originals.

Result: ForensicsRE found 33 of 36 planted items (files 21 of 21 with 14 of 14 hashes equal, the 7 NTFS files have no
hash because ForensicsRE does not read NTFS contents; deleted files 6 of 9, the 3 ext4 deleted files missed by both
tools; carved 6 of 6 with equal hashes; Sleuth Kit does not carve). Against Sleuth Kit as reference: files 30 of 30
same path, 14 of 14 compared hashes equal, folders 23 of 23, deleted 6 of 6; 6 items only in ForensicsRE (the two root
folders, which fls does not list, and four NTFS system files that have only named streams, which tsk_compare.py leaves
out).
