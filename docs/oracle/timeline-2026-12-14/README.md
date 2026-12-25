# Timeline (demo build item 4) against Sleuth Kit, 2026-12-14

Run on Ubuntu 26.04.1 from the zip of commit e4d2351 (branch `timeline`) with
`bash lab/demo/c_run.sh ~/forensicsre-6e3/demo-c-tl-e4d2351 DEMO-C`: the scenario 3 image is built again
(FAT32, NTFS, ext4), analysed and scored as before, then `run.py timeline --case DEMO-C` and
`lab/timeline_oracle.py` (Sleuth Kit 4.12.1 `fls -r -m / -z UTC` per partition and `mactime -b -d -y -z UTC`).
run.log: the VM home folder was replaced by `~` (original SHA-256 686cd115...1f3a).

| File | What it is |
|---|---|
| timeline-001.csv / .json | our timeline (367 times) and its summary |
| sleuthkit-mactime-*.csv | Sleuth Kit's own sorted timeline per partition (start sector in the name) |
| timeline_oracle.txt | the comparison, every difference with its reason |
| run.log | the whole run |

Result, by (volume, path, M/A/C/B, whole second): **339 equal**; FAT 51 of 51, ext 60 of 60, NTFS 228. The 32
differences are all explained: 12 only ours are the root folder `/` (NTFS $SI and $FN, ext), which `fls -m` does not
list; 16 only ours are `$Secure`, `$Extend/$ObjId`, `$Quota`, `$Reparse`, which Sleuth Kit lists only as named streams
(left out on both sides); 4 only Sleuth Kit are the `$MFT` record's $STANDARD_INFORMATION times, which are 0 on this
image (mkntfs writes zeros; checked in the raw bytes and with ntfsinfo, which shows 1601-01-01): we show "not set",
Sleuth Kit shows 2076-11-29. Picture times and ext deletion times have no body-file field and were not compared.
