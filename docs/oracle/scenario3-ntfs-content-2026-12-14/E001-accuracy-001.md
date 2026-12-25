# Accuracy against planted truth

Evidence: E001, SHA-256 `c5b0c4657e0e0e51ea69cad6017b3b290e0af47c6aa338fe5d316f875bbf7d80` (the ground truth names the same image).
Ground truth: 36 items, SHA-256 `40856018c2830b2616160f3f3e7aee22589f24d3ff36fe5a6ca50e008f458feb`, built by lab/demo/c_build.py (mkfs.vfat, mkntfs, mkfs.ext4, loop mounts; synthetic content).

- Sleuth Kit: The Sleuth Kit 4.12.1, results read from a file made outside ForensicsRE (SHA-256 `6f2b98c1f10e51fd603141264c926d82f0eed457a2dc67e8d1d0f1b3310f8cc8`); ForensicsRE did not run it.

## Planted versus found

| Kind | ForensicsRE | Sleuth Kit |
|---|---|---|
| files | 21 of 21 found; 21 of 21 hashes equal | 21 of 21 found; 21 of 21 hashes equal |
| deleted files | 6 of 9 found; 3 of 3 hashes equal | 6 of 9 found; 6 of 6 hashes equal |
| carved files | 6 of 6 found; 6 of 6 hashes equal | carving not attempted |

Deleted files on FAT: "found" includes names whose first character was lost (FAT overwrites it); those are counted in the work file as first_character_lost.

- ForensicsRE, deleted files missed: V3-022, V3-025, V3-029
- Sleuth Kit, deleted files missed: V3-022, V3-025, V3-029

## ForensicsRE compared with Sleuth Kit (Sleuth Kit as reference, volumes ForensicsRE read)

| Kind | Listed by the reference | Same path in ForensicsRE | Hashes compared | Hashes equal |
|---|---|---|---|---|
| file | 30 | 30 | 30 | 30 |
| folder | 23 | 23 | 0 | 0 |
| deleted | 6 | 6 | 3 | 3 |

Listed by ForensicsRE but not by Sleuth Kit: 6.

## Not checked

- only items listed in the ground truth were scored; other items a tool found were counted, not judged
- the other tools' results were read from files made outside ForensicsRE; ForensicsRE did not run those tools and checked only the file format and the image fingerprint they name
- NTFS compressed or encrypted files are not read by ForensicsRE (gap G41), so their hashes are not compared
- deleted files on FAT and ext are not recovered by ForensicsRE (gaps G40, G47) and are matched by path only; deleted NTFS files are hashed from the clusters their record still names, which may have been reused

Where two tools differ, neither is assumed right: each difference needs a look at the image.
