# Accuracy against planted truth

Evidence: E001, SHA-256 `655b873f17709b6a4739cd44d7872c8d1f7aee72e0fa8d34777b97df761137cc` (the ground truth names the same image).
Ground truth: 36 items, SHA-256 `cf4c1208f335b3c07824e8b9ddcf826f9cb53cb593a924abe114397f4eec1fa0`, built by lab/demo/c_build.py (mkfs.vfat, mkntfs, mkfs.ext4, loop mounts; synthetic content).

- Sleuth Kit: The Sleuth Kit 4.12.1, results read from a file made outside ForensicsRE (SHA-256 `a180cfa74aadbd80e147d1affbdcb79efcffad7f1bf6b69b0a87f340ae847ae2`); ForensicsRE did not run it.

## Planted versus found

| Kind | ForensicsRE | Sleuth Kit |
|---|---|---|
| files | 21 of 21 found; 14 of 14 hashes equal | 21 of 21 found; 21 of 21 hashes equal |
| deleted files | 6 of 9 found; no hashes compared | 6 of 9 found; 6 of 6 hashes equal |
| carved files | 6 of 6 found; 6 of 6 hashes equal | carving not attempted |

Deleted files on FAT: "found" includes names whose first character was lost (FAT overwrites it); those are counted in the work file as first_character_lost.

- ForensicsRE, deleted files missed: V3-022, V3-025, V3-029
- Sleuth Kit, deleted files missed: V3-022, V3-025, V3-029

## ForensicsRE compared with Sleuth Kit (Sleuth Kit as reference, volumes ForensicsRE read)

| Kind | Listed by the reference | Same path in ForensicsRE | Hashes compared | Hashes equal |
|---|---|---|---|---|
| file | 30 | 30 | 14 | 14 |
| folder | 23 | 23 | 0 | 0 |
| deleted | 6 | 6 | 0 | 0 |

Listed by ForensicsRE but not by Sleuth Kit: 6.

## Not checked

- only items listed in the ground truth were scored; other items a tool found were counted, not judged
- the other tools' results were read from files made outside ForensicsRE; ForensicsRE did not run those tools and checked only the file format and the image fingerprint they name
- NTFS file contents are not read by ForensicsRE (gap G41), so NTFS hashes are not compared
- file contents of deleted files are not recovered by ForensicsRE (gaps G40, G41, G47); deleted files are matched by path only

Where two tools differ, neither is assumed right: each difference needs a look at the image.
