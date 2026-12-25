# Accuracy against planted truth

Evidence: E001, SHA-256 `1f1324a45084d9564d2c3292053a2aa769437489fa72721e850212f81f511584` (the ground truth names the same image).
Ground truth: 92 items, SHA-256 `e7ce261e7f65c24972c8d092d12fcc8450a4e8a7bbb4145db3e5c92236c5b440`, built by lab/demo/a_build.py (mkntfs, mkfs.vfat, loop mounts, cp, rm, mv, touch; synthetic content).

- Sleuth Kit: The Sleuth Kit 4.12.1, results read from a file made outside ForensicsRE (SHA-256 `50b8d033a4d8d6fafbc78a7998f12b3f20498b037b3b3c5ec0dc2f5fbd7647e5`); ForensicsRE did not run it.

## Planted versus found

| Kind | ForensicsRE | Sleuth Kit |
|---|---|---|
| files | 69 of 69 found; 69 of 69 hashes equal | 69 of 69 found; 69 of 69 hashes equal |
| deleted files | 10 of 12 found; 2 of 2 hashes equal | 10 of 12 found; 10 of 10 hashes equal |
| carved files | 0 of 0 found; no hashes compared | carving not attempted |
| planted actions (indicators) | 11 of 11 found, 0 missed, 0 wrong | not compared (no findings) |

Deleted files on FAT: "found" includes names whose first character was lost (FAT overwrites it); those are counted in the work file as first_character_lost.

- ForensicsRE, deleted files missed: U03, U06
- Sleuth Kit, deleted files missed: U03, U06

## Planted actions: found / missed / wrong

Found: a finding with the expected tag names every expected text. Wrong: findings with the tag exist, but none names them. Missed: no finding has the tag. Searched in all findings of the case.

- found: I-USB-DEL (deleted entries on the USB stick are reported)
- found: I-DATA-DEL (the 2 deleted originals on the data disk are named)
- found: I-PHOTO (the edited photo: editing software named)
- found: I-TIME-01 (times set back on falcon_costs_01.csv)
- found: I-TIME-04 (times set back on falcon_design_04.txt)
- found: I-TIME-07 (times set back on falcon_archive_07.zip)
- found: I-TIME-10 (times set back on falcon_report_10.pdf)
- found: I-TIME-13 (times set back on falcon_costs_13.csv)
- found: I-TIME-16 (times set back on falcon_design_16.txt)
- found: I-TIME-19 (times set back on falcon_archive_19.zip)
- found: I-TIME-22 (times set back on falcon_report_22.pdf)

## ForensicsRE compared with Sleuth Kit (Sleuth Kit as reference, volumes ForensicsRE read)

| Kind | Listed by the reference | Same path in ForensicsRE | Hashes compared | Hashes equal |
|---|---|---|---|---|
| file | 78 | 78 | 78 | 78 |
| folder | 5 | 5 | 0 | 0 |
| deleted | 14 | 13 (+1 first character lost) | 2 | 2 |

Listed by ForensicsRE but not by Sleuth Kit: 6.

## Not checked

- only items listed in the ground truth were scored; other items a tool found were counted, not judged
- the other tools' results were read from files made outside ForensicsRE; ForensicsRE did not run those tools and checked only the file format and the image fingerprint they name
- NTFS compressed or encrypted files are not read by ForensicsRE (gap G41), so their hashes are not compared
- deleted files on FAT and ext are not recovered by ForensicsRE (gaps G40, G47) and are matched by path only; deleted NTFS files are hashed from the clusters their record still names, which may have been reused

Where two tools differ, neither is assumed right: each difference needs a look at the image.
