# Accuracy against planted truth

Evidence: E001, SHA-256 `20a8f72a14df1cfbde33ec3b5839ee0843f3b640e4bde555620ed8be5983c635` (the ground truth names the same image).
Ground truth: 129 items, SHA-256 `17a12bac9f24dadf57901146f2fb661dc9574aad99350d1edbeb55ffffc5c67c`, built by lab/demo/b_build.py (mkfs.ext4, mkfs.vfat, loop mounts, lab/demo/ransom_sim.py with openssl AES-256-CBC; synthetic content).

- Sleuth Kit: The Sleuth Kit 4.12.1, results read from a file made outside ForensicsRE (SHA-256 `a23c2710384f0224188954451cfbf98c06b02f881a67b046ba2d7a4d6e17e495`); ForensicsRE did not run it.

## Planted versus found

| Kind | ForensicsRE | Sleuth Kit |
|---|---|---|
| files | 64 of 64 found; 64 of 64 hashes equal | 64 of 64 found; 64 of 64 hashes equal |
| deleted files | 1 of 61 found; no hashes compared | 1 of 61 found; 1 of 1 hashes equal |
| carved files | 1 of 1 found; 1 of 1 hashes equal | carving not attempted |
| planted actions (indicators) | 2 of 3 found, 1 missed, 0 wrong | not compared (no findings) |

Deleted files on FAT: "found" includes names whose first character was lost (FAT overwrites it); those are counted in the work file as first_character_lost.

- ForensicsRE, deleted files missed: O01, O02, O03, O04, O05, O06, O07, O08, O09, O10, O11, O12, O13, O14, O15, O16, O17, O18, O19, O20, O21, O22, O23, O24, O25, O26, O27, O28, O29, O30, O31, O32, O33, O34, O35, O36, O37, O38, O39, O40, O41, O42, O43, O44, O45, O46, O47, O48, O49, O50, O51, O52, O53, O54, O55, O56, O57, O58, O59, O60
- Sleuth Kit, deleted files missed: O01, O02, O03, O04, O05, O06, O07, O08, O09, O10, O11, O12, O13, O14, O15, O16, O17, O18, O19, O20, O21, O22, O23, O24, O25, O26, O27, O28, O29, O30, O31, O32, O33, O34, O35, O36, O37, O38, O39, O40, O41, O42, O43, O44, O45, O46, O47, O48, O49, O50, O51, O52, O53, O54, O55, O56, O57, O58, O59, O60

## Planted actions: found / missed / wrong

Found: a finding with the expected tag names every expected text. Wrong: findings with the tag exist, but none names them. Missed: no finding has the tag. Searched in all findings of the case.

- found: I-ENC (many encrypted .locked files are reported)
- found: I-NOTE (the ransom note is named)
- missed: I-EXFIL (the upload line in /logs/transfer.log is reported (no check for this exists yet))

## ForensicsRE compared with Sleuth Kit (Sleuth Kit as reference, volumes ForensicsRE read)

| Kind | Listed by the reference | Same path in ForensicsRE | Hashes compared | Hashes equal |
|---|---|---|---|---|
| file | 67 | 67 | 67 | 67 |
| folder | 6 | 6 | 0 | 0 |
| deleted | 1 | 1 | 0 | 0 |

Listed by ForensicsRE but not by Sleuth Kit: 1.

## Not checked

- only items listed in the ground truth were scored; other items a tool found were counted, not judged
- the other tools' results were read from files made outside ForensicsRE; ForensicsRE did not run those tools and checked only the file format and the image fingerprint they name
- NTFS compressed or encrypted files are not read by ForensicsRE (gap G41), so their hashes are not compared
- deleted files on FAT and ext are not recovered by ForensicsRE (gaps G40, G47) and are matched by path only; deleted NTFS files are hashed from the clusters their record still names, which may have been reused

Where two tools differ, neither is assumed right: each difference needs a look at the image.
