# img-01: own E01 (EWF version 1) reader, 2026-12-22

Branch `img-01`, on `aa73aa5`, not merged. Disk add-on 0.8.2 -> 0.9.0.

## What it does
- `forensicsre/engines/disk/ewf.py`: segments (.E01 ... .E99, .EAA ... .ZZZ, .s01), compressed and plain chunks, every
  chunk checksum, table and its second copy, stored MD5/SHA-1 against the data, case details, acquisition read errors.
- `ewf_checks.py`: the findings (container, hash differs, damaged or missing parts, read errors, refused kinds).
- `ImageReader(source=...)`: everything after it (partitions, FAT, NTFS, ext, carving, timeline) sees the disk inside.
- A missing segment, a damaged table or a damaged chunk is named with its sectors. Nothing is filled in.
- Every segment gets its own SHA-256 in custody; a segment registered as evidence is compared with the register.
- Ex01, L01, Lx01 and ADCRYPT files are recognised by content: one finding "recognised, not read" with the reason.

## Oracle: ewf-tools (libewf) 20140816, Ubuntu VM, `lab/ewf_oracle.py`
- 42 sets made with `ewfacquire` from 4 own images (formats ewf, encase2 to 6, linen5, linen6, ftk, ewfx, smart; compression
  none, fast, best, empty-block; chunks of 64, 128, 1024 sectors; up to 24 segments): **4,872 checks, 0 different**.
  Per set: `ewfexport` = raw image, our bytes = raw image, 100 random reads, own MD5, stored hashes and case details =
  `ewfinfo` (66 stored hashes, 374 details), sizes.
- One damaged byte: `ewfverify` and our reader both name sectors 64 to 127.
- Speed in the VM: 512 MiB in 2.0 s for the full check.
- Raw image against E01 through the add-on (tests): same partitions, FAT, NTFS, ext results, carved files, timeline.

## Found by the oracle and fixed
- SMART (.s01) keeps the chunks right behind the table entries, with no checksum of the entries. The first version read
  chunk data as that checksum and refused the table.

## Does NOT check / limits
- EnCase 7 and linen 7 files: this `ewfacquire` cannot write them, so they were not compared. Real EnCase or FTK Imager
  files: none was at hand.
- Ex01, L01, Lx01 and ADCRYPT: recognised from hand-made signatures only; no sample made by another program was tried.
- Sets with one table over more than 2 GiB of chunk data (an EnCase 6.7 habit with overflowing offsets) are not handled:
  such chunks are reported as unreadable.
- Segments after a missing one are not placed, even if it could be worked out from the end of the set.
- In SMART sets (and the oldest layout) the table entries have no checksum; only the chunks do.
- `evidence add` registers only the file given. The other segments are fingerprinted at each analysis, but they have no
  earlier fingerprint unless they are added too; `evidence verify` does not look at them.
- Partition tables with 4,096-byte sectors are still not read (G39), also inside an E01.
- Whether the set equals the original disk; the case details are unsigned text.
- The full hash check has no time limit; about 4 s per GiB in the VM, plus the SHA-256 of the segment files.

## Tests
`tests/test_ewf.py`: 34 tests. Full suite with `lab/par_suite.py` (every test module in its own process, several at once;
it checks that the number run equals the number found): Windows 11 2,583 run, 0 failed, 9 skipped (451 s); Ubuntu 2,583
run, 0 failed, 4 skipped (304 s).
