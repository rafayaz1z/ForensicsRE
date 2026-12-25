# Disk images add-on: what it reads and what it says

Add-on `disk`, version 0.5.0 (0.4.1: reader limits as options; 0.5.0: NTFS paths), status Partial (Stage 4a partition tables, session 2026-12-13; Stage 4b FAT and the NTFS
record reader, session 2026-12-13b). Limits with ids: `docs/GAPS.md` G39 (images and partition tables), G40 (FAT) and
G41 (NTFS).

Analogy: a disk image is a photocopy of a whole bookshelf. The partition table is the list of shelves; a FAT volume
is one shelf with its card catalogue (folders) and its "continued on page N" notes (the FAT). We read the photocopy
only. We never touch the real shelf.

## How to run it

```
py -3.14 run.py analyze --case CASE-ID --evidence E001 --addon disk
```

On Linux use `python3`. The image must already be registered as evidence (`run.py evidence add`).

## Read only, always

- The image is read only: it is opened in read-only mode (`rb`) through one reader. Nothing in the image is ever written.
- Live devices are refused (`/dev/...`, `\\.\PhysicalDrive...`, block and character devices, pipes). Work on an image
  copy, never on a disk.
- Every read is checked against the image size, a read budget and a time budget. A step that does not finish is
  listed as "not finished" with its reason, and the checks that need it say "not evaluated". Nothing is guessed after
  a stop.
- The budgets per image reader are, by default: partition tables 64 MiB and 10 seconds, each volume 256 MiB and 20
  seconds, carving 256 MiB and 20 seconds. For larger images the examiner can change them with
  `run.py analyze --addon disk --max-read-mib N --max-seconds S` (N from 1 to 1,048,576 MiB, S from 1 to 86,400
  seconds; each option alone changes only its own budget, for all three kinds of reader). The limits used are always
  in the `analysis_started` custody entry and the work file; a change is stated in the summary finding (and so in
  the report) with the defaults, and the finding is tagged `limits-changed`. Limits inside the readers (16 MiB per
  FAT copy, extraction and carving caps, the NTFS record count) are not changed by these options.
- The evidence fingerprint (SHA-256) is checked before reading; the custody log records the start and the end of
  the analysis with the SHA-256 of every work file, the number of extracted files and one SHA-256 over the list
  of extracted files (each file's own SHA-256 is in the work file).

## What is read

### E01 sets (EWF version 1, add-on 0.9.0, 2026-12-22)

Analogy: a book in several volumes, every page folded and carrying its own check number. A page is unfolded when it is
needed, and handed out only when its check number fits.

- Give the first segment (`.E01`, also `.s01`); `.E02` ... `.E99`, `.EAA` ... are found next to it by name. Every segment
  is fingerprinted (SHA-256, in custody); one that is registered as evidence too is compared with the register.
- Every chunk (compressed or plain) is checked; the stored MD5 and SHA-1 are compared with the whole disk data. A
  difference is a finding with severity high.
- The case details of the set (case number, examiner, dates ...) are shown as written there; they are not signed. A stored
  password hash is mentioned, never shown.
- A missing or damaged part is a finding with the sectors concerned. Nothing is filled in. A chunk has no number of its
  own, so after a missing segment or a damaged chunk table nothing later is placed.
- Everything after that (partitions, FAT, NTFS, ext, carving, timeline) works on the disk inside, as on a raw image.
- Checked against ewf-tools 20140816 (`lab/ewf_oracle.py`, numbers in `docs/parallel/img-01.md`).

### Partition tables (Stage 4a)

- MBR: the four entries, the extended chain (loops and depth limited), boot signature, disk signature.
- GPT: header and entry list with their CRC32, the backup header compared with the primary, type names, names.
- Partition list, gaps of 1 MiB or more, overlaps, partitions beyond the end of the image.
- An image whose first sector is a filesystem boot sector (no partition table) is called a volume image.

### FAT12, FAT16, FAT32 volumes (Stage 4b)

Which volumes: a volume image with a FAT boot sector, and every partition whose type says FAT (MBR types 0x01,
0x04, 0x06, 0x0B, 0x0C, 0x0E and their hidden forms), plus GPT Basic data and EFI system partitions that start with
a FAT boot sector. At most 16 volumes per image.

- **Boot sector**: sector size, cluster size, reserved sectors, number of FATs, FAT size, root folder, total and
  hidden sectors, label, serial. Values outside the usual range are listed; a boot sector that cannot describe a
  volume is not read further. FAT12, FAT16 or FAT32 is decided by the cluster count.
- **FAT chains**: every file's chain is followed with a list of clusters already seen. A loop, a chain that leaves
  the volume, a chain cut by a free or bad entry, a chain that does not fit the file size, and a cluster used by two
  files (cross-link) are reported.
- **FAT1 against FAT2**: the two copies are compared and the differing entries listed. Which copy is right is not
  decided.
- **Folders**: walked from the root (depth 32, 100,000 entries per volume), with long file names. The long-name
  checksum and order are checked; a long name that does not fit its short name is not used and is listed.
- **Deleted entries**: entries whose first byte is 0xE5. The first letter of a deleted short name is lost and shown as
  `?`. For each deleted file a recovery guess is shown: "the clusters were one after another from the first cluster
  and are unallocated now". This guess has **confidence low**: the data may be overwritten or the file may have been
  fragmented. If the guessed clusters are in use, the guess is "not possible". Deleted files are **never extracted**.
- **Times**: created and modified (to the second), accessed (date only). They are FAT local times with no
  time zone. Checks: impossible values (month 13, 30 February), times after the analysis time, modified before
  created. A FAT date cannot be before 1980, so that is not a check.
- **Extraction**: allocated files whose chain fits their size are copied from the image into the case work folder
  `work/E001-disk-NNN-files/` under generated names (`V1-0001.bin`, never a name from the image), with their SHA-256.
  A cross-linked file is extracted with a note. Limits: 500 files and 64 MiB per volume.
- **Work files**: `E001-disk-NNN.json` (everything above) and `E001-disk-NNN-fat-V1.json` (the full listing of one
  volume).

### NTFS volumes (boot sector and MFT records only)

Which volumes: a volume image with an NTFS boot sector, MBR partitions of type 0x07 (and hidden 0x17) and GPT Basic
data partitions that start with an NTFS boot sector.

- **Boot sector**: sector size, cluster size (also the large-cluster encoding), MFT record size, MFT and MFT-mirror
  cluster, total sectors, serial. A boot sector that cannot describe a volume is not read further.
- **MFT records**: the first 200 records (`--ntfs-records N` reads N, up to 10,000,000; the value is in custody and a
  change is stated in the summary finding), found by following the `$MFT` record's own data runs (a fragmented MFT is
  followed). Each record's fixup check numbers (one per 512 bytes, on every volume) must all match; a record that
  fails is listed and not read.
- **Paths** (0.5.0): each `$FILE_NAME` names its parent folder by record number and sequence number. The reader walks
  these up to the root folder (record 5) and gives `/folder/sub/name` (the long name, not the DOS 8.3 name). It never
  guesses: a parent that was not read (record limit), a parent whose sequence number differs (the record was reused),
  a parent that is not a folder, a loop, or a name with `/` gives no path, only the known end (`<record 60>/name`) and
  the reason. A deleted folder (not in use, sequence number one higher than the reference, as after a deletion) is
  used, and the path says so. Folder indexes are still not read. Checked against `ntfsls` (ntfs-3g): 108 of 108 paths
  equal (`docs/ORACLE_CHECKS.md`).
- **Per record**: in use or not, folder flag, sequence number, hard links, attributes (resident or non-resident with
  their data runs, stream names such as `Zone.Identifier`), names from `$FILE_NAME`.
- **Times**: `$STANDARD_INFORMATION` and `$FILE_NAME` times are both kept (UTC, to 100 ns). Noted, as an indicator
  only: `$STANDARD_INFORMATION` created or modified earlier than the `$FILE_NAME` time, all four
  `$STANDARD_INFORMATION` times with a zero fraction of a second, times after the analysis time. Programs can set
  these times, and ordinary copying or unpacking also produces them; the finding says what the record holds, never
  what a person did.
- **Records not in use** that still hold a name are listed (path or name, size). Their data is not recovered.
- **Work file**: `E001-disk-NNN-ntfs-V1.json` (every record read, with both sets of times).

### ext2, ext3 and ext4 volumes (session 2026-12-14b, add-on 0.4.0)

Which volumes: a volume image with the ext superblock at byte 1,024 (no partition table), MBR partitions of type
0x83 and GPT Linux filesystem data partitions. The image is read only, like everything else here: it is opened "rb", and
nothing is ever written into it.

- **Superblock**: block size (1 KiB to 64 KiB), inode and block counts (32- and 64-bit), blocks and inodes per group,
  inode size, features by name (`has_journal`, `extent`, `64bit`, `metadata_csum`, `inline_data`, ...), UUID, label,
  state, times. With `metadata_csum` the CRC32C of the superblock is calculated and shown as "matches" or "does not
  match" (own code, no library). The group count from the block count and from the inode count must agree; when they
  do not, only the smaller number of groups is read and the finding says so.
- **Features the reader does not know**: an unknown INCOMPAT bit, or `compression`, `journal_dev`, `dirdata`, stops
  the reading after the superblock and the group descriptors. Nothing is guessed.
- **Group descriptors**: where each group keeps its inode table; their checksum (CRC32C with `metadata_csum`, CRC16
  with `uninit_bg`) is checked per group.
- **Inodes**: type, permissions, owner numbers, size, links, flags, times (seconds, nanoseconds and the extra epoch
  bits; created time in 256-byte inodes), and the CRC32C check with `metadata_csum`.
- **File contents**: extent trees of any depth (up to 5, with a loop guard and a limit on the number of extents),
  ext2/ext3 direct and indirect block maps, inline data (in the inode and its `system.data` attribute) and sparse
  files: holes and unwritten extents are read as zeros, and the listing says so ("holes or unwritten extents were read
  as zeros").
- **Folders**: read as plain lists; an htree (indexed) folder is read the same way and its index blocks are skipped.
  Symbolic links (fast, in the inode, and slow, in a block) and hard links (one inode, several names) are listed. A
  folder reached by a second name is not read again (finding). The type in each folder entry is compared with the
  inode type (finding when they differ).
- **Leftover folder entries**: names that remain in the unused space (slack) of folder blocks, and entries whose
  inode number is 0, are listed with confidence low. A leftover can come from a deleted file or from a rename, and its
  inode number may since have been reused; the listing says whether that inode is marked deleted or still in use.
  ext4 clears the block map of a deleted inode, so **no content is read for deleted files** and nothing is "brought
  back".
- **The journal is not replayed.** Changes still waiting in the journal (`needs_recovery`) are not in what was read; a
  finding says so when the superblock shows them, and the "not checked" list always says so.
- **Extraction**: every allocated regular file is hashed (SHA-256); files up to 32 MiB are also copied into
  `work/E001-disk-NNN-files/` under generated names (`V1-0001.bin`), 500 files and 64 MiB per volume at most. A hard
  link is stored once.
- **Work file**: `E001-disk-NNN-ext4-V1.json` (superblock, every entry with its inode number, type, size, times,
  storage, SHA-256, link target, the name's exact bytes in hex, and the leftover entries).
- **Not read**: extended attributes other than inline data, ACLs, encrypted names and contents, block and inode
  bitmaps (so free space is not compared with the files), extent-tree and folder-block checksums, the orphan file.
  Limits and the full list: gap G47.
- **Checked against outside tools** (Ubuntu, no root): `lab/ext4_oracle.py` builds images with `mke2fs -d` from a lab
  folder in 10 layouts (4 KiB, 2 KiB and 1 KiB blocks; 64bit on and off; metadata_csum on and off; inline_data; an
  htree folder made by `e2fsck -fyD`; ext3; ext2 with 128-byte inodes) and compares superblock fields, checksums
  (`e2fsck -fn`), every path, inode number, type and size (`debugfs ls -p`), every file's SHA-256 (`debugfs cat` and the
  lab folder) and every link target: 21236/21236 checks equal (`docs/oracle/ext4-oracle-2026-12-14.txt`).

### Carving (session 2026-12-14b, Part B)

Carving looks for files by their own structure in space that no listed file uses (`forensicsre/engines/carve`).
**Carving is opt-in** (owner decision 2026-12-14, replacing D-52): it runs only with
`run.py analyze --case ID --evidence E001 --addon disk --carve`. Without `--carve` nothing is carved, and the summary,
the summary finding's "not checked" list (so the saved report), the work file (`"carving": {"run": false}`) and the
custody entry (`"carving": "not run"`) say so. `--carve` with another add-on is refused (exit 2).
Where: unpartitioned space of 1 MiB or more, a raw image with no partition table and no known filesystem (the whole
image), and the free clusters of every FAT volume that was read. The free space of NTFS and ext volumes is not carved,
because their allocation bitmaps are not read.

- **Types**: JPEG, PNG, GIF, PDF, ZIP. A start marker is followed through the format's own structure until its end
  (JPEG end marker after the scan data, PNG IEND, GIF trailer, the last PDF `%%EOF`, the ZIP end-of-central-directory
  record). A start marker that does not reach an end inside the size cap (32 MiB, 16 MiB for GIF, 64 MiB for ZIP) is
  not carved; it is counted with the reason.
- **Confidence**: high only when the format's own checksums match end to end (every PNG chunk CRC; every ZIP member's
  CRC32, unpacked with a 64 MiB cap); medium when the structure reaches its end but has no checksum (JPEG, GIF, a
  ZIP whose members could not all be checked, a PDF whose `startxref` points at a cross-reference); low when only a
  start and an end marker were found (other PDFs).
- **No double counting**: a start marker inside a file already carved (a thumbnail inside a JPEG, a picture stored
  inside a ZIP) is not carved again; the number of such markers is shown.
- **Fragmented files**: fragmented files are not handled. A file stored in pieces that are not next to each other is not joined. Its
  own checks (PNG and ZIP CRCs) usually reject it; a JPEG or GIF in pieces can still look whole.
- **Output**: each carved file goes to `work/E001-disk-NNN-carved/` under a generated name (`C0001.png`) with its
  SHA-256, byte offset, length, type, confidence and the region it came from; one finding "Possible files found by
  carving: N" lists them. The wording is always "possible file": the volume does not list it, and its name and times
  are not known.
- **Limits**: 500 files and 128 MiB carved per image, 10,000 regions, 256 MiB read and 20 s for carving. Gap G48.

## What the findings say, and what they never say

Each finding states what the structure shows: "FAT1 and FAT2 differ in 3 entries", "cluster chains that loop: 1",
"modified 2023-01-01 is before created 2024-05-01". It never states a cause. A modified-before-created time also
happens when Windows copies a file; FAT copies can differ after a power cut; a loop can come from a disk error. The
words fake, forged, authentic, tampered, safe, clean and proof are never used, and a finding is not proof of what a
person did.

**"Not checked" lines follow the run** (disk add-on 0.8.2, `forensicsre/engines/disk/notchecked.py`). They are written
after the analysis, from its results: which volumes were read and which partitions were not, how many MFT records out
of how many, how many files in use were extracted, and whether carving ran and which regions it read to the end (each
region in the work file has `"complete"`). With `--carve` a line says what carving searched, for which five file types,
and what it did not look for; when a limit stopped it, the line says so. Free space of NTFS and ext volumes is always
"not searched". A finding about one volume carries that volume's line; any other finding carries the list of
filesystems that were read.

Every finding carries a confidence (how sure the reading is, not how bad it is) and a "not checked" list. Names from
the image (which can hold control characters, right-to-left marks or HTML) are shown in double quotes, and hidden
characters are shown as `[U+XXXX]` codes on the screen, in findings and in reports.

Counts of one take the singular ("1 entry", "1 byte", "1 record"). Two files that share a cluster (a cross-link) are
described by what the structure shows: "the content read for at least one of these files may not be that file's own
data". One known limit: a double quote inside a name is shown as a single quote in findings (the work-file listing
keeps the name exactly; gap G40 point 11).

"Attention: none found" means the checks found nothing to point at. It never means the disk holds nothing of
interest.

## What is not covered (yet)

- **NTFS** beyond the first 200 MFT records (unless `--ntfs-records` is raised): no folder indexes (paths come
  from the `$FILE_NAME` parent references), no file contents or extraction, no `$LogFile`,
  `$UsnJrnl`, `$Bitmap`, attribute lists or alternate data stream contents.
- exFAT, APFS, HFS+, XFS, Btrfs: not read (only their partitions are listed). ext2/3/4 are read since 2026-12-14b
  (above); their journal, extended attributes, bitmaps and encrypted files are not (gap G47).
- Carving (above) covers only JPEG, PNG, GIF, PDF and ZIP, only unpartitioned space, raw images and FAT free
  clusters, and no fragmented files; slack space at the end of files is not read.
- **No timeline** (a timeline across files or sources) and **no search** in this add-on; for them there are `run.py timeline`
  and `run.py search`; FAT times are only read per file.
- Containers: Ex01, L01, Lx01, encrypted E01 (named and refused), AFF, VMDK, VHD(X), qcow2, split raw images are not
  opened. Only 512-byte-sector partition tables.
- The FAT32 backup boot sector and FSInfo are not compared; deleted folders are not walked.
- Extracted file contents are not analyzed by this add-on.
- Checked against outside tools only on images made in the lab (sfdisk/sgdisk, mkfs.fat, fsck.fat, blkid, mkntfs, ntfscp, ntfsinfo, mke2fs, debugfs,
  dumpe2fs, e2fsck on Ubuntu, `docs/ORACLE_CHECKS.md`); no real USB stick, camera card or public disk image was read yet.
