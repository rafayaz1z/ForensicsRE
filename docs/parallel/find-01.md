# find-01: search inside a case (2026-12-22, on copy-01)

`run.py search --case ID [--text T] [--pattern P] [--hash-list FILE] [--evidence E001] [--ignore-case] [--no-extracted] [--max-seconds S]`
Code: `forensicsre/core/search.py` (search, records), `core/patterns.py` (own pattern matcher), `engines/disk/places.py` (which file is this byte in).

What it does:
1. Every evidence item is compared with its registered fingerprint; a difference stops the search.
2. Every byte is searched: raw images, the disk inside an E01, any other file as it is. Free space, slack and gaps are part of that.
3. Text is looked for as ASCII, UTF-8, UTF-16 (both byte orders) and, with letters such as ä, Windows-1252.
4. Each hit shows its file and the byte in it, or "free space", "free space, where a deleted file was", "after the end of the file (slack)", "in use, but not part of a listed file", "outside every volume that was read".
5. Files in pieces are searched again at every break; small NTFS files inside the MFT too (NTFS swaps two bytes per sector there).
6. Copies that analyses extracted (`work/*-files` and similar) are searched as well. A copy whose fingerprint changed is named and left out. A text in a disk file and in its copy gives two hits; the second says "extracted copy".
7. Hash lists: MD5, SHA-1, SHA-256 of evidence files, of every file in the images (deleted ones where their blocks are free) and of the copies.
8. Output: screen, one finding per term, `work/search-NNN.csv` and `.json`, custody `search_started`, `search_finished` or `search_refused`.

**A pattern cannot freeze it:** Python's `re` is not used for the examiner's patterns. Our matcher follows all possibilities at once; one try costs at most 1,024 steps. The time limit (default 900 s) is asked for all the time, and an unfinished search says what was left out. Tested with (a+)+b, (a|a)*b, (a*)*b and others that freeze `re`.

## Differences from the plan
- The plan has only the words "Timeline and search" (core part, Stage 4) and gap G52 ("no search or filter yet"); the content of this branch comes from the order. A filter for the timeline is not built.

## Oracle
`lab/search_oracle.py` in the Ubuntu VM: one 194 MiB image of our own (FAT16, NTFS, ext4) with planted words, deleted files, one file in pieces, words in gaps and free space. GNU grep 3.12, Sleuth Kit (fls, icat, istat, fsstat, blkstat), md5sum, ewfacquire. 3 texts and 4 patterns:

| Compared | Checks | Different |
|---|---|---|
| offsets with `grep -obUa` on the image | 10,144 | 0 |
| (file, byte) with `icat` and `grep -ob`, 406 files | 5,768 | 0 |
| small NTFS files (number of hits) | 7 | 0 |
| used or free with `blkstat` | 10,339 | 0 |
| hash list from `icat` and `md5sum` | 405 | 0 |
| E01 of the image against the raw image | 10,390 | 0 |
| **all** | **37,053** | **0** |

7.6 s for the 194 MiB image. Differences of earlier runs, explained: grep's `[^x]` also matches a zero byte, ours does not (the oracle now asks grep for the same meaning); `fls` lists NTFS index streams, which are not files; the flag "deleted" was missing for small deleted NTFS files (our bug, fixed, with a test).

## Does NOT check
- Packed content: archives, .docx, .xlsx, PDF streams, NTFS compression, encryption. Their text is not on the disk in readable form.
- Other encodings (UTF-7, base64, EBCDIC) and other spellings of a letter (ä as two characters). Patterns run on ASCII/UTF-8 and UTF-16LE only.
- Patterns: no `^ $ \b`, no look-around, no back references, no lazy forms; these are refused with a reason. Matches are cut at 1,024 bytes.
- Files are named only on FAT, NTFS and ext2/3/4. Elsewhere (exFAT, HFS+, APFS, LVM, RAID) a hit has only its offset.
- Deleted files: the file name is a guess from old entries; the blocks may hold newer data. ext4 deleted files have no blocks left, so their text shows as "free space". A text over a break of a deleted file in pieces is missed.
- Small named NTFS streams (for example Zone.Identifier) are searched as part of the MFT, but not named and not hashed.
- At most 200,000 MFT records and the entry limits of the readers; 5,000 hits per term are kept, more are counted.
- Hash lists hold exact hashes only (no fuzzy hashes); what an entry means is not said. Files are found on a list only when they are whole.
- Memory of the running PC, and evidence that is a folder.
- No page in the GUI yet.

## Tests
`tests/test_search.py`: 23 tests. Full suites, 0 failed: Windows 11 2,654 run, 10 skipped (520 s, 3 workers, in two parts: the first run was stopped by the system because the PC was low on memory); Ubuntu 26.04.1 2,654 run, 4 skipped (251 s).
