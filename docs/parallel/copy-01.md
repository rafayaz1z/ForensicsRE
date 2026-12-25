# copy-01: evidence copier (2026-12-22, on net-01)

`run.py copy --case ID --source FILE --dest NEW-FILE [--device]`, code `forensicsre/core/copier.py`.

What it does:
1. opens the source read-only and writes `NEW-FILE.partial`; MD5 and SHA-256 are made while copying;
2. a 1 MiB block that fails is read again in sectors of 512 bytes; what still fails becomes zeros and is listed (first sector, last sector, reason). The fingerprints are those of the copy, zeros included;
3. second read: source and copy are read again side by side. Only when they are equal does the file get its name. If not: `NEW-FILE.unverified`, a finding of severity high, and exit code 1;
4. custody: `copy_started`, then `copy_finished`, `copy_not_verified`, `copy_failed` or `copy_refused`; one finding and `work/copy-NNN.json`.

Refused before anything is written: destination exists (also left-over `.partial` or `.unverified` files), destination is the source (also by hard link or `..`), folder missing, less free space than the size plus 16 MiB, source is a folder, a pipe or a device. Nothing is ever deleted: after an error the `.partial` file stays.

`--device` (Linux only): a disk is copied only if the system has it marked read-only, nothing on it is mounted, nothing else uses it and the destination is on another disk. These rules were tested with made-up facts and a made-up `/sys` folder. **No real disk was opened, on this PC or in the VM.**

## Differences from the plan
- The plan (CLAUDE.md 9.8, `docs/LIVE_USB_PLAN.md` step 4) copies the disks of a suspect PC from the live USB. The order for this branch allows only our own image files. So the disk path exists, but is untested, and the live USB menu does not offer it yet.

## Oracle
`lab/copy_oracle.py` in the Ubuntu VM: GNU dd 9.7 (`conv=noerror,sync`), sha256sum, md5sum and cmp. Bad sectors are simulated for both programs by the same small library (`lab/copy_oracle.c`), on our own files only.
- 5 files (2 KiB-odd size, FAT, ext4, mixed, an E01), each whole and with up to 31 bad sectors: 10 copies, **60 checks, 0 different**.
- 512 MiB: SHA-256 equal to sha256sum, 14 s with both reads.
- First run: 16 different. Cause: `dd` of Ubuntu 26.04 is a Rust rewrite that the library does not reach (it met 0 errors). With GNU dd (`gnudd`) all fit. dcfldd was not used (not installed; only two packages were allowed).

## Does NOT check
- A real disk with real bad sectors: never tried. A failing disk can hang for a long time at one sector; there is no time limit and no reading backwards as ddrescue does.
- Hidden areas (HPA, DCO), spare SSD sectors, firmware. No hardware write blocker is checked.
- Bad sectors are counted in 512 bytes; a disk with 4,096-byte sectors loses 8 at a time.
- The second read asks the system to drop its memory copy (Linux; a request only, on Windows not at all), so it can come from memory instead of the disk.
- "On the source" is checked for the same file and, for a disk, the same disk. A source file on the same drive as the destination is allowed.
- Raw only: no E01 output, no compression, no splitting, no resume. Windows disks are refused.
- An E01 is copied as the file it is, not unpacked. No button in the GUI yet.

## Tests
- `tests/test_copier.py`: 16 tests, written before the code.
- Full suites: Windows 11: 2,631 run, 0 failed, 10 skipped (652 s). Ubuntu 26.04.1: 2,631 run, 0 failed, 4 skipped (311 s).
- Changed because the copier is no longer Planned: `tests/test_stage4_board.py`, `tests/test_board_corrections.py`, `forensicsre/data/core_components.json`, `docs/COVERAGE_BOARD.md`.
- Note: `/tmp` of the shared VM was full (2.7 GB, files of the other session). It was not touched; our runs used `TMPDIR=~/par2/tmp`.
