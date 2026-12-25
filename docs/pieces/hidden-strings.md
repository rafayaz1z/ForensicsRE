# Piece 2: hidden text (base64 and one-byte XOR), branch `hidden-strings` (2026-12-18, night)

> **Note of 2026-12-19:** this text describes the state **before the merges of 2026-12-18**. It is kept as it was written. All four pieces are
> in `main` since then, some with changes. Today's state: `CLAUDE.md` section 14 and `docs/HISTORY.md`.

**What it does.** `forensicsre/engines/binary/hidden.py`, used by the Programs and Malware add-on for every program:

- **base64:** every base64-looking string that `strings.py` already finds is decoded. The result is kept only when it is
  readable text or starts like a known file (program, archive); otherwise it is counted as "not text".
- **One-byte XOR:** keys 1 to 255 except 0x20 (0x20 only swaps upper and lower case, so plain text would look encoded).
  The first 8 MiB are searched for 15 marker words (`http://`, `https://`, `This program cannot`, `cmd.exe`,
  `powershell`, `kernel32`, `LoadLibrary`, `GetProcAddress`, `VirtualAlloc`, `CreateProcess`, `WinExec`,
  `URLDownloadToFile`, `\Software\`, `HKEY_`, `Mozilla/`); around each hit the readable run is decoded. A zero byte in the
  file ends the run unless a readable byte follows (then it was a letter equal to the key). Time limit 20 s.
- **Output:** one finding "Hidden text decoded: N in base64, M with a one-byte XOR key", severity **low** when a decoded
  text holds an address, IP, command or registry path or a program, otherwise **info**; confidence medium. Decoded URLs,
  IPs, domains and e-mail addresses are added to the indicators. Everything is in the work file (`hidden_text`).
- **Not given to the rules:** the decoded text does not change capabilities or the attention level.

**Gate.**

| Check | Result |
|---|---|
| Tests first | `docs/oracle/hidden-strings-tests-first-2026-12-18.txt` (import error), then 14 tests |
| Answer key: planted programs | `lab/hidden_plant.sh` compiles programs in the Ubuntu VM (mingw 64-bit and 32-bit); base64 made by coreutils `base64`, XOR by `perl`, random keys. **480 of 480 planted texts found exactly, 0 extra reports** (sets of 60 and 100 programs). Two rules were fixed on the way (see below). |
| False alarms on real programs | 3,000 Windows programs at random (seed 7, final code): **a finding on 3 of 2,989 files (0.1 %)**, 2 of them low; XOR hits in 2 files, both key 0x80 (chance, see the file); base64 text in 1. Median 0.28 s per file; 49 large files reached the 20 s limit (the finding then says so). An earlier run before the zero-byte fixes: 6 of 2,993. `docs/oracle/hidden-strings-2026-12-18.txt` |
| Full tests, demos, bundle | see the morning report `docs/OVERNIGHT-2026-12-18.md` |

**Found by the answer key and fixed (tests first):** (1) zero bytes between encoded texts decoded to the key's letter
(for key 0x5A, "Z"), so texts ran together; (2) after that fix, a letter equal to the key was stored as a zero byte and
cut the text short (6 of 180, then 2 of 300 with a stricter rule); now 0 of 480.

**To change in the shared files at the merge:**

- `addons/programs_malware/addon.json`: version 0.4.0 (or the next free number); note: add "since 0.4.0 text hidden with
  base64 or a one-byte XOR key is decoded (G5)". `tests/test_stage1_analyze.py` pins the version. Board regenerated.
- `docs/GAPS.md` G5: status In progress; add: "Update 2026-12-18 (branch hidden-strings): base64 and one-byte XOR with
  marker words are decoded (`hidden.py`); planted answers 480 of 480; on ordinary Windows programs a finding on 3 of 2,989
  files (0.1 %). Still open: (1) XOR keys of several bytes, rolling XOR, RC4 and other encryption; (2) XOR text without a marker
  word, XOR text in UTF-16; (3) stack strings and text built at run time; (4) decoded text is not given to the rules
  (the lsass example of G5 stays); (5) only the first 8 MiB are searched for XOR, 20 s at most per file (a large file
  takes up to about 22 s more to analyze); (6) a hit is a pattern match: chance hits happen (key 0x80 on translated
  text was seen)."
- `CLAUDE.md` section 6: `binary/hidden.py  base64 and one-byte XOR (G5)`.
- `docs/HISTORY.md`: this file's content, shortened.
