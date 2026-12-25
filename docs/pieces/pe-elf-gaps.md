# Piece 3: ordinal names and PE/ELF gaps, branch `pe-elf-gaps` (2026-12-18, night)

> **Note of 2026-12-19:** this text describes the state **before the merges of 2026-12-18**. It is kept as it was written. All four pieces are
> in `main` since then, some with changes. Today's state: `CLAUDE.md` section 14 and `docs/HISTORY.md`.

Scope set by the owner: "G2 and G23 in full, plus one named part each of G1 (ELF files you compile in the VM, checked
with readelf) and G8 (one more file kind)". G8 part chosen: **ZIP archives** (listed, never extracted).

## What changed

| Part | Change |
|---|---|
| G2 | New format pack `packs/format_packs/ordinal-names` 0.1.0 (`ordinals.json`, made by `lab/make_ordinal_pack.py` with our own PE reader from this PC's System32 and SysWOW64 copies of ws2_32, wsock32, oleaut32; file hashes inside). A number is kept only when both copies agree; for ws2_32 only the classic Winsock numbers (48), because its higher numbers differ between Windows builds (number 24 is FreeAddrInfoEx here, WSApSetPostRoutine in older builds). wsock32 75, oleaut32 399. `pe.py` names an import by number from the table (`name_from: "ordinal table"`), so rules see it and the import hash follows pefile. Pack missing or damaged: numbers stay numbers. |
| G23 | New fact `linked` (capabilities.py): the function names of a statically linked, **unstripped** ELF program. Rule pack `capabilities-core` **0.6.0**: `elf.exec.reverse_shell`, `elf.exec.bind_shell`, `any.net.sockets` and `elf.anti.debug` also ask `linked(...)`. "Why it fired" says "links in". Frozen 0.5.0 in `lab/rule_packs_0.5.0`. `elf.exec.compact_remote_shell` unchanged (needs 1 to 40 imports). **A rule change: the owner has not decided it yet** (earlier rule changes were all owner decisions). |
| G1 | ELF reader names the MIPS types like readelf (`MIPS_ABIFLAGS`, `MIPS_REGINFO`, segments `ABIFLAGS`, `REGINFO`; only on machine 8) and `GNU_ATTRIBUTES`. Two tiny real files built from our own assembly are test data (`tests/data/elf_kinds`: big-endian MIPS, AArch64). |
| G8 | `forensicsre/engines/binary/ziplist.py`: ZIP table of contents (end record, ZIP64, data in front, UTF-8 or CP437 names). The programs add-on lists a file that starts like a ZIP: one finding "ZIP archive: N entries[, M programs or scripts][, K encrypted]", **low** when a program or script, double extension (`invoice.pdf.exe`), path leaving the folder, encryption or extreme compression is listed, otherwise info. Nothing extracted. Report key `archive`. |

Shared files changed on this branch because tests require them: `docs/COVERAGE_BOARD.md` (regenerated: rule pack
0.6.0, the new format pack), `tests/test_stage0.py` (pack versions in custody), the rule-pack version pins in
`tests/test_g6_*.py`, `tests/test_stage1_pe.py` (ordinals 23 and 115 are named now; the test uses 300).

## Gate

| Check | Result |
|---|---|
| Tests first | `docs/oracle/ordinal-names-tests-first-2026-12-18.txt`, `g23-static-tests-first`, `elf-kinds-tests-first`, `zip-listing-tests-first` (all failing before the code) |
| G2 answer key: pefile | 6,000 random Windows files, 1,425 with ordinal imports: **names 13,453 of 13,453 equal** to pefile's table; **import hash 1,422 of 1,425 equal**. The 3 others: 2 Office DLLs over pefile's own limit of 8,192 imports; 1 with a ws2_32 number not in our table (our note says the hash may differ). `docs/oracle/ordinal-names-2026-12-18.txt` |
| G23 real static files (VM) | 17 static programs in `/usr/bin`, `/usr/sbin`, `/usr/lib`, `/usr/libexec` and the made ones; 8 unstripped; rules changed on **2** (`rtla`, two kernel versions: `any.net.sockets`, info; it does use sockets). busybox and the other 8 are stripped: not seen (rest of G23). Must-fire only on hand-built samples (no shell program was written). `docs/oracle/g23-static-2026-12-18.txt` |
| G1 answer key: readelf | 13 files built in the VM: the 9 programs and libraries **21 of 21 fields equal each** after the MIPS fix (3 MIPS differences before). The 4 object files differ on hardening fields (ours "not known", they do not apply) and on imports (ours: undefined symbols). `docs/oracle/elf-kinds-2026-12-18.txt` |
| G8 answer key: 7-Zip 26.00 | **395 archives, 144,931 entries, 853,345 fields, 0 differences, 0 could not parse** (every ZIP-family file on the VM disk under 64 MiB, plus stored, bzip2, ZipCrypto, AES, ZIP64, comment and data-in-front archives made in the VM). `docs/oracle/zip-listing-2026-12-18.txt` |
| Full tests, demos, bundle | see `docs/OVERNIGHT-2026-12-18.md` |

## To change in the shared files at the merge

- `addons/programs_malware/addon.json`: next version (0.4.0 if hidden-strings is not merged first, else 0.5.0); note: "ordinal imports named (G2), static programs' linked functions (G23), ZIP listing (G8 part)". `tests/test_stage1_analyze.py` pin; Board regenerated.
- `docs/GAPS.md`:
  - **G2 closed** (2026-12-18) with the numbers above. Left: the table comes from one Windows 11 build; ws2_32 numbers above the classic set stay numbers.
  - **G23 In progress**: unstripped static programs seen through `linked`; still open: stripped static programs (busybox and 8 of the 17 real static files), Go programs, system calls without the C library.
  - **G1 note**: readelf check now also on 32-bit, static, unstripped, stripped static, non-PIE, shared library, object files, AArch64 and big-endian MIPS (all built in the VM); still no real third-party ARM or MIPS program; object files: hardening "not known" and imports = undefined symbols (definition, recorded).
  - **G8 note**: ZIP listed (not extracted); still open: RAR, 7z, TAR, CAB, a ZIP inside a program (self-extractor: the file is read as a program), Office macros, scripts, PDF.
  - New gap (next free number) **ZIP listing**: local headers not compared with the table of contents (a ZIP can show other names to other tools); kind judged by name only; split archives not read; names are not checked for look-alike characters.
- Rule pack 0.6.0 must be **decided by the owner** before the merge (the Linux false-alarm cost is the 2 `rtla` files above).
- `CLAUDE.md` section 6: `binary/ziplist.py`, `packs/format_packs/ordinal-names`; section 14 versions.
