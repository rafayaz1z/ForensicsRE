# Where the bundled data comes from

ForensicsRE is under the Apache License 2.0 (`LICENSE`). This page lists every data file that comes with it. The required notices stand in
`NOTICE`. The tool itself needs only Python; no outside library is included.

**Nothing in the tool is GPL code or GPL data.** Two lists that were made from GPL packages (Debian's weak keys of 2008) were taken out for
1.0; `docs/USER_GUIDE.md` shows how to make them yourself. Two points to know, both only in test files:

- a few packed test programs hold the small start code of UPX (GPL with an exception for packed programs), and compiled test programs hold
  run-time code of GCC (GPL with the Runtime Library Exception). Both exceptions allow this under any licence.
- four compiled test programs hold functions of uClibc-ng or the GNU C library (LGPL-2.1). See `NOTICE`, part 10.

## Data from outside

| File | Source | Licence |
|---|---|---|
| `forensicsre/data/app_ids.json` | Eric Zimmerman, JumpList, `AppIDs.txt` | MIT |
| `forensicsre/data/shell_names.json` | libyal, winshl-kb, three tables | Apache-2.0 |
| `forensicsre/data/tls_ciphers.json` | IANA registry of TLS cipher suites | CC0 1.0 |

## Data we measured ourselves (facts about other programs, no text or code of them)

| File | How it was made |
|---|---|
| `forensicsre/report/pdf_fonts.py` | the widths of the letters of Arial and Arial Bold, read from the font files of a Windows PC (`lab/make_pdf_widths.py`); Arial has the widths of Helvetica. No font, letter shape or code of a font is included |
| `forensicsre/data/api_names.json` | function names from the export tables of Windows' own libraries, read with our PE reader |
| `packs/format_packs/ordinal-names/ordinals.json` | the same, with the numbers of the functions |
| `forensicsre/data/arm64_words.txt`, `forensicsre/data/mips_words.txt` | how instruction words are built, found by changing single bits and asking GNU objdump (run as a program) what the new word means; checked with LLVM |
| `forensicsre/data/libc_patterns.json`, `forensicsre/data/libc_patterns_arm.json`, `forensicsre/data/libc_patterns_cross.json.gz`, `forensicsre/data/libc_patterns_extra.json`, `forensicsre/data/libc_patterns_more.json`, `forensicsre/data/libc_patterns_risc.json` | fingerprints of library functions (glibc, musl, uClibc-ng, Android, compiler run-time): name, length, the first 8 bytes, a hash of the rest. The code itself is not included and cannot be made from it |
| `forensicsre/data/postgres_lines.json` | line numbers from the sources of PostgreSQL releases |
| `forensicsre/data/python_modules.json`, `forensicsre/data/python_ops.json` | names and numbers that each Python version tells about itself |
| `forensicsre/data/xlm_functions.json` | names and numbers of Excel 4 functions, measured with Excel |

## Our own data

| File | What it is |
|---|---|
| `forensicsre/data/autoit_own.json` | hashes of our own AutoIt test files |
| `forensicsre/data/core_components.json` | state of the core parts for the Coverage Board |
| `forensicsre/data/letter_pairs.json` | how often letters follow each other, counted in this project's documents |
| `packs/rule_packs/capabilities-core/` | our own rules |
| `packs/guide_packs/starter-guides/`, `packs/guide_packs/windows-and-scan-guides/` | our own guides |
| `packs/check_packs/network-checks/` | our own checks. Each names the standard or advice it follows (RFC, NIST, CIS, CVE); their text is not copied |

`addons/*/addon.json` and the `slot.json` files are our own too.

## Test files

All files in `tests/data/` and `lab/demo_files/` are our own (written by hand, built by the scripts in `lab/`, or recorded from our own lab
computers), except those in part B of `NOTICE`. `tests/data/vx18/50-cis.rules` holds audit rules as the CIS benchmark for Ubuntu 24.04 asks
for them: settings, typed in as test data. `tests/data/vx19`, `vx15` and `weaklists` are keys and lists of our own.

This is our own reading of the licences, not legal advice.
