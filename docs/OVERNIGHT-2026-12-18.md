# Overnight report, night of 2026-12-18 (Friday)

> **Note of 2026-12-19:** this text describes the state **before the merges of 2026-12-18**. It is kept as it was written. All four pieces are
> in `main` since then, some with changes. Today's state: `CLAUDE.md` section 14 and `docs/HISTORY.md`.

Written at about 05:50 (Windows clock; the label says PST, the number is the owner's local time). New work stopped
before 06:30. **Nothing was merged after `pe-resources`.** `main` is still `9f2e5be` plus this docs-only commit.

## In one minute

| Piece | Branch | Last commit | Gate | Tests (Windows / Ubuntu) | Demos 1-5, 4b | Bundle |
|---|---|---|---|---|---|---|
| 2 Hidden text (base64, one-byte XOR) | `hidden-strings` | `b902ffe` | **PASS** | 1448 OK / 1448 OK (3 skipped each) | all PASS, scores unchanged | `ForensicsRE-2026-12-18h-hidden-strings.bundle` |
| 3 Ordinal names, G2, G23, G1 part, G8 part (ZIP) | `pe-elf-gaps` | `b50a8f1` | **PASS, but one rule-pack change needs your decision** | 1476 OK / 1476 OK | all PASS, scores unchanged | `ForensicsRE-2026-12-18i-pe-elf-gaps.bundle` |
| 7 Signer and certificate chain | `signer-chain` | `0beddf9` | **PASS** (shown in the work file only, see below) | 1445 OK / 1445 OK | all PASS, scores unchanged | `ForensicsRE-2026-12-18j-signer-chain.bundle` |
| 4 UPX, **first step only** (header read, nothing unpacked) | `upx-header` | `f57c648` | **PASS for the step built**; unpacking not started | 1444 OK / 1444 OK | all PASS, scores unchanged | `ForensicsRE-2026-12-18k-upx-header.bundle` |

Every bundle was made with `--all` (so each later one also holds the earlier branches), checked with
`git bundle verify` ("is okay"), never overwritten. SHA-256, hashed by the owner on 2026-12-18:

```
125e81bc29393819a399e1f4316123df2ab5a11257276a21860acbee7890f485  ForensicsRE-2026-12-18h-hidden-strings.bundle
d208cf65068526799eac151feb94cd59e7402f7d3174f93fbe9efba7f25773d6  ForensicsRE-2026-12-18i-pe-elf-gaps.bundle
ac5de02a262ef901c14ac2007b748ab60e17a36ed70d32bc97eb459e35fc0290  ForensicsRE-2026-12-18j-signer-chain.bundle
0e079c75f6d010d8a751bc411a2215a8396162993e73c6ebc67df0b017e52620  ForensicsRE-2026-12-18k-upx-header.bundle
```

Demo scores on every branch: scenario 1 = 79 of 81, scenario 2 = 66 of 126, scenario 3 = 33 of 36, scenarios 4,
4b and 5 PASS (the same as on `main`). Full tests on Ubuntu ran from a `git archive` zip of the exact commit.

Each branch keeps its own record in `docs/pieces/<branch>.md`: what changed, the gate table, and **exactly what to
change in the shared files at the merge** (add-on version, GAPS rows, CLAUDE.md, HISTORY). I kept the shared files
out of the branches so they can be merged one after another (see "Merging" below).

## Piece 2: hidden text, branch `hidden-strings`

- **What:** `forensicsre/engines/binary/hidden.py`. Base64 strings are decoded (kept if readable text or a known file
  start). One-byte XOR: keys 1 to 255 except 0x20, the first 8 MiB, looking for 15 marker words (`http://`, `cmd.exe`,
  `powershell`, `kernel32`, `HKEY_` ...), 20 s at most. One finding "Hidden text decoded: N in base64, M with a
  one-byte XOR key": low when the text holds an address, command, registry path or a program, else info. Decoded
  URLs, IPs and domains join the indicators. The decoded text is **not** given to the rules.
- **Answer key:** programs compiled in the VM with planted texts (XOR by perl with random keys, base64 by coreutils):
  **480 of 480 found exactly, 0 extra.** The answer key found two real bugs (zero bytes between texts, and a letter
  equal to the key cut short); both fixed tests-first.
- **False alarms:** 3,000 random Windows programs: **a finding on 3 of 2,989 (0.1 %)**, 2 low (two Office language
  DLLs, key 0x80, a chance match " http://c2r "), 1 info (Edge, a base64 text). Median 0.28 s per file; 49 large files
  hit the 20 s limit (the finding says so). Analysis of a large program can take up to about 22 s longer than before.
- **New limits for G5:** multi-byte and rolling XOR, RC4 and other encryption; XOR text without a marker word or in
  UTF-16; stack strings; the decoded text does not feed the rules; chance hits happen (key 0x80 seen).

## Piece 3: ordinal names and PE/ELF gaps, branch `pe-elf-gaps`

- **G2 (closed on the branch):** format pack `packs/format_packs/ordinal-names` 0.1.0, made by our own PE reader from
  this PC's ws2_32, wsock32 and oleaut32 (System32 and SysWOW64; a number is kept only when both agree; ws2_32 only
  the classic Winsock numbers). Answer key pefile on 6,000 random files: **names 13,453 of 13,453 equal; import hash
  1,422 of 1,425 equal** (2 Office DLLs pass pefile's own limit of 8,192 imports; 1 uses a ws2_32 number not in our
  table and our note says so).
- **G23 (in progress):** new fact `linked` = the function names inside a statically linked, unstripped ELF program.
  **Rule pack `capabilities-core` 0.6.0**: `elf.exec.reverse_shell`, `elf.exec.bind_shell`, `any.net.sockets`,
  `elf.anti.debug` also ask `linked(...)`. On the 17 real static programs in the VM: 8 unstripped, rules changed on 2
  (`rtla`, two kernel versions, `any.net.sockets`, info). Stripped static programs (busybox and 8 others) are still not
  seen.
- **G1 part:** 13 ELF files built in the VM (32-bit, static, stripped, non-PIE, shared library, object files, AArch64,
  big-endian MIPS) compared with readelf: the 9 programs and libraries **21 of 21 fields equal each** after naming the
  MIPS types like readelf (3 differences before). The 4 object files differ only where the checks do not apply
  (hardening "not known") and in what "imports" means for an object file (undefined symbols). Two tiny files from our
  own assembly (MIPS, AArch64) are test data.
- **G8 part: ZIP archives,** listed from the table of contents, nothing extracted. One finding "ZIP archive: N
  entries[, M programs or scripts][, K encrypted]", low for a program or script, a double extension like
  `invoice.pdf.exe`, a path leaving the folder, encryption or extreme compression. Answer key 7-Zip 26.00 on **395
  archives, 144,931 entries, 853,345 fields: 0 differences, 0 could not parse** (every ZIP-family file on the VM disk,
  plus stored, bzip2, ZipCrypto, AES, ZIP64 and data-in-front archives made there).
- **New gap to add at the merge:** ZIP listing limits (local headers not compared with the table of contents, kind by
  name only, split archives, look-alike characters in names).

## Piece 7: signer and certificate chain, branch `signer-chain`

- **What:** `forensicsre/engines/binary/certchain.py` lists the certificates in the embedded signature (names,
  serials, dates, thumbprints) and checks, from the signer upward, that each RSA signature verifies with the key of the
  certificate above it, plus the signer's own signature. Own RSA check (standard library big numbers).
- **Answer key Windows** (600 random signed programs; the embedded signer from
  `X509Certificate.CreateFromSignedFile`, status from `Get-AuthenticodeSignature`, chain from `X509Chain`): **signer
  thumbprint 598 of 598 equal; chain 582 of 598 equal as far as the file goes**; the 16 others are 11 cross-signed
  copies of the same issuer and 5 chains Windows could not build without downloads. **Our links never failed where
  Windows says Valid.**
- **Shown in the work file only** (`signer_chain`). No finding or summary text changed, because the rehearsed
  scenario 5 line says "signer trust and the certificate chain were not checked" and scenario 5 expects fixed finding
  numbers. A finding is written and tested for when you choose the wording.
- **Still not checked:** the Windows trust store (the tool never says "trusted"), revocation, the time stamp, key
  usage, EC keys.

## Piece 4: UPX, first step only, branch `upx-header`

- **What:** `forensicsre/engines/binary/upx.py` reads the UPX pack header (version, format, method, level, original
  size, filter); one info finding "UPX packing header read: FORMAT, method METHOD". **Nothing is unpacked.**
- **Answer key upx 4.2.4** on 17 programs packed in the VM (PE 32/64, ELF 32/64; NRV2B, NRV2D, NRV2E, LZMA, --best):
  **119 of 119 fields equal**; on 4,996 ordinary Windows programs a header was found in **0**.
- **Not started:** decompression, rebuilding the program, filters, the byte-for-byte check against `upx -d`.

## Decisions for you

1. **Rule pack 0.6.0 (G23)** on `pe-elf-gaps`: every earlier rule change was your decision. Cost seen: 2 `rtla` files
   get `any.net.sockets` (info). If you say no, I take the rule part off that branch with a new commit (no history
   rewrite) and keep G2, G1 and ZIP.
2. **Wording of the signer chain (piece 7):** keep it in the work file only until after Monday, or show it as a
   finding and change runbook scenario 5 step 3 and its line to say (a rehearsed line would change).
3. **Order of merges** (after Monday, or before Sunday 18:00 if you want any for the demo). My suggestion: none of the
   four before the demo; they all change the programs add-on, and the demo programs give the same results without them.

## Merging (for later)

- All four branches add lines in the same two places of `addons/programs_malware/analyze.py` (an import line after
  `load_rule_packs`, a key at the end of the report). Merging the second one will show a small conflict there: keep
  both lines. `docs/pieces/README.md` is the same file on every branch (no conflict).
- `pe-elf-gaps` also changes `docs/COVERAGE_BOARD.md`, `tests/test_stage0.py` and the rule-pack version pins in
  `tests/test_g6_*.py` (needed for its tests). After each merge: regenerate the Board, set the add-on version once
  (each piece record says what), run the full tests on both systems.

## Things I was unsure about, or that you should know

- **Windows lookups in a lab check:** the first Windows run of the chain comparison had a script error, so .NET used
  its normal download timeout: Windows may have fetched missing CA certificates from the CA's servers for some files.
  `Get-AuthenticodeSignature` may also check revocation online on its own. This was the lab answer key only, never
  the product. The kept result (run 3) cut downloads to 1 ms.
- **Test certificates:** `tests/data/signed` holds three hand-built PEs (never run) signed with an invented chain
  "ForensicsRE Lab Root / Intermediate / Signer". The private keys are only in the VM folder `~/sig-2weq/s`, not in
  the repository.
- **Files moved, not deleted:** two VM files I copied into `tests/data/elf_kinds` by mistake (a 729 KB static program
  with glibc inside, and a hash list) were **moved** to `lab/out/elf_kinds/` (git-ignored) before any commit.
- **Frozen pack copy:** `lab/rule_packs_0.5.0` was first copied one folder too high; it was put right with `git mv`
  before its commit.
- **Old false-alarm run:** `lab/out/hidden-fa-1.jsonl` was measured before the two zero-byte fixes; the figures I
  quote come from the second run with the final code (`hidden-fa-2`); both are in `docs/oracle/hidden-strings-2026-12-18.txt`.
- **Hidden-text time:** a large program can take up to about 22 s more to analyze (the XOR limit is 20 s per file).
- **ws2_32 table:** made from one Windows 11 build; numbers above the classic Winsock set stay numbers on purpose.
- **Tools installed tonight in the VM (lab only):** gcc 15.2, gcc-multilib, mingw-w64 (x86_64 and i686), upx-ucl
  4.2.4, osslsigncode 2.13, binutils for aarch64 and mips, 7zip 26.00 (and earlier libscca-utils, liblnk-utils and
  their Python modules). The ARM gcc was not installed (it conflicts with gcc-multilib).
- **Leftover folders in the VM home** (not deleted, by the rules): `isochk-eefc497-OoMz`, `hidden-plant`, `p3-*`,
  `p4-*`, `sig-*`, `upx-*` and the `src-p3-*.zip` and `src-p4-*.zip` files. On Windows everything is in `lab/out`
  (git-ignored).
- Not done tonight, as you asked: Safe Run Box (8), other scanners (6), disassembler (5), and anything merged.
