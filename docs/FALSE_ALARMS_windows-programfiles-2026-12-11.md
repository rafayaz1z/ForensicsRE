# False-alarm measurement, Windows Program Files: 2026-12-11

Gaps **G6** and **G15**, checkpoint **6d-1**: a second Windows set. **Measure only, no rule or product
code changed.** The proposals at the end are **not applied**; they wait for the owner's "apply".

**These files are presumed harmless, not verified.** They are installed programs on the owner's PC:
Microsoft, Google, Intel, VMware, Steam, IObit, Tailscale and others, plus the Python 3.14 install.
No signature was verified (G3) and no hash was looked up (Threat Intelligence is Stage 3b). So a hit
below is a false alarm, a true but harmless ability, or (unlikely, but not excluded) something real.
This measures noise only; it says nothing about catching malware (G7).

## Setup

* Tool version 0.1.0; packs capabilities-core 0.2.0, starter-guides 0.1.0 (the same rules as the
  System32 re-scan, so the two sets are compared with identical rules).
* Folders, with subfolders, links and junctions not followed: `C:\Program Files`,
  `C:\Program Files (x86)`, `C:\Users\labuser\AppData\Local\Python\pythoncore-3.14-64`.
  `D:\ForensicsRE` excluded (it is always skipped now).
* File kinds `.exe`, `.dll`, `.sys` (as before). Python extension modules (`.pyd`) were **not** included.
* Same steps and limits as `run.py analyze`: read-only, normal user (no administrator rights), files over
  256 MiB not analyzed, strings and rules read the first 64 MiB, 10 s per step, 6 workers.
* Command: `py -3.14 lab\falsealarm_scan.py scan --workers 6 --folder "C:\Program Files" --folder
  "C:\Program Files (x86)" --folder "C:\Users\labuser\AppData\Local\Python\pythoncore-3.14-64"
  --exclude "D:\ForensicsRE" --out lab\out\falsealarm-programfiles-0.2.0.jsonl`
  (`--folder` and `--exclude` are new in this checkpoint; without them the script scans System32 as before).
* Count before the scan: 11,790 files, 10.17 GiB. Estimate given: 15 to 25 min. Actual: **13.9 min**
  (started 18:18:24, finished 18:32:17).
* Comparison tables: `lab\falsealarm_sets.py` (new; compares two different sets by counts and rates).
  Raw results (with full import lists): `lab/out/falsealarm-programfiles-0.2.0.jsonl` (31.7 MiB, git-ignored).
* Base set for comparison: the System32 + SysWOW64 re-scan with rule pack 0.2.0
  (`docs/FALSE_ALARMS_windows-2026-12-10.md`, section "Re-scan with rule pack 0.2.0").

## Summary in plain words

| | System32 (base) | Program Files (new) |
|---|---|---|
| Analyzed | 9,468 | 11,768 (10,502 different contents) |
| Crashes | 0 | 0 |
| HIGH | 2 (0.0%) | 2 (0.0%) |
| MEDIUM | 409 (4.3%) | 344 (2.9%) |
| LOW | 1,299 (13.7%) | 1,219 (10.4%) |
| NONE FOUND | 7,758 (81.9%) | 10,203 (86.7%) |

* **No medium, high or critical rule fires on more than 2% of these files.** The most frequent medium
  rule is `win.persist.run_key` (95 files, 0.8%), about the same rate as in System32 (1.0%).
* **Two HIGH files, both false alarms** (details below). Both come from rules marked
  `alone_is_enough`, so P5 calibration did not stop them. In System32 the two HIGH files were true
  abilities (Task Manager); here both are mistakes.
* **New noise sources that System32 did not show**, all from software built differently:
  * `.NET` programs: `entry_point_zero` (medium) on 49 files, all .NET; `timestamp_future` (medium) on 3
    .NET files; `win.evasion.packed` (medium) on .NET files with compressed data in the code section.
  * Text matches inside large data: a random 5-letter run in base64 text matched `xmrig`.
  * Text from common libraries: curl's `.onion` message, OpenSSL and Windows security error names with
    "decrypt"; Go programs that keep all strings back to back (`...return.onion`).
* Rules that cut short by the time limit: **1** file (`Microsoft.Mashup.Client.Excel.Themes.dll`, 53.7 MiB,
  G16). The other 13 cut short are over 64 MiB (size cap, G9). 5 files over 256 MiB were not analyzed
  (Chrome and Edge main DLLs).

## The two HIGH files

### 1. `Microsoft.Fabric.DatahubEmbed.Resources.dll` (Office Power Query add-in): false alarm

* 26.45 MiB, SHA-256 `aae58e16f158ee3fcd7ebd825743516c1cf87e3765cb08f15e03576b07d77638`.
* Fired: `any.impact.cryptominer` (high, `alone_is_enough`) on `xMRIg` at offset 0x7273c1, once.
* **What the bytes show** (read-only look around the offset):
  `...EiABEhhRAjQASIyTBgAjuqsxMRIggRwgoAYA9z8gmx...`. This is base64 text (an embedded resource). The
  rule's `$s3` is `xmrig` with "ignore case", and here those five letters happen to appear in a row by
  chance.
* **Why this is expected by chance:** a case-insensitive 5-letter word appears in random base64 at a
  given position with probability about (2/64)^5 = 3 in 100 million. Over about 27 million positions
  that is close to one expected chance hit. Any large base64 or compressed resource can do this.
* **Verdict:** false alarm, caused by the rule (a short word, any case, no word boundary, enough on its
  own).
* **Check next:** (a) when the Threat Intelligence add-on exists (Stage 3b), look up the SHA-256
  (hash only, no upload); (b) verify the Authenticode signature once G3 is built; (c) owner decision on
  proposal Q1 below.

### 2. `C:\Program Files\Windows Defender Advanced Threat Protection\SenseNAS.exe`: false alarm

* 7.28 MiB, SHA-256 `10f4d1ee171cdb03283d8f24ea3180cc052cbce3b42d63168e8d240be0828379`. Part of
  Microsoft Defender for Endpoint.
* Fired: `win.impact.ransomware_pattern` (high, `alone_is_enough`). Condition met by: crypto import
  `CryptEncrypt`, file listing `FindFirstFile*` / `FindNextFileW`, and "2 of" (`decrypt`, `bitcoin`,
  `.onion`) through `decrypt` (31 times) and `.onion` (3 times).
* **What the bytes show:**
  * `.onion`: `Not resolving .onion address (RFC 7686)`. This is the standard message of the curl
    network library, which refuses Tor addresses on purpose.
  * `decrypt`: `SEC_E_DECRYPT_FAILURE` (a Windows security error name), `DecryptMessage` (Windows
    security API name), `decrypt-only` (OpenSSL).
  * The imports are real: the program can encrypt and can list files. Many programs can.
* **Verdict:** false alarm. Each piece is innocent; together they satisfy the "2 of" branch. Any program
  that contains curl and OpenSSL or the Windows security error table and lists files can hit it.
* **Check next:** (a) Threat Intelligence hash lookup later; (b) signature check once G3 exists
  (expected: Microsoft); (c) owner decision on proposal Q2 below.

## Medium and high rules worth a look (all below 2%)

These are not over the 2% line, but they are new compared with System32 or clearly explainable:

| Rule | Files | What fires it | Reading |
|---|---|---|---|
| `win.inject.remote_thread` (high) | 22 | Chrome, Edge, Copilot, WebView2, `MavInject32.exe`, `SQLDumper.exe`, Defender `MpRtp.dll`/`MpDlp.dll`, Windows Kits `mftrace.exe`, IObit `ICONPIN32/64.exe` | **True abilities.** Browsers and their sandbox brokers, Microsoft's own injector (MavInject), a dump tool, a tracer and a taskbar-pin helper really write into other processes. All stay **MEDIUM** (one kind of high ability; P5 works as intended). |
| `win.inject.apc` (high) | 6 | Chrome and Edge `setup.exe` / `chrmstp.exe` | True ability in installers; all MEDIUM. |
| `win.anti.vm` (medium) | 8 | VMware Workstation (`vmware-vmx.exe`, `vix.dll`, ...), Intel `esrv.exe` | **True mentions.** VMware is the hypervisor itself; Intel's telemetry service checks for Sandboxie, Wine and QEMU. Harmless here. Never fired in System32. |
| `any.impact.ransom_note` (medium) | 3 | Steam service files: "Bitcoin" (1), "decrypt" (34 to 40), "PRIVATE KEY" (24) | **False alarm.** Crypto library words, not a note. Never fired in System32. |
| `any.net.tor` (medium) | 2 | Tailscale: `...gophertelnetreturn.onion` | **False alarm.** Go programs store strings back to back; `.onion` comes from Go's network package (the same RFC 7686 rule as curl). |
| `win.evasion.packed` (medium) | 16 | .NET `System.Text.Encoding.CodePages.dll` (4 copies), Power Query .NET DLLs, Visual Studio installer apps, IObit `HWiNFO32.dll` | Mostly **false alarms on .NET** (compressed tables or bundles inside the code section, and .NET imports almost nothing). `HWiNFO32.dll` (code entropy 7.9998, 9 imports) **looks really packed or protected**, which is a true sign, not malice. |
| `any.embedded.windows_program` (medium) | 34 (System32 9) | Mostly tools that read or write program files: `System.Reflection.Metadata.dll` (many copies), `Mono.Cecil.dll`, `FSharp.Compiler.Service.dll`, .NET `singlefilehost.exe`, `muirct.exe`, `WinMDExp.exe`, `aspnet_merge.exe`; plus installers and uninstallers (`MSMpiSetup.exe`, Tailscale `Uninstall.exe`, IObit `unins000.exe`), `wintun.dll`, Steam `cpuidsdk.dll` | **Mostly true but harmless:** compilers and PE tools carry a program header template; installers carry real programs. A program inside a program is worth a look only together with other signs. |

## New structure notes

| Note | Files | Reading |
|---|---|---|
| `entry_point_zero` (medium) | 49 (0.4%; System32 6) | **All 49 are .NET programs** (33 x64, 16 ARM64; Windows Kits 20, dotnet 14, Microsoft SDKs 10, others 5). A 64-bit .NET program normally has entry point 0: Windows starts the .NET runtime itself. The check exempts DLLs but not .NET. **False alarm**, and each one makes the file MEDIUM. Biggest single new source of MEDIUM files. |
| `timestamp_future` (medium) | 3 | Power Query .NET DLLs dated 2060 to 2077, with `CODEVIEW` and `PDBCHECKSUM` debug entries but no `REPRO` entry. Very likely deterministic builds whose "date" is a hash. **Probably false alarm**; we only recognize the `REPRO` entry today. |
| `overlay` (medium, 13 files) | 13 of 59 | Installers with a real payload (`vc_redist`, `MSMpiSetup.exe`, Steam `drivers.exe` with 7 MB at entropy 7.9994: true). But the 7 OneDrive MinGW DLLs (`zlib1.dll`, `libbz2-1.dll`, ...) are **medium only because the entropy is measured over the extra data *and* the signature behind it**. `zlib1.dll`: 2,024 extra bytes, then a 10,640-byte signature; the high entropy comes from the signature. **Parser flaw, new gap G19.** |
| `overlay` (low) | 46 | Mostly the Python folder (29 of its 32 LOW files): launcher programs with data appended. True and harmless. |
| `odd_section_name` (low) | 521 (4.4%; System32 2.4%) | Third-party compilers and packers use names outside the P3 "normal names" list. Not reviewed one by one. |
| `timestamp_zero` (low) | 30 | Not reviewed. |
| `writable_executable_section`, `tiny_import_table` | 1 and 0 | Much rarer than in System32 (86 and 35). |

## Proposals (as written in 6d-1)

Written in 6d-1. Q1, Q2, the tor part of Q6, Q3 and Q5 were applied in 6d-2 Part A. Q4 is held, and the
rest of Q6 is kept as known false alarms. See the next section.

* **Q1 `any.impact.cryptominer`:** `xmrig` as a 5-letter "ignore case" word, enough on its own, hits
  random data. Options: require a word boundary or plain-text context around it; or keep `xmrig` but
  take it out of "alone is enough" unless a second sign (`stratum+tcp://`, `--donate-level`) is present.
  The guard sample `cryptominer` uses `stratum+tcp://` and `--donate-level`, so it would still fire.
* **Q2 `win.impact.ransomware_pattern`:** the "2 of (`decrypt`, `bitcoin`, `.onion`)" branch is met by
  library text. Options: drop `decrypt` from that branch, or require `bitcoin` in it, or require whole
  words. The guard sample `ransomware_pattern` uses `vssadmin` + `delete shadows` + the note, so it
  would still fire.
* **Q3 `entry_point_zero`:** skip it for .NET programs (`is_dotnet`), like DLLs. 49 files would leave
  MEDIUM (some may stay MEDIUM for other reasons).
* **Q4 `timestamp_future`:** for .NET files with `PDBCHECKSUM` and no `REPRO`, say "may be a hash" instead
  of a medium note; needs a check of how deterministic .NET builds mark this.
* **Q5 overlay entropy (G19):** measure entropy on the extra data without the signature; decide severity
  on that.
* **Q6 `any.impact.ransom_note`, `any.net.tor`, `win.evasion.packed` on .NET:** look at the rule wording
  after Q1 to Q3 (whole words; ignore `.onion` inside the RFC 7686 sentence; packed rule on .NET is part
  of G8).

## 6d-2 Part A: what was applied (owner decision 2026-12-11, built 2026-12-11 and 12)

Owner's words: "apply" Q1, Q2, the same onion-address fix for `any.net.tor`, Q3 and Q5; hold Q4; leave
`ransom_note` on Steam and `win.evasion.packed` on .NET. Prefer stronger rule logic over allow-lists, so no
file, name or hash list was added anywhere. Rule pack **0.3.0** (frozen 0.2.0 in `lab/rule_packs_0.2.0`).
Commits on branch `hardening`: `0ae8c78` (tests first), `5639063` (fullword), `36b89b1` (window search),
`1267268` (Q1), `dfbe7d4` (Q2), `f08b65d` (tor), `65246c6` (Q3), `5786883` (Q5).

| Item | What changed | Safeguard / cost |
|---|---|---|
| Engine: `fullword` | Text option: the match must not touch an ASCII letter or digit (`_ . / -` space are boundaries), also for UTF-16 | Fast find plus a neighbour check; identical to the equivalent regex (tests) |
| Engine: `required` + regex `wide` | A regex whose every match contains a plain text is run only in a window around each hit of that text, in ASCII and UTF-16 | Refused at load time unless provably safe (top-level text, known longest match up to 4096 bytes, no look-ahead) |
| Q1 `any.impact.cryptominer` | Pool address alone, or 2 of (`xmrig` whole word, `--donate-level`, `cryptonight` whole word) | New medium rule `any.impact.cryptominer_mention`. **Cost:** a dropper that only names XMRig is MEDIUM, not HIGH |
| Q2 `win.impact.ransomware_pattern` | The Tor clue is a real onion address (16 or 56 characters), ASCII and UTF-16 | **Cost:** "decrypt" plus a bare ".onion" without an address, bitcoin or the note sentence no longer counts |
| `any.net.tor` | Same onion-address pattern, now also UTF-16, searched once for both rules | Addresses glued to a longer run of letters (Go string tables) no longer count |
| Q3 `entry_point_zero` | Not noted on a .NET EXE whose CLR header is **valid** (size 72, runtime 2.x, metadata in the file starting with `BSJB`) | Fake or damaged CLR directory keeps the note; unread header keeps the note |
| Q5 `overlay` (G19) | Signature left out of the overlay size and entropy only if the certificate table is a **valid signature structure** | Fake or oversized tables, and bytes after the table, are counted and noted; signature above 1 MiB gets a low `certificate_large` note |

**Evidence that nothing else moved:**

* The golden test (`tests/test_g6d2_engine.py`) runs the frozen packs 0.1.0 and 0.2.0 on fixed data. The match
  results, written before the engine change, are identical afterwards.
* The detection guard has 29 samples, and the only level changes are the 7 the owner approved.
* All 255 tests pass.
* PE oracle: 142 of 144 fields, unchanged.

**Speed (`lab/pattern_timing.py`, `igdrcl64.dll`, 21 MB, read-only):**

* The 0.2.0 `any.net.tor` regex was the slowest of 70 patterns, at 0.756 s. The next slowest took 0.029 s.
* The new onion-address pattern (ASCII and UTF-16) takes 0.021 to 0.026 s with the window search, rank 5 of 70.
* The same pattern takes 2.8 s as a plain regex.

**Safeguard data:** both checks were first tried as drafts on every file of both scans, read-only.

* **Q5 signature check:** all 14,270 real signatures pass. Their padding is always 0 to 7 zero bytes, and the
  signature table is always at the end of the file.
* **Q3 CLR check:** all 8,632 real .NET headers pass.

### Q4 held: what the three files really contain

The debug directories were checked with pefile 2024.8.26, read-only. The three files are `Microsoft.MashupEngine.dll`,
`Microsoft.MashupEngine.Library45.dll` and `Microsoft.ProgramSynthesis.dll` in the Power Query folder:

| File | COFF date | Debug entries | REPRO (type 16) |
|---|---|---|---|
| `Microsoft.MashupEngine.dll` (`f728e39b8d55b3c0...`) | 2077-04-30 | CODEVIEW (RSDS, portable PDB version 0x0100/0x504D), PDBCHECKSUM (type 19, SHA256) | no |
| `Microsoft.MashupEngine.Library45.dll` (`33f80cfcc913a7a4...`) | 2076-02-27 | the same two | no |
| `Microsoft.ProgramSynthesis.dll` (`5eaa08e281a04b37...`) | 2060-09-14 | the same two | no |

All three have a valid CLR header (runtime 2.5). Their PDB paths contain `ILRepack`, which means they were
merged by a tool after compiling. (pefile 2024.8.26 has no attribute for the CLR header, so it cannot be used
to check the CLR part.)

The source is the .NET specification, `docs/design/specs/PE-COFF.md` in the dotnet/runtime repository, read
2026-12-11:

* **Deterministic files:** the COFF date "is derived from a hash of the file content".
* **The sign of a deterministic file:** "Presence of this entry indicates that the containing PE/COFF file is
  deterministic" (the type 16 REPRO entry).
* **PDBCHECKSUM:** it only "Stores crypto hash of the content of the symbol file", and says nothing about
  determinism.
* **Files without REPRO:** the spec says nothing about their COFF date.

**Conclusion: not verified.** The three files have no REPRO entry. That the dates are hashes, and that
ILRepack dropped the REPRO entry, is a plausible guess, not a fact. `timestamp_future` stays a medium note
on them. To check further later: rebuild a small deterministic .NET program, merge it with ILRepack, and see
whether REPRO survives.

### Known false alarms kept on purpose (owner decision)

* **`any.impact.ransom_note` on 3 Steam service files:** `SteamService.dll`, `steamservice.exe` and
  `SteamServiceTmp.exe` contain "Bitcoin", "decrypt" and "PRIVATE KEY" as library text. Tightening the rule
  would also miss real notes without the sentence "your files have been encrypted". Revisit with real
  samples (G7).
* **`win.evasion.packed` on .NET:** 15 files in Program Files and 1 in System32
  (`fhuxpresentation.Resources.dll`). .NET programs have almost no imports and can keep compressed data
  in the code section. Packed .NET malware is common, and this rule is a P5 "hiding" sign, so it stays
  until .NET is really read (Stage 1b, G8). The two non-.NET hits are true signs: `HWiNFO32.dll` has
  sections `aaaa`/`bbbb`, 9 imports and code entropy 8.00; `miguiresource.dll` is in System32.

### Expected effect (to be measured in Part B)

The simulation before Part A, on the saved results, predicted these changes:

* **Program Files:** HIGH 2 to 0, MEDIUM 344 to 285.
* **System32:** HIGH 2 to 2, MEDIUM 409 to 403.

Three things differ from that simulation:

* Q4 is held, so the 3 Power Query files are expected to stay MEDIUM.
* `certificate_large` adds a low note to the few valid signatures above 1 MiB.
* A file whose signature table is not valid would now get an overlay note. The survey found none.

Part B re-scans both sets and compares with the simulation (next section).

## 6d-2 Part B: re-scan of both sets (2026-12-12)

**Setup.** Same script, folders, limits and safeguards as before: read-only, normal user, 6 workers, links not
followed, `D:\ForensicsRE` skipped. The two scans ran one after the other in the background.

* **Code:** rule pack **0.3.0** plus the parser of 6d-2 Part A, the G17 fix and the G21 change below.
  * The System32 base scan (0.2.0, 2026-12-11) ran **before** the G17 fix, so its comparison also shows G17
    effects.
  * The Program Files base scan ran after G17.
* **Commands:**
  * `py -3.14 lab\falsealarm_scan.py scan --workers 6 --out lab\out\falsealarm-windows-0.3.0.jsonl`:
    00:36 to 00:50, 14.8 min (0.2.0: 12.4 min).
  * The Program Files command as in "Setup" with `--out lab\out\falsealarm-programfiles-0.3.0.jsonl`:
    00:50 to 01:05, 14.7 min (0.2.0: 13.9 min).
  * The slower System32 run was not investigated. It may come from the G17 and Q5 checks or from other
    load on the PC.
* **Comparison:** `lab\falsealarm_compare.py --splits 0.2.0-0.3.0 --watch ...` (two new lab options: the
  0.2.0 to 0.3.0 split table, and a full file list for chosen rules; the "why" column now also shows new
  structure notes and notes whose severity changed). Output: `lab/out/compare-windows-0.2.0-0.3.0.md` and
  `lab/out/compare-programfiles-0.2.0-0.3.0.md` (git-ignored).
* **Same files:** every analyzed file had the same SHA-256 in both scans (9,468 and 11,768). No file changed
  between the scans, so every difference below comes from the code, or from the PC's load where noted.

**G21, applied first (owner decision 2026-12-12).** `tiny_import_table` is now skipped only when the CLR
header is **valid** (the same test Q3 uses). A fake or damaged CLR directory, or a CLR header that was not
read, keeps the note and adds a warning saying why.

* **Tests:** new class `DotNetTinyImportTableTests` in `tests/test_g6d2_structure.py`, and two guard
  samples (`native_tiny_imports`, `native_fake_clr_tiny_imports`). Three of the new tests (the fake CLR,
  damaged CLR headers, and a CLR step that ends in an error) failed on the old code, as did the new guard
  sample's level and structure checks. All pass now.
* **Not changed:** the capability feature `is_dotnet`. No rule uses it, and it was not part of the decision.
* **Effect on real files: none.** The files with `tiny_import_table` are the same before and after in
  both sets (System32 34; Program Files 0). The only System32 difference is `MRT.exe`: its false note from the
  0.2.0 scan disappeared because of the G17 fix, not G21.

### Attention levels, measured and simulated

| Set | Level | 0.2.0 scan | Simulation (Part A) | 0.3.0 scan (measured) |
|---|---|---|---|---|
| System32 | HIGH | 2 | 2 | **2** |
| System32 | MEDIUM | 409 | 403 | **404** |
| System32 | LOW | 1,299 | - | **1,302** |
| System32 | NONE FOUND | 7,758 | - | **7,760** |
| Program Files | HIGH | 2 | 0 | **0** |
| Program Files | MEDIUM | 344 | 285 | **288** |
| Program Files | LOW | 1,219 | - | **1,227** |
| Program Files | NONE FOUND | 10,203 | - | **10,253** |

**Differences from the simulation, all explained:**

* **Program Files MEDIUM 288, not 285:** the 3 Power Query files (Q4 held, still `timestamp_future`). This
  was announced in Part A. 285 + 3 = 288.
* **System32 MEDIUM 404, not 403:** `OneDriveSetup.exe` (85.6 MiB) went LOW to MEDIUM. Its rule matching is
  cut short by the 64 MiB size cap in both scans, and how far it gets before the 10 s limit depends on the
  PC's load. This time `win.persist.run_key` (medium) was reached. This is not a rule change; the same effect
  was seen in the G17 re-run (G16, G9).
* **Not in the simulation: 4 System32 files NONE FOUND to LOW** through the new low note `certificate_large`
  (`clangFEWrapper.dll`, `igmlsblob64xeh.dll`, `opencl-clang232.dll`, `opencl-clang264.dll`; Intel graphics
  driver files with signatures above 1 MiB). 9 System32 files have the note in total (Intel graphics DLLs
  and `MRT.exe`), and 0 Program Files files.
* **The 7 OneDrive MinGW DLLs (G19):** the `overlay` note went medium to low on all 7. 6 of them left MEDIUM
  (`zlib1.dll`, `libbz2-1.dll`, `libffi-8.dll`, `libgcc_s_seh-1.dll`, `liblzma-5.dll`, `libpcre2-8-0.dll`).
  `libiconv-2.dll` stays MEDIUM because of a separate `high_entropy_section` (medium) note, which was not
  reviewed.

### Files that changed level, and why (files identical in both scans)

| Set | Change | Files | Why |
|---|---|---|---|
| System32 | MEDIUM to NONE FOUND | 6 | Q3: `entry_point_zero` gone (valid .NET), for example `tzsync.exe`, `AppVStreamingUX.exe` |
| System32 | NONE FOUND to LOW | 4 | `certificate_large` (see above) |
| System32 | LOW to MEDIUM | 1 | `OneDriveSetup.exe`, load-dependent rule matching (see above) |
| Program Files | HIGH to NONE FOUND | 2 | Q1: `Microsoft.Fabric.DatahubEmbed.Resources.dll` (`xMRIg` in base64); Q2: `SenseNAS.exe` (no real onion address) |
| Program Files | MEDIUM to NONE FOUND | 48 | Q3: `entry_point_zero` gone (valid .NET, x64 and ARM64) |
| Program Files | MEDIUM to LOW | 8 | Q5: 6 OneDrive DLLs (`overlay` medium to low); tor fix: `tailscale-ipn.exe`; Q3: `SvcUtil.exe` (it keeps low notes) |

* System32: 11 of 9,468 files changed level. Program Files: 58 of 11,768.
* No file went to a level that was not explained. No rule fired on a new file except as listed here.
* **`entry_point_zero` is now on 0 files in both sets.** Before: 6 in System32 and 49 in Program Files, all
  valid .NET.
* `tailscale.exe` lost `any.net.tor` but stays MEDIUM through `win.exec.powershell` (medium, not reviewed).

### Rules that now fire on no file

* **System32:** none. (`any.impact.cryptominer`, `any.net.tor` and `win.impact.ransomware_pattern` fired on 0
  files there before too.)
* **Program Files:** `any.impact.cryptominer` (1 file before), `any.net.tor` (2), `win.impact.ransomware_pattern`
  (1). These are exactly the false alarms Q1, Q2 and the tor fix were made for.

### Watched rules

| Rule | System32 before / after | Program Files before / after |
|---|---|---|
| `any.impact.cryptominer` (high) | 0 / 0 | 1 / **0** (`Microsoft.Fabric.DatahubEmbed.Resources.dll`) |
| `any.impact.cryptominer_mention` (new, medium) | - / **0** | - / **0** |
| `any.net.tor` (onion address) | 0 / 0 | 2 / **0** (`tailscale.exe`, `tailscale-ipn.exe`) |
| `win.impact.ransomware_pattern` (onion address branch) | 0 / 0 | 1 / **0** (`SenseNAS.exe`) |
| `any.impact.ransom_note` (kept on purpose) | 0 / 0 | 3 / 3 (the Steam service files, unchanged) |

Tailscale and SenseNAS: **zero** onion-address hits, as intended.

### Every HIGH file now

* **System32 (2):** `C:\Windows\System32\Taskmgr.exe` and `C:\Windows\SysWOW64\Taskmgr.exe`. Reason: "a
  combination strong enough on its own was found (`win.credentials.lsass_dump`)". This is a true ability, the
  same as after 0.2.0.
* **Program Files (0).**

### Time limit (G16) and size cap (G9)

* **Rule matching stopped by the 10 s time limit: 0 files in both sets.**
  * The one System32 file from the 0.2.0 scan, `igdkmdn64.sys` (60.3 MiB), now finishes: 28.5 s for all
    steps together, with 6 files at once.
  * The one Program Files file, `Microsoft.Mashup.Client.Excel.Themes.dll` (53.7 MiB), also finishes: 14.7 s.
* **Cut short by the 64 MiB size cap (G9), not by time:** 8 System32 files and 13 Program Files files, the
  same files as before.
* **Parser time-outs (G18):** the scan records do not store the parser's unfinished steps, so they cannot be
  counted directly.
  * **What is visible:** 4 Intel graphics DLLs in System32 (`igc64.dll`, `igxess.dll`, `opencl-clang232.dll`,
    `opencl-clang264.dll`, 68 to 144 MiB, 34 to 43 s) had 177 to 256 imports in the 0.2.0 scan and an empty
    import list now.
  * **Why:** with 6 files at once, the section step ran past the parser's 10 s limit. Since G17 the imports
    are then "not evaluated" (honest), so the two import-based info rules on `opencl-clang232/264.dll`
    (`win.crypto.api`, `win.discovery.files`) are gone. No level went down because of it.
  * In Program Files, no import list appeared or disappeared.

### Detection guard (31 samples)

`py -3.14 tests\test_detection_guard.py --table` (copy in `lab/out/guard-table-6d2-partB.txt`):

| Sample | Level | Status |
|---|---|---|
| ransomware_pattern, delete_backups_only, cryptominer, reverse_shell_elf, bind_shell_elf | HIGH | unchanged |
| injection_packed, injection_wx_section, lsass_dump_import, lsass_dump_comsvcs_cmd | HIGH | unchanged |
| ransomware_onion_v3, ransomware_onion_wide | HIGH | unchanged |
| injection_alone, lsass_names_mention, log_wipe_timed_out | MEDIUM | approved change (6c, G17) |
| xmrig_name_only | MEDIUM | approved change (Q1) |
| fake_cert_payload, oversized_cert_payload | MEDIUM | approved change (Q5 safeguard) |
| native_fake_clr_tiny_imports | MEDIUM | **approved change (G21, 2026-12-12)** |
| keylogger, persistence_download, native_entry_zero, native_fake_clr_entry_zero, signed_payload_after, native_tiny_imports | MEDIUM | unchanged |
| signed_plain_overlay | LOW | approved change (Q5 / G19) |
| base64_sxmrigg, ransomware_sensenas_like, dotnet_entry_zero | NONE FOUND | approved change (Q1, Q2, Q3) |
| clean_pe, clean_elf, clean_elf_timed_out | NONE FOUND | unchanged |

Every sample is at its required level. The only level changes are the approved ones: 7 in 6d-2 Part A and 1
for G21, plus the earlier 6c and G17 changes.

## Limits of this measurement

* One PC, one day, whatever the owner has installed. A different PC will give different numbers.
* **Presumed harmless, not verified**: no signature check (G3), no hash lookup.
* `C:\Program Files\WindowsApps` (Store apps) and the Defender `Classification\Configuration` folder
  could not be listed without administrator rights, so their files were not seen. 17 Office files are
  links and were skipped (links are never followed). 5 files over 256 MiB were not analyzed.
* `.pyd` files (Python extension DLLs) were not included; only `.exe`, `.dll`, `.sys`.
* 1,266 of the 11,768 analyzed files are copies of others (same SHA-256), for example the same Edge
  files in four folders; counts are per path, so a duplicated hit counts several times.
* No field-by-field comparison with pefile was done on these files in 6d-1 (see G15): this run shows that the
  parser **reads** 11,767 varied third-party programs without a crash (one 0-byte placeholder,
  `eqnedt32.exe`, is "not a program"), not that every field is right. **Done in 6d-2 Part B** on 24 of them
  (`docs/ORACLE_CHECKS.md`, section "G15").
* Hits were reviewed one by one only for HIGH and for the medium/high rules listed above.

---

## Measured tables (generated by `lab/falsealarm_sets.py`)

### Files

| | System32 (base) | Program Files (new) |
|---|---|---|
| Candidate files | 9469 | 11790 |
| Could not be opened | 0 | 0 |
| Too large (over 256 MiB) | 1 | 5 |
| Crashed (should be 0) | 0 | 0 |
| Skipped links | 0 | 17 |
| **Analyzed** | **9468** | **11768** |
| of these: unique contents (SHA-256) | 9072 | 10502 |
| of these: not parsed as a program | 19 | 1 |
| of these: rule matching cut short | 9 | 14 |
| Folders that could not be listed | 28 | 2 |
| Scan time (6 workers) | 12.4 min | 13.9 min |

File types (new set): pe 11767, file 1.

### Attention levels

| Attention | Base files | Base % | New files | New % |
|---|---|---|---|---|
| HIGH | 2 | 0.0% | 2 | 0.0% |
| MEDIUM | 409 | 4.3% | 344 | 2.9% |
| LOW | 1299 | 13.7% | 1219 | 10.4% |
| NONE FOUND | 7758 | 81.9% | 10203 | 86.7% |

Attention in the new set, per top folder:

| Folder | Analyzed | HIGH | MEDIUM | LOW | NONE FOUND |
|---|---|---|---|---|---|
| `C:\Program Files` | 6311 | 2 (0.0%) | 199 (3.2%) | 599 (9.5%) | 5511 (87.3%) |
| `C:\Program Files (x86)` | 5386 | 0 (0.0%) | 143 (2.7%) | 588 (10.9%) | 4655 (86.4%) |
| `C:\Users\labuser\AppData\Local\Python\pythoncore-3.14-64` | 71 | 0 (0.0%) | 2 (2.8%) | 32 (45.1%) | 37 (52.1%) |

### Rules

Sorted by files hit in the new set. Percent of analyzed files.

| Rule | Severity | Base files | Base % | New files | New % |
|---|---|---|---|---|---|
| `any.indicators.network` | info | 4162 | 44.0% | 10904 | 92.7% |
| `win.discovery.files` | info | 1365 | 14.4% | 1050 | 8.9% |
| `any.obfuscation.base64` | low | 275 | 2.9% | 471 | 4.0% |
| `win.net.sockets` | info | 720 | 7.6% | 311 | 2.6% |
| `win.crypto.api` | info | 642 | 6.8% | 270 | 2.3% |
| `win.net.http` | info | 328 | 3.5% | 189 | 1.6% |
| `win.discovery.processes` | info | 131 | 1.4% | 170 | 1.4% |
| `win.collect.screen` | low | 122 | 1.3% | 138 | 1.2% |
| `win.persist.run_key` | medium | 96 | 1.0% | 95 | 0.8% |
| `win.collect.clipboard` | info | 54 | 0.6% | 91 | 0.8% |
| `win.collect.keylogger` | medium | 87 | 0.9% | 86 | 0.7% |
| `win.persist.service_api` | low | 64 | 0.7% | 78 | 0.7% |
| `win.exec.powershell_mention` | info | 42 | 0.4% | 61 | 0.5% |
| `win.anti.debug` | low | 574 | 6.1% | 53 | 0.5% |
| `any.embedded.windows_program` | medium | 9 | 0.1% | 34 | 0.3% |
| `win.privilege.debug` | low | 68 | 0.7% | 33 | 0.3% |
| `win.inject.remote_thread` | high | 14 | 0.1% | 22 | 0.2% |
| `win.evasion.packed` | medium | 2 | 0.0% | 16 | 0.1% |
| `win.evasion.disable_defender` | medium | 9 | 0.1% | 13 | 0.1% |
| `win.exec.powershell` | medium | 6 | 0.1% | 13 | 0.1% |
| `win.exec.cmd` | medium | 7 | 0.1% | 11 | 0.1% |
| `win.net.download` | medium | 14 | 0.1% | 9 | 0.1% |
| `win.anti.vm` | medium | 0 | 0.0% | 8 | 0.1% |
| `win.inject.apc` | high | 6 | 0.1% | 6 | 0.1% |
| `win.persist.scheduled_task` | medium | 5 | 0.1% | 4 | 0.0% |
| `any.impact.ransom_note` | medium | 0 | 0.0% | 3 | 0.0% |
| `win.credentials.dump_names_mention` | medium | 2 | 0.0% | 3 | 0.0% |
| `any.net.tor` | medium | 0 | 0.0% | 2 | 0.0% |
| `any.impact.cryptominer` | high | 0 | 0.0% | 1 | 0.0% |
| `win.impact.ransomware_pattern` | high | 0 | 0.0% | 1 | 0.0% |
| `win.evasion.dynamic_api` | low | 0 | 0.0% | 1 | 0.0% |
| `win.credentials.lsass_dump` | high | 2 | 0.0% | 0 | 0.0% |
| `win.inject.hollowing` | high | 2 | 0.0% | 0 | 0.0% |
| `win.evasion.clear_event_logs_api` | medium | 4 | 0.0% | 0 | 0.0% |
| `win.persist.service` | medium | 3 | 0.0% | 0 | 0.0% |

Rules that fire in neither set: `any.impact.delete_backups`, `any.net.sockets`, `elf.anti.debug`, `elf.credentials.shadow`, `elf.evasion.clear_history`, `elf.evasion.packed`, `elf.exec.bind_shell`, `elf.exec.reverse_shell`, `elf.net.download_exec`, `elf.persist.cron`, `elf.persist.ld_preload`, `elf.persist.ssh_keys`, `elf.persist.systemd`, `win.evasion.clear_event_logs`, `win.evasion.self_delete`, `win.privilege.uac_bypass`.

#### Medium, high or critical rules above 2% of the new set

None.


### Structure notes (counted once per file)

| Note | Severity | Base files | Base % | New files | New % |
|---|---|---|---|---|---|
| `odd_section_name` | low | 224 | 2.4% | 521 | 4.4% |
| `raw_size_zero` | low, medium | 239 | 2.5% | 196 | 1.7% |
| `high_entropy_section` | low, medium | 140 | 1.5% | 97 | 0.8% |
| `overlay` | low, medium | 5 | 0.1% | 59 | 0.5% |
| `entry_point_zero` | medium | 6 | 0.1% | 49 | 0.4% |
| `timestamp_zero` | low | 0 | 0.0% | 30 | 0.3% |
| `timestamp_future` | medium | 1 | 0.0% | 3 | 0.0% |
| `writable_executable_section` | medium | 86 | 0.9% | 1 | 0.0% |
| `entry_outside_sections` | medium | 1 | 0.0% | 0 | 0.0% |
| `tiny_import_table` | medium | 35 | 0.4% | 0 | 0.0% |

### Every HIGH file in the new set (2)

#### `C:\Program Files\Microsoft Office\root\Office16\ADDINS\Microsoft Power Query for Excel Integrated\bin\Microsoft.Fabric.DatahubEmbed.Resources.dll`

* 26.45 MiB, SHA-256 `aae58e16f158ee3fcd7ebd825743516c1cf87e3765cb08f15e03576b07d77638`, pe, DLL, 32-bit
* Reason: a combination strong enough on its own was found (any.impact.cryptominer)
* `any.impact.cryptominer` (high): contains "xMRIg" at offset 0x7273c1 (1 time)

#### `C:\Program Files\Windows Defender Advanced Threat Protection\SenseNAS.exe`

* 7.28 MiB, SHA-256 `10f4d1ee171cdb03283d8f24ea3180cc052cbce3b42d63168e8d240be0828379`, pe, 64-bit
* Reason: a combination strong enough on its own was found (win.impact.ransomware_pattern)
* `win.impact.ransomware_pattern` (high): imports cryptencrypt; imports findfirstfileexw, findfirstfilew; imports findnextfilew; contains "DECRYPT" at offset 0x54f40e (31 times); contains ".onion" at offset 0x550a58 (3 times)

### Not analyzed: over 256 MiB (5)

* `C:\Program Files\Google\Chrome\Application\158.0.8127.108\chrome.dll`
* `C:\Program Files (x86)\Microsoft\Edge\Application\158.0.4370.61\msedge.dll`
* `C:\Program Files (x86)\Microsoft\EdgeCore\158.0.4370.61\msedge.dll`
* `C:\Program Files (x86)\Microsoft\EdgeCore\Optimized\msedge.dll`
* `C:\Program Files (x86)\Microsoft\EdgeWebView\Application\158.0.4370.61\msedge.dll`

### Rule matching cut short (14: 13 over 64 MiB, 1 by the time limit)

* `C:\Program Files (x86)\Microsoft\Edge\Application\158.0.4370.61\msedge_renderer.dll` (232.1 MiB, 36.986 s)
* `C:\Program Files (x86)\Microsoft\EdgeCore\158.0.4370.61\msedge_renderer.dll` (232.1 MiB, 36.156 s)
* `C:\Program Files (x86)\Microsoft\EdgeCore\Optimized\msedge_renderer.dll` (232.1 MiB, 35.067 s)
* `C:\Program Files (x86)\Microsoft\EdgeWebView\Application\158.0.4370.61\msedge_renderer.dll` (232.1 MiB, 33.838 s)
* `C:\Program Files\Microsoft OneDrive\26.213.1101.0009\OneDriveSetup.exe` (142.7 MiB, 35.016 s)
* `C:\Program Files (x86)\Microsoft\EdgeUpdate\Download\{C50565E9-CCCF-44B4-BA15-5AC5C6569197}\157.0.4341.42\CopilotUndockedHost_X64_157.0.4341.42.exe` (117.9 MiB, 31.13 s)
* `C:\Program Files\Microsoft Office\root\Office16\ADDINS\Microsoft Power Query for Excel Integrated\bin\Microsoft.Mashup.Client.UI.dll` (101.7 MiB, 24.7 s)
* `C:\Users\labuser\AppData\Local\Python\pythoncore-3.14-64\Lib\site-packages\playwright\driver\node.exe` (89.2 MiB, 16.953 s)
* `C:\Program Files\Microsoft Office\root\vfs\ProgramFilesCommonX64\Microsoft Shared\Office16\DataModelv16\msmdlocal_xl.dll` (81.7 MiB, 20.244 s)
* `C:\Program Files\Microsoft Office\root\vfs\ProgramFilesX64\Microsoft Analysis Services\AS OLEDB\140\msmdlocal.dll` (80.9 MiB, 20.761 s)
* `C:\Program Files\Microsoft Office\root\vfs\ProgramFilesCommonX64\Microsoft Shared\Office16\MSORES.DLL` (79.4 MiB, 23.56 s)
* `C:\Program Files\Microsoft Office\root\vfs\ProgramFilesCommonX86\Microsoft Shared\Office16\MSORES.DLL` (79.4 MiB, 23.159 s)
* `C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE` (77.8 MiB, 20.217 s)
* `C:\Program Files\Microsoft Office\root\Office16\ADDINS\Microsoft Power Query for Excel Integrated\bin\Microsoft.Mashup.Client.Excel.Themes.dll` (53.7 MiB, 19.11 s)

### Folders that could not be listed

* `C:\Program Files\Windows Defender Advanced Threat Protection\Classification\Configuration`
* `C:\Program Files\WindowsApps`
