# ForensicsRE: Project Handoff

Handoff version 3, December 14, 2026 (section 14 updated 2026-12-25). Full session history: `docs/HISTORY.md`.
Status: see section 14 (Current state). Known limits: `docs/GAPS.md`.

---

## 0. How to use this file

- **Claude Code:** save this file as `CLAUDE.md` in the project root (for example `D:\ForensicsRE\CLAUDE.md`). Claude Code loads it automatically.
- **Claude chat (any account):** paste the whole file as your first message, then say: "Read section 14 and continue from there."
- **Keep it alive:** at the end of every stage, update section 14 (Current state) and anything that changed, and add the full session record to `docs/HISTORY.md` (never to this file). This file is the project's memory; keep it under about 50,000 characters (a soft target set by the owner on 2026-12-14; the real warning is at 150,000). Do not shorten useful lines only to fit.

If anything in this file conflicts with what the owner says in the current conversation, the owner wins. Tell them about the conflict.

---

## 1. Who you are working with, and how

The owner is a BS Cybersecurity student working **alone** on this project. Their preferences:

- **Explain the reasoning**, not only the commands.
- **Exact copy-paste command blocks** (PowerShell on Windows, bash on Linux), with a **check after every step** and the **expected output**.
- **Plain-English analogies** next to technical terms. Short sentences, simple words. If the owner says they do not understand, simplify and shrink the answer. Do not pile on complexity.
- **Be honest.** Never say something works unless it was run. Always state limits.
- **Stay in the current phase.** If the owner is planning, answer with planning. Do not write code until asked.
- **Say no kindly** to anything unsafe, illegal or unrealistic, and offer the safe version instead (see section 10).
- When the owner is short on time, give steps first and explanations after.

---

## 2. What ForensicsRE is

One tool for **digital forensics and reverse engineering**. It can boot from its own live USB, protect and copy evidence, analyze disks, pictures, programs, network recordings and memory, run suspicious files in an isolated VM, check indicators against threat intelligence sources, and explain what it finds through a built-in chat helper. It is written by the owner, runs on its own, and grows through numbered packs.

One sentence: *a forensic lab in a suitcase that guides you, grows over time, and never pretends to know more than it does.*

Goals: a working tool, a live demo, a presentation, and a growing roadmap. It is a student project aiming to cover the main features of tools such as Autopsy and FTK, and then go further. "Complete" parity is a long-term goal reached in levels.

---

## 3. Locked decisions

| Topic | Decision |
|---|---|
| Name | ForensicsRE |
| Team | The owner alone |
| Language | Python 3.12 or newer for the core (raised from 3.11 on 2026-12-13d: on Windows, 3.11 has no `os.path.isjunction`; `run.py` refuses older versions there). Browser page for the interface later. C only where needed (speed, capture driver) |
| "Our own tool" | Product code is ours. Python standard library plus a few general, non-forensic libraries (web server, image decoding, charts, PDF). No forensic or reverse engineering libraries in the product. **One exception (owner, 2026-12-20):** `vuln login` and `vuln run --ssh` start the SSH program of this computer; the tool says so on the screen, in the finding and in the custody log |
| Other tools | Allowed in the lab as answer keys ("oracles") to check our results. Allowed only through named **slots** and **connectors** (section 8) when the user chooses them |
| Structure | A **Core** that always works, plus **add-ons** the user chooses |
| Growth | Numbered **packs** (version maps, formats, rules, guides, models). No silent self-changes |
| Learning | Controlled and offline. Models are trained between cases, tested, released as numbered packs |
| Platforms | Windows and Linux (Debian and Ubuntu family) now. Other OSes later |
| Hypervisor | VMware. All risky work in isolated VMs |
| Interface | Local web page with a chat helper. Command line first |
| AI | Optional. The tool works fully without AI. A chat AI such as LM Studio can be connected |
| Deferred | Strong encryption work (the owner will return to it later), macOS, advanced items listed as Level 3 |

---

## 4. Ground rules (never break these)

1. **Evidence is never changed.** Work on copies. Open evidence read-only. Log every step.
2. **Honest results.** Every finding shows evidence, confidence and what was **not checked**. Never claim proof where only indicators exist.
3. **Repeatable.** Every report and custody entry records the tool version and every pack version used.
4. **No silent changes.** The tool improves only through numbered, tested packs.
5. **Authorization first.** Nothing runs on evidence until the examiner confirms authorization. It is logged.
6. **"Not found" never means "safe".** This applies to malware scans, threat intelligence lookups, picture checks and the sandbox.
7. **Fail safely.** A parser that meets damaged or unknown data says "could not parse" and moves on. It never guesses, crashes or hangs.
8. **Add-ons are optional.** The core works alone.

---

## 5. Platforms and cross-platform rules

Targets now: **Windows 10 and 11**, **Debian and Ubuntu** (and other Linux if easy). Later: other OSes.

Design rules so one codebase runs everywhere:

- Use `pathlib`, UTF-8 text, and `newline="\n"` when writing logs. No hard-coded path separators.
- **No OS-specific code in the core.** Put it in `forensicsre/platform/` as adapters behind one interface, with `windows.py` and `linux.py`:
  - list disks, open a raw device read-only
  - read-only guard (Linux: `blockdev` and udev; Windows: disk policy and registry write-protect, and WinFE as a documented alternative)
  - process memory capture
  - hypervisor control (VMware `vmrun` works on both)
- Check for administrator or root rights and give a clear message when they are missing.
- Handle Windows long paths and case-insensitive file names.
- Test on **Windows 11** and a **Debian or Ubuntu VM**. Every stage's done-check runs on both.
- Windows distribution later: a packaged build. Linux: the live ISO and a plain folder.

### Windows quirks (owner's PC)

- **Python:** use `py -3.14`, never `python`. Plain `python` opens the Microsoft Store, and `py` alone starts Python 3.9. Example: `py -3.14 -m unittest discover -s tests`.
- **Git commit messages in Windows PowerShell 5.1:** do not use `git commit -m` for long or multi-line messages (5.1 can split or mangle the quoted text). Write the message to a temporary file and use `git commit -F <file>`, then delete the file.
- **Commit message files must be UTF-8 without a BOM.** PowerShell 5.1 `Out-File -Encoding utf8` (and `Set-Content -Encoding utf8`) writes a BOM, and Git then puts an invisible character at the start of the subject line. Write the file with Python (`encoding="utf-8"`) or an editor that saves without a BOM, and check with `git cat-file commit HEAD`.

---

## 6. Repository layout (Stages 0 and 1, built)

```
ForensicsRE/
  run.py                      entry point
  CLAUDE.md                   this file (optional location)
  README.md, QUICKSTART.md    start here; docs/USER_GUIDE.md: every command and page
  LICENSE, NOTICE             Apache-2.0; parts from others: docs/THIRD_PARTY.md
  CONTRIBUTING.md, SECURITY.md
  forensicsre/
    __init__.py               version (1.2.0 since 2026-12-25)
    cli.py                    commands
    core/
      hashing.py              SHA-256 and MD5, read-only streaming
      custody.py              tamper-evident chain of custody log
      findings.py             findings notebook
      evidence.py             evidence register and re-verification
      case.py                 case manager and authorization
      packs.py                pack manager
      addons.py               add-on and slot loader, load_entry() for add-on code
      coverage.py             Coverage Board
      codes.py                visible codes for report and terminal text, applied exactly once (3e3, moved 3f0)
      locking.py              lock between programs (fcntl.flock / msvcrt.locking) for custody appends (3f3)
      terminal.py             safe terminal output: every CLI print goes through say()/warn() (3f0)
      copier.py               run.py copy: copy, second read, compare (G72)
      search.py, patterns.py  run.py search: texts, own pattern matcher, hash lists (G73)
      timeline.py             run.py timeline: times from the work files in one sorted list (demo item 4)
    engines/                  Stage 1, standard library only
      binary/entropy.py       Shannon entropy
      binary/strings.py       ASCII and UTF-16LE strings, classifier, indicators
      binary/pe.py            PE parser (pefile-checked, see docs/ORACLE_CHECKS.md)
      binary/resources.py     PE resources: hashed, typed by content, saved on request (G14)
      binary/hidden.py        hidden text: base64 and one-byte XOR decoded (G5)
      binary/hidden_more.py    longer XOR keys, rolling XOR, ADD/ROL, RC4 with a key nearby, text built on the stack (G5)
      binary/lookups.py        functions looked up while running: GetProcAddress, dlsym, names hidden as numbers (G66); callmap.py: import slots and stubs
      binary/functions.py      function starts and known C library functions in stripped static programs (G23; data/libc_patterns.json)
      binary/ziplist.py       ZIP table of contents, nothing extracted (G8, G63)
      binary/authenticode.py  embedded signature: does the file match its signed hash (G3)
      binary/certchain.py     certificates inside the signature, chain checked as far as the file goes (no trust store, no revocation; G3)
      binary/upx.py           UPX header read, packing signs grouped into one finding (G4)
      binary/obfuscation.py   signs of obfuscation, each with its own confidence (G65)
      binary/upx_unpack.py    UPX-packed PE and ELF unpacked in memory, own code; checksums must fit (G4)
      binary/dotnet.py        .NET metadata and IL reader for the Code Viewer (G55)
      binary/elf.py           ELF parser (readelf-checked, see docs/ORACLE_CHECKS.md)
      image/                  Stage 2: own picture readers (JPEG, PNG, GIF, BMP, WebP, TIFF/EXIF, XMP), type by content, checks.py (picture indicators)
      binary/capabilities.py  facts for rules, runs capability rule packs
      binary/summary.py       rule-based plain-language summary
      rules/engine.py         own rule engine (docs/RULE_FORMAT.md)
      disk/                   Stage 4: reader (read only), mbr, gpt, partitions, fat, ntfs, ext4, checks; ewf.py, ewf_checks.py (E01), places.py (which file is this byte in)
      net/                    own pcap and pcapng reader: capture, decode, flows, apps (G74)
      windows/                regf.py (registry hive reader), usb.py (USB storage history; G56), evtx.py (event logs, "log cleared"; G57), xpress.py + prefetch.py (.pf) and lnk.py (shortcuts; G62); traces.py, meaning.py, recycle.py, cover.py (G56, G57, G75); jumplist.py, shimcache.py, amcache.py, shellitem.py, shellbags.py, hivelog.py, report.py
      web/chromium.py         History file of Chrome and Edge, read in memory (G59)
      scan/nmap.py            Nmap XML with the vulners script, for the Vulnerability Check (G58)
      carve/carver.py         Stage 4: carving JPEG, PNG, GIF, PDF, ZIP (opt-in, `--carve`)
    report/                   Stage 3
      model.py                report data (3b): read only, problems become warnings
      honesty.py              honesty checks (3c): a report that breaks the rules is refused
      document.py             report text as honesty-checked segments (3d)
      html.py                 self-contained HTML report, everything escaped (3d)
      pdf.py                  own small PDF writer, Latin text, [U+XXXX] placeholders (3e)
      save.py                 run.py report: numbered folder, safe write, report_created entry (3f)
      csv_export.py           run.py finding export: findings as CSV, formulas shown as text (G61)
      share.py                run.py report --share: local paths left out, rule R10 helpers (3f2)
    helper/                   Stage 3 chat helper, no AI
      guides.py               guide loader and checks, trigger matching (3g)
      rules.py                rule table: guides and add-on suggests_for to suggestions (3h)
      chat.py                 run.py ask: intents, answers with finding ids, ask_answered custody entry (3h)
      ai.py                   run.py ask --ai: optional local AI wording, off by default, validated, facts unchanged (3j)
      ai_chat.py              run.py ask --ai-chat: one question to a local model (127.0.0.1 only), checked, question stored in custody (G60)
    web/                      Stage 3 local web page
      v2/                     GUI v2: run.py serve --gui, address /v2/: workbench, wizard, jobs, assistant (docs/GUI2_WALKTHROUGH.md, G70)
      server.py               run.py serve: 127.0.0.1 only, random key in the address, read-only pages, chat form (3i)
      codes.py                thin re-export of core/codes.py (3f0)
    data/core_components.json status of core parts; data/api_names.json names of Windows functions (lab/make_api_names.py)
  addons/<id>/addon.json      27 add-on manifests (disk added in Stage 4, threat_intelligence as Planned on 2026-12-17)
  addons/programs_malware/analyze.py   add-on code (status partial)
  addons/pictures/analyze.py           add-on code (status partial, Stage 2b)
  plugins/memory_capture/     slot (open)
  connectors/cloud/           slot (reserved)
  workers/                    slot (reserved)
  validators/                 slot (reserved)
  packs/{version,format,rule,guide}_packs, packs/models/
  packs/rule_packs/capabilities-core/  109 capability rules (v0.8.0; frozen v0.1.0 to v0.7.0 in lab/rule_packs_*)
  packs/format_packs/ordinal-names/  names of functions imported by number (G2)
  lab/                        lab-only oracle scripts (never part of the product)
  liveusb/                    live ISO build (build.sh, udev read-only rule, early write guard, boot tests)
  docs/                       FINDINGS, ADDON, PACK, GUIDE and RULE formats,
                              ORACLE_CHECKS.md, COVERAGE_BOARD.md, GAPS.md (Gap Register), REPORT_FORMAT.md,
                              oracle/
  tests/                      test_stage0.py, test_stage1_*.py, test_g*.py, detection guard, builders.py, test_stage3*.py, cases.py (test count: section 14)
  cases/                      created at runtime, git-ignored
  .venv-lab/                  lab oracles such as pefile, git-ignored
```

Current commands: `init`, `cases`, `evidence add|list|verify`, `finding add|list|show|export [--share]`, `custody show|verify`, `analyze --case ID --evidence E001 [--addon ID] [--carve] [--extract-resources] [--extract-unpacked] [--max-read-mib N] [--max-seconds S] [--ntfs-records N]`, `timeline --case ID [--local-offset +HH:MM]`, `copy --case ID --source FILE --dest NEW-FILE`, `search --case ID [--text T] [--pattern P] [--hash-list FILE]`, `collect --case ID`, `score --case ID --evidence E001 --truth FILE [--compare NAME=FILE]`, `report --case ID [--format html|pdf|both] [--no-recheck] [--share]`, `ask --case ID [--ai | --ai-chat] "question"`, `serve --case ID [--port N]`, `board [--markdown FILE]`, `addons`, `packs list|install`. Later runs added more (for example `vuln ...` and `serve --gui`); `py -3.14 run.py --help` lists every command.

**Python on the owner's Windows PC:** plain `python` opens the Microsoft Store and `py` starts Python 3.9. Use `py -3.14` for every command (for example `py -3.14 run.py board`).

**Git:** Stage 1 was built on branch `stage1` (tag `stage1-done`), the hardening work (Stage 1.5) on `hardening` (tag `stage1.5-done`); `main` holds the Stage 1.5 result. Stage 3 is built on branch `stage3`.

**Branch names (note of 2026-12-14b):** branch `stage5` does **not** hold plan Stage 5. Plan Stage 5 (section 12) is Windows Activity, Anti-Cover-up Checks, the Live Response Collector and the memory capture slot. Branch `stage5` holds Stage 4 follow-up work: the disk wording fixes, the Stage 3 review and the planned ext4 and carving work. To avoid this confusion, future branches are named by topic, not by stage number (for example `fs-ext4`, `carving`, `live-response`).

**Custody log:** `cases/<ID>/custody.jsonl`. Each entry has seq, time, actor, action, detail, tool and version, pack versions, `prev_hash` and `entry_hash` (SHA-256 of the canonical entry). `verify` detects edits, deletions and reordering. It is tamper-evident, not tamper-proof.

**Finding:** id, title, detail, severity (info, low, medium, high, critical), source, created, evidence_id, location, event_time, confidence (low, medium, high), tags, not_checked.

**Pack:** `pack.json` with id, type (version, format, rule, guide, model), name, version, description. Only newer versions install over older ones.

**Add-on:** `addon.json` with id, name, description, level (1, 2, 3, 1-2), status (complete, partial, planned, reserved, open), stage, version, suggests_for, and optionally entry (code file) and note.

**Rule:** JSON rule files inside rule packs, format `forensicsre-rules/1` (see `docs/RULE_FORMAT.md`). Every capability rule has a known-positive example in `tests/test_stage1_capabilities.py`; a rule without one fails the tests.

Read `docs/` for the full shared formats. Every module must return findings in the findings format.

---

## 7. Core and add-ons

### Core (always included)

| Part | Status |
|---|---|
| Case manager (authorization, case folders) | Partial, built |
| Evidence protection (read-only guard) | Partial, built for the live USB (Stage 8, G50) |
| Evidence copier (disk imaging) | Partial, built (`run.py copy`; image files only so far, G72) |
| Fingerprints (hashing) | Complete |
| Chain of custody log | Complete |
| Evidence identifier (file type, hex reader) | Partial: kind of file recognised by content (pictures since Stage 2a; disk images, programs, documents and archives later); hex reader: not found in records |
| File and disk explorer (deleted files, carving) | Partial, built (Stage 4: `disk` add-on; limits G39 to G41, G47, G48) |
| Timeline and search | Partial, built (Stage 4: `run.py timeline`, G52; `run.py search`, G73) |
| Findings notebook | Partial, built |
| Report maker | Partial, built (Stage 3: HTML, own PDF, honesty checks, `--share`, saved reports on the local web page) |
| Chat helper (guides, add-on suggestions) | Partial, built (Stage 3: `run.py ask`, local web page `run.py serve`, optional AI wording `--ai`, off by default) |
| Pack manager | Partial, built |
| Coverage Board | Partial, built |
| Live USB builder | Partial, built (Stage 8, G50) |

### Add-ons (user chooses). Level 1 first, then 2, then 3.

| Add-on | Level | Notes |
|---|---|---|
| Programs and Malware | 1-2 | PE and ELF analysis, strings, rules, capabilities. **Stage 1: done, Partial (confirmed on Windows and Ubuntu; limits in docs/GAPS.md)** |
| Pictures | 1-2 | Metadata, edit checks, AI and deepfake likelihood estimate, deleted picture carving. **Stage 2 (session d): Partial, 0.1.0: structure and metadata, indicators, AI-image estimate from metadata; no pixel checks or carving yet (docs/PICTURES_FORMAT.md, G38)** |
| Windows Activity | 1-2 | Registry, event logs, Prefetch, shortcuts, USB history. **Partial (0.9.1):** registry (SYSTEM, SOFTWARE, NTUSER.DAT), event logs, Prefetch, shortcuts, Recycle Bin, jump lists, ShimCache, AmCache, shellbags, registry log files; limits G56, G57, G62 |
| Web Activity | 1-2 | Browser history, downloads, cookies. **Partial (0.1.0):** Chrome and Edge history; limit G59 |
| Threat Intelligence (new) | 2 | Section 9.1 |
| Safe Run Box | 2 | Section 9.5 |
| Anti-Cover-up Checks | 2 | Changed dates, cleared logs, hidden data. **Partial (0.1.0)**, G75 |
| Network | 2 | Recorded traffic. **Partial (0.1.0):** pcap, pcapng; G74 |
| Email | 2 | EML, MBOX, PST |
| Memory | 2 | Analysis of RAM copies, limited to tested builds |
| Live Response Collector | 2 | Volatile data, process memory capture, memory capture slot. **Partial (0.1.0):** lists only, no memory; G76 |
| Ransomware Investigator | 2 | Joins disk, memory and network clues |
| Vulnerability Check | 2 | Lab target scan results with CVE, severity and fixes (for the owner's course) |
| Report Styles | 2 | Including the university report format |
| AI Connector | 2 | Optional chat AI such as LM Studio |
| Accuracy Scoring | 2 | Planted versus found scoring for demos |
| Code Viewer | 3 (early adapter version) | Section 9.4 |
| Phone, Apple Disks, Text from Images, Password Helper, Export Formats, Team Cases, Cloud and Online Accounts, Team Processing | 3 | Later |
| Content Review | 3 | **Slot only.** Section 9.9 |

Note: `addons/` has 27 manifests; `threat_intelligence` is on the Board as Planned since 2026-12-17.

---

## 8. Slots and connectors

A **slot** is an empty place where an outside program or authorized resource can be connected. The product never depends on any slot being filled.

| Slot | Folder | Status |
|---|---|---|
| Memory capture | `plugins/memory_capture` | Open (plug-in now, own capture later) |
| Decompiler | `plugins/decompiler` (create at Stage 1b) | Planned |
| Content Review | `addons/content_review` | Reserved, empty |
| Cloud connectors | `connectors/cloud` | Reserved |
| Threat intelligence connectors | `connectors/intel` (create at Stage 3b) | Planned |
| Team workers | `workers` | Reserved |
| Validators | `validators` | Reserved |
| Model packs | `packs/models` | Reserved |

Rules for any plug-in or connector: official, unmodified release; checksum verified; launched as a separate program or called through its official API; name, version and checksum recorded in the custody log; shown clearly in the report. Never copy or reverse engineer closed tools into the product.

Threat intelligence services and plug-ins are **data sources and helpers**, not part of our own engines. State this clearly in the report.

---

## 9. Topic decisions

### 9.1 Threat Intelligence add-on

Purpose: check indicators the tool finds (file hashes, IPs, domains, URLs) against free or open sources, and show **every result**.

Candidate sources (limits and terms change, so check current documentation and terms before building each connector):

| Source | Used for |
|---|---|
| VirusTotal (free public API) | Hash, IP, domain and URL lookups. Free tier is rate-limited and for non-commercial use |
| AbuseIPDB | IP reputation, daily free limit |
| AlienVault OTX | Indicator context and related reports |
| abuse.ch: MalwareBazaar, URLhaus, ThreatFox | Malware hashes, malicious URLs, indicators |
| Hybrid Analysis | Lookups of known reports (free key, vetting required) |
| GreyNoise Community | IP context (internet noise versus targeted) |
| URLScan | URL information (scans can be public by default, so prefer lookups) |
| CIRCL hashlookup | Known-file and known-good hashes |
| MISP | Open-source platform, connect to the user's own instance |

Design:

- **One connector per source** in `connectors/intel/`, all returning the same normalized result: indicator, type, source, queried_at, status (found, not_found, error, rate_limited), summary fields (detections, tags, families, first and last seen), a link, and a reference to the raw response saved in the case folder.
- **Indicators come from findings automatically** (evidence hashes, IPs and domains from network data, URLs and strings from programs). The examiner can also add them by hand.
- **Show each source's result separately.** Never merge into one verdict. Show conflicts. "Not found" is a result, not a clean bill of health.
- **Privacy:** a lookup tells a third party what you are interested in. Case setting `intel_mode`: `off`, `hash_only`, or `all_indicators`. Default `off` per case until the examiner enables it. Log every lookup (source, indicator, time) in the custody log.
- **Never upload files by default.** Uploading a file can make it visible to others. Upload only with explicit per-file confirmation and a clear warning. Lookups by hash are the normal path.
- **Rate limits:** queue requests, back off, cache results with a timestamp so repeated runs are reproducible.
- **API keys:** read from environment variables or a `config/keys.json` file that is git-ignored. Never print keys, never put them in reports, logs or the repository.
- Use only the standard library (`urllib`) for HTTP so no extra dependency is needed.
- Works offline: with no keys or no internet, the add-on says so and everything else still runs.
- Turn important results into findings with confidence and `not_checked` entries.

### 9.2 Pictures: AI, deepfake and edit likelihood estimate

The owner accepts an **estimate, not a guarantee**. No tool can prove a picture is fake.

Evidence families: provenance (signed credentials where present), embedded metadata and generator traces, file structure (hex-level parsing), compression and noise checks (ELA, double compression), frequency artifacts, optional learned detector (later, as a model pack), and human review.

Output:

- An **indicator score from 0 to 100 with a range**, plus the top contributing evidence. Label it **"indicator score, not a probability"**.
- After calibration on labeled public test data (for example public image manipulation and synthetic-image datasets), the tool may add: "in our tests, images with this score were manipulated or synthetic about X% of the time". Publish accuracy, false positives and false negatives per technique.
- Tiers: provenance confirmed, strong indicators, inconclusive, no indicators found (which does not mean authentic).
- Every result lists what could not be checked, and warns that recompression and resizing reduce reliability.
- Deleted pictures: file system recovery plus signature carving, then hash and analyze automatically.

This feature covers **AI-generated, deepfake and edited pictures**. It does **not** classify explicit content or abuse material (section 9.9).

### 9.3 Memory capture and analysis

Owner's requirement: Windows RAM capture must work fully. **Use another tool now, build our own side by side, compare them.**

Capture slot interface: `capture(target, output_dir)` returns dump path, SHA-256, plug-in name, version and checksum, start and end time, warnings. The tool fingerprints the dump, logs it, and records which method was used.

| Method | Status |
|---|---|
| VM memory file (VMware snapshot or suspend memory) | Planned, easy |
| Hibernation, page file, crash dump read from disk | Planned |
| "Hibernate and read" (documented change to the PC) | Planned |
| Process memory capture with the OS's own functions (own code) | Planned, Stage 5 |
| **Third-party capture plug-in** | **Use now.** Windows: WinPmem (open source) as default; user-supplied options such as Belkasoft RAM Capturer, Magnet RAM Capture, DumpIt or FTK Imager. Linux: AVML or LiME. Verify the license of each before bundling |
| Our own capture (Linux module first, Windows driver in lab test mode) | Built side by side, validated against the plug-in |
| Own officially signed Windows driver for any PC | Long-term (needs Microsoft signing) |

Move the **plug-in capture slot to Stage 5** (with Live Response Collector) so it works early. Memory **analysis** stays at Stage 9.

Windows caveats to document and handle: administrator rights needed; Memory Integrity and Secure Boot can block capture drivers; antivirus may flag them; the dump is as large as installed RAM (the owner's laptop has 32 GB), so write to a drive with enough free space, never onto the evidence disk.

Validation: capture the same lab VM with the plug-in and with the hypervisor snapshot. Both must analyze to the same process list and connections. Bytes will differ because memory keeps changing.

Memory analysis levels: (1) search any memory copy for text, addresses and embedded programs; (2) deep analysis (processes, hidden processes, connections, injection) on **tested builds only** using Version Packs; (3) a clear "not supported yet" for anything else.

### 9.4 Decompiling (Code Viewer add-on)

Solution in two tracks.

**Track A: use now (decompiler slot with adapters, early version at Stage 1b).** The tool calls an installed decompiler and shows the result next to its own analysis:

| Program type | Adapter candidates (verify licenses) |
|---|---|
| .NET | ILSpy command line |
| Java | Vineflower or CFR |
| Native (x86 and x86-64) | Ghidra in headless mode (needs Java), RetDec optional |

If no adapter is installed, the tool shows its own disassembly and **behavior summary** instead, and says so.

**Track B: our own engines, staged.** .NET and Java first because they keep much more structure than native code:

1. Container parser (.NET metadata, Java class files) and a disassembler listing
2. Stack-to-expression reconstruction
3. Control-flow structuring (if, loops, switch, try)
4. Names, types, generics, lambdas
5. Android DEX
6. Native: partial x86-64 disassembler, control-flow graph, assembly view
7. Native pseudo-code for simple functions. Show assembly for anything not convertible, and say so

Validate our output by compiling test programs we write ourselves and comparing structure and behavior with the adapters' output.

### 9.5 Safe Run Box

Isolation comes from VMware. The automation, monitoring and reporting are ours. **Never run a sample on the host or on the machine holding evidence.**

Pipeline: extract a copy and hash it, static triage (chooses the right guest), revert a clean snapshot, deliver and run with monitors, observe for a set time, collect logs, network recording and memory, destroy or revert the guest, then score behavior, map to attack techniques, list indicators.

Tiers: 0 static only, 1 emulation, 2 full VM, 3 external sandbox connector. Missing tiers are skipped with a clear message.

Setup wizard: detect the hypervisor, list VMs, assign a role, require a clean snapshot, no bridged network, no shared folders or clipboard, monitors installed, and pass a harmless end-to-end test program. Options: use the user's VM, guided build (Linux freely; Windows from the user's own or Microsoft's evaluation image), or download a prebuilt Linux guest with a verified checksum.

Safety: host-only or no network, simulated internet, canary decoy files, timeouts and kill switch, samples stored defanged, confirmation before every run. Limits: some malware detects sandboxes or waits, so "inconclusive" is valid, and "nothing seen" never means "safe".

### 9.6 Packs and learning

Pack types: Version, Format, Rule, Guide, Model. Growth loop: feed data, test against known answers, fix or extend, publish a numbered pack, the Coverage Board updates. Learning is offline and controlled. Demo idea: feed an unsupported memory dump, the tool says "not supported yet", install the prepared Version Pack, run again, and the board moves from Planned to Partial.

### 9.7 Chat helper

A local web page with a chat window. It works with no AI, using guides and a rule table. First guides: ransomware, anti-forensics, log tampering, image tampering, PE analysis, ELF analysis, malware triage (and threat intelligence results review).

It suggests add-ons at two moments: when evidence is added (based on identified type) and during the investigation (based on findings). Every suggestion shows the add-on, the reason, what it will do, any risk, and the buttons Run it, Install it first, Not now. It never runs anything without the examiner agreeing. An optional AI can improve wording, but the rules decide which add-on is suggested. Every answer is cited to findings, labeled by source and logged.

### 9.8 Live USB and modes

- **Boot mode:** the suspect PC is shut down, booted from our USB (Debian live-build, command line only so nothing auto-mounts), read-only guard on, disk copied and analyzed. Rebooting wipes RAM, so memory traces come from hibernation, page and crash files and VM memory files.
- **Live mode:** the PC stays on. A portable collector gathers volatile data, process memory and, through the slot, RAM.
- BitLocker needs its recovery key. Secure Boot may need to be disabled to boot the USB. Document both.
- Never reset or change a suspect's Windows password. That alters evidence.

### 9.9 Content Review slot and the explicit-image policy

- The slot `addons/content_review` stays **reserved and empty**. The owner will obtain proper permission later.
- We **do not build or train a detector for abuse material**, because training and testing needs illegal material. If an authorized organization supplies approved hash lists or tools, the slot lets them connect, and ForensicsRE adds safe handling around it: import-only hash lists, blurred previews by default, access logging, and a "stop and escalate" guide (stop, preserve untouched, report to the proper authority under local law).
- The picture likelihood estimate (9.2) does not cover this.

### 9.10 Deferred

Strong encryption work, macOS support, cloud collection, team processing and other Level 3 items. They stay on the Coverage Board as Planned or Reserved.

---

## 10. Project boundaries (what not to build or help with)

- A detector or classifier for abuse material, or anything that needs such material to train or test.
- Malware that works. We analyze samples in isolation. We do not write malware.
- Copying or reverse engineering closed tools to put inside ForensicsRE.
- Scanning or touching systems without permission. Never government sites.
- Features that change a suspect system's evidence (such as password resets).
- Claims of proof where only indicators exist.

---

## 11. Lab environment

Host: Intel Core i7-13620H, 10 cores and 16 threads, 32 GB RAM, hardware virtualization enabled, SATA SSD, VMware installed. The D: drive has **66 GB free** (checked 2026-12-19; it was more than 200 GB). Keep at least 10 GB of RAM for the host. Use a host-only network for every lab VM.

| VM | RAM | CPUs | Disk (thin) | Purpose |
|---|---|---|---|---|
| Windows sandbox guest | 4 GB | 2 | 60 GB | Dynamic analysis, clean snapshot |
| Linux sandbox guest | 2 GB | 2 | 20 GB | ELF analysis |
| Windows suspect VM | 4 GB | 2 | 60 GB | Builds scenario evidence |
| Debian or Ubuntu VM | 4 GB | 2 | 40 GB | Cross-OS testing, live USB build |

Normally run two VMs at a time.

**Lab answer keys (oracles), never part of the product:** Sleuth Kit, Autopsy, Volatility 3, Wireshark and tshark, exiftool, YARA, capa, Ghidra, radare2, `readelf` and `objdump`, `strings`, `pefile` (Python), Detect It Easy, PE-bear.

**Test data:** harmless system binaries (`notepad.exe`, `cmd.exe`, `/bin/ls`), programs the owner compiles, crackmes and training binaries, public forensic images and memory dumps (for example NIST CFReDS, Digital Corpora), public network capture exercises, public image tampering and synthetic-image datasets, and the owner's own edited photos with notes of exactly what was changed.

---

## 12. Build stages

| Stage | Build | Done when the owner can show |
|---|---|---|
| 0 | Foundation (built) | Start a case, add evidence, see fingerprint and custody log |
| 1 | Programs and Malware: PE and ELF readers, strings, rule engine, capabilities, summary | Drop in a program, get a plain-language summary |
| 1b | Code Viewer v1: decompiler slot with .NET and Java adapters, assembly fallback | Show readable code for a .NET and a Java sample |
| 2 | Pictures: metadata, hex reader, edit checks, carving, likelihood estimate | Check a photo, recover a deleted one |
| 3 | Report maker, chat page, guides, add-on suggestions | Ask what to do next, get a report |
| 3b | Threat Intelligence add-on and connectors | Look up a hash and an IP, see every source's result |
| 4 | Disk core: imaging, FAT32, NTFS, deleted files, timeline | Reconstruct a disk story |
| 5 | Windows Activity, Anti-Cover-up Checks, Live Response (process capture) and the memory capture slot with plug-ins | Capture RAM of a lab machine and record it in custody |
| 6 | Network | Network side of the ransomware story |
| 7 | Safe Run Box and setup wizard | Run a file safely and see what it does |
| 8 | Linux platform adapter, live USB, read-only guard, auto mode | Boot and examine a disk safely |
| 9 | Memory analysis, own capture started | RAM analysis and own capture compared with the plug-in |
| 10 | The four demo stories, Accuracy Scoring, comparison sheet | Planted versus found results |
| 11+ | Level 3 add-ons, own decompiler engines, model packs | Roadmap on the Coverage Board |

Demo stories: **A** insider and cover-up; **B** ransomware with double extortion (memory, network, disk and safe run of the binary against canary files); **C** tool comparison (our engines versus established tools, scored against planted ground truth); **D** Linux server compromise (ELF backdoor, forensics plus reverse engineering).

---

## 13. Stage 1 specification

Stage 1 is done. Its original specification is kept word for word in `docs/HISTORY.md`.

---

## 14. Current state (update at the end of every stage)

The full record of every session (stages, checkpoints, test runs, oracle numbers, decisions, the old changelog) is in `docs/HISTORY.md`. Add new session records there, not here.

- **Python:** Windows `py -3.14` (plain `python` opens the Microsoft Store, `py` alone is 3.9); Ubuntu `python3`. Tests: `py -3.14 -m unittest discover -s tests`.
- **Release 1.2.0 (2026-12-25, branch `join-06` on `v1.1.0`, tag `v1.2.0`):** `v12-01` to `v12-05` and `records-11`: the classic GUI pre-ticks jump lists and `$I` files; the workbench's Make report saves the PDF too; search filter by term and encoding; one-row recovery is a job; `report.pdf` with page numbers, links and Helvetica; the workbench keeps the chosen row when a job ends and drops late answers. No zip and no ISO of 1.2.0 yet. `docs/HISTORY.md` 2026-12-25d and 2026-12-25e.
- **Release 1.1.0 (2026-12-25, branch `join-05` on `v1.0.1`, tag `v1.1.0`):** `v11-gui-01` to `v11-gui-04`: jump lists and Recycle Bin `$I` files pre-ticked; workbench Tools pages (verify, score, copy, search, CVE match); Recover all with a count and Stop; `report.pdf` is the case report. Zip (no top folder: `run.py` at the top) and live ISO `FRE-7030C44` made from the tag, hashes and tests: `docs/HISTORY.md` 2026-12-25c; all eight QEMU boot tests PASS, never started on a real PC. `docs/HISTORY.md` 2026-12-25 and 2026-12-25b.
- **Release 1.0.1 (2026-12-24, branch `release-02`, tag `v1.0.1`):** clean-up only: contact address, one author, made-up serial numbers, the tag in the live system's `RELEASE`, a list of Debian sources with each ISO (`docs/LIVEUSB_SOURCES.md`). `docs/HISTORY.md` 2026-12-24c.
- **Release 1.0 (2026-12-24, branch `release-01`, tag `v1.0`):** licence Apache-2.0 (`LICENSE`, `NOTICE`, `docs/THIRD_PARTY.md`; no GPL data in the tool: the two lists of weak Debian keys of 2008 are out, the user can make them, `docs/USER_GUIDE.md` section 5); neutral names in all tracked files (examiner "Examiner A", user "labuser", computer "LAB-PC", VM "labhost", stick "LABSTICK"; the real demo evidence still shows the real names); `run.py --version`; new `README.md`, `QUICKSTART.md`, `docs/USER_GUIDE.md`, `CONTRIBUTING.md`, `SECURITY.md`. Results: `docs/HISTORY.md` 2026-12-24b. **New tracked text must not hold the owner's login name or full name** (only `NOTICE` and `README.md`; the contact address stands in `SECURITY.md`).
- **Versions on `main`:** tool 1.2.0, rule pack `capabilities-core` 0.8.0 (109 rules), check pack `network-checks` 0.12.0, format pack `ordinal-names` 0.1.0, guide packs `starter-guides` 0.3.1 (do not change before the demo: its version is in rehearsed answers) and `windows-and-scan-guides` 0.1.4, disk 0.9.0, accuracy_scoring 0.2.1, programs_malware 0.64.0, code_viewer 0.32.0, vulnerability_check 0.44.2, windows_activity 0.9.1, network 0.1.0, anti_cover_up 0.1.0, live_response 0.1.0, web_activity 0.1.0, ai_connector 0.2.0, export_formats 0.1.1.
- **Before the release, `main` = `c1f478a`** (2026-12-23, owner's yes: fast-forward to `join-04`) plus the documents commit of 2026-12-24 (`records-01`). **`join-01` to `join-04` are merged; nothing is unmerged** (2026-12-23: `git branch --no-merged main` lists no branch). **Tests on `c1f478a`: 3,232 run, 0 failed on Windows 11 (10 skipped) and Ubuntu 26.04.1 (7 skipped); 20 of 20 demo runs PASS** (`docs/HISTORY.md` 2026-12-24). It holds the REVA final run, the REVA more run (next line), the Windows traces (`win-02` to `win-07`) and **GUI v2** (`gui2-01` to `gui2-27`): the three-pane workbench at `/v2/` (the classic GUI stays), recovery of deleted files (`run.py recover`, G77), extracting and exporting files, the new case report (G78), evidence types found by content, the timeline for Windows Activity in GUI v2; the service check asks again when a service refuses because of too many connections. `report --share` leaves out every local path the case knows, in full (G35); make shared reports again that `d8a3fb7` made. Before it: `d8a3fb7` (`join-03`), `0efa120` (`join-02`), `c3deb60` (REVA final run), `9a832b0` (merge `aa78c76` of 2026-12-22 and its documents commit), `aa73aa5`. Tag `demo-fallback-c4f5e74` is the older demo version.
- **REVA more run (2026-12-23, `reva-more-01` to `reva-more-11`, tip `cee896b`), in `main` since `c1f478a`:** the last functions of Python's library as source (G69), function names hidden with a table (G66), Android .vdex and .odex (G67), more ARM and MIPS instruction forms (G68), more C library versions (G23), core dumps of MIPS, S390 and PowerPC (G1), old locked .doc and .ppt and DESX (G71), obfuscation signs on MIPS, RISC-V and PowerPC (G65), byte counting in several processes (G9), MongoDB and DHCPv6 relays (G58). Rule pack 0.8.0 and guide packs 0.3.1 and 0.1.4 unchanged.
- **Older tests and demos, on `main` `aa78c76`:** 2,766 run, 0 failed on Windows 11 (10 skipped) and Ubuntu 26.04.1 (4 skipped); from `D:\ForensicsRE`: scenarios 1 to 8, 4b, 7-offline, the full tour (101 steps) and gui-1 to gui-8 PASS (`docs/HISTORY.md` 2026-12-22k).
- **Older tests:** `demo-candidate` 2062 run, 0 failed (Windows and Ubuntu, `b037f37`). `final-candidate` 2331 run, 0 failed on Windows 11 (7 skipped) and Ubuntu 26.04.1 (4 skipped) at `0b8d3f3`; at its tip `e267504` 2 failed on both (`test_demo_run`, after the tour commit `ed820f2`; repaired on `gui-02`). **GUI branches `gui-01` to `gui-07`** (2026-12-21): full-suite counts per GUI step were not written down (only the demo runs, `docs/oracle/gui-runs-2026-12-21.txt`), demo runs gui-1 to gui-7 and gui-7live PASS twice; guard 8 of 8 PASS; every scenario twice: `docs/oracle/demo-runs-2026-12-21.txt`. Debian not tested (G13). **Run 2026-12-21e:** branches `xlm-02`, `vx-12`, `rx-13`, `rx-14`, `docs-fix`, `tour`, stacked on `xlm-01`, in `main` since; each passed both full suites before the next (counts in `docs/HISTORY.md`, 2026-12-21e).
- **Run 2026-12-22f (REVA run 6):** branches `rx-25` to `rx-31`, `vx-18` to `vx-21` and `tour-3`, stacked on `main` `aa73aa5`, in `main` since `aa78c76`; per item: tests first, oracle, both full suites (`docs/HISTORY.md` 2026-12-22f, `docs/RE_PROGRESS.md`, `docs/VA_PROGRESS.md`). Versions at `tour-3`: programs_malware 0.52.0, vulnerability_check 0.42.0, network-checks 0.12.0, code_viewer 0.25.0.
- **Run 2026-12-23 (REVA final run):** branches `reva-final-01` to `reva-final-11`, stacked on `main` `9a832b0`, in `main` since `c3deb60`; each with both full suites and 17 demo runs; numbers in `docs/HISTORY.md` 2026-12-23, `docs/RE_PROGRESS.md`, `docs/VA_PROGRESS.md`; bundles `ForensicsRE-2026-12-23-reva-final-1` to `-4`. G11, G18, G22 closed.
- **Latest bundles (checked by the owner, full values in `docs/HISTORY.md`, 2026-12-23 and 24):** `ForensicsRE-2026-12-23-join-04.bundle` `7de5315b...0dbbf008`, `ForensicsRE-2026-12-23-reva-more-11.bundle` `89a45bbe...2f81c119`, `ForensicsRE-2026-12-23-join-03.bundle` `da65963f...8c71742`, `ForensicsRE-2026-12-23-join-02.bundle` `5f68c717...0d7073e`, main-c3deb60 `d519e45d...3041d76`. Newer, with this commit: `ForensicsRE-2026-12-24-main-final.bundle` (its hash is in the report of the run). Before them: 22k, `D:\Backups\ForensicsRE-2026-12-22k-main-joined.bundle` (its SHA-256 is in the report of the run: a bundle cannot hold its own hash). Before it 22j `926ba566...5287` (checked by the owner); 22d to 22j in full: `docs/HISTORY.md`, 2026-12-22j and k.
- **Older bundles:** 21f, `D:\Backups\ForensicsRE-2026-12-21f-finish.bundle` (end of run 2026-12-21e; hash: by the owner). Before it: 21e, `ForensicsRE-2026-12-21e-pre-finish.bundle` (hash: by the owner); 21c-xlm `d4f59f0d...5569`, 21c-pre-xlm `edc4cce4...7ccfd`, 21a (`final-candidate`) `33ec0b62...3b30`, hashed by the owner on 2026-12-21 (full values in `docs/HISTORY.md`). 20d (`demo-candidate`) confirmed by the owner, `948ed602...285e`; run 5 checkpoints rx-4, rx-8, rx-12, rx-vx4: full hashes in `docs/HISTORY.md`. 20d, `D:\Backups\ForensicsRE-2026-12-20d-demo-candidate.bundle` (hash: by the owner); 20a, 20b and 20c are older states of the same night. Before it, all hashed by the owner: 19g (`531bf8ac...75b4e69`), 19f, 19e, 19d, 19c, 19b, 19a; full values in `docs/HISTORY.md`. Bundle 18s: TO BE FILLED IN by the owner. Demo fallback: tag `demo-fallback-c4f5e74`; older: `D:\Backups\ForensicsRE-2026-12-18f-demo-safe.bundle` (tag `demo-safe-2026-12-18` at `eefc497`), SHA-256 `20c583117caea0c8347aaba6381a8c0044b7ae82c1977ab3ba6974b8c23040a7`.
- **Built (status Partial unless said):**
  - **Forensics (runs 22g to 22i, 2026-12-22, `docs/parallel/`):** E01/SMART images (disk 0.9.0; ewf-tools 4,872 checks, 0 different); `run.py copy` (own image files only, no real disk ever; G72); `run.py search` (37,053 checks, 0 different; G73); network recordings (pcap, pcapng; tshark; G74); more registry and event log traces (`--all-traces`; G56, G57); anti-cover-up checks (G75); `run.py collect`, live list without memory (G76; run it in demos only in the VM); GUI pages for copy, search and network; demo scenario 8 in `docs/DEMO_RUNBOOK_8.md`.
  - **More Windows traces (2026-12-23, branches `win-02` to `win-07`, in `main` since `0efa120`; `docs/HISTORY.md` 2026-12-23, `docs/oracle/`):** (1) jump lists (JLECmd, 863 checks, 0 different); (2) ShimCache, only shown as findings with `--all-traces` (AppCompatCacheParser, 4,691, 0 different); (3) AmCache with paths, SHA-1 and first noted time (RECmd, 3,834, 1 different: fault of the tool); (4) shellbags from UsrClass.dat and NTUSER.DAT, other drives, phones and network in their own finding (hivex and libfwsi, 31,450, 0 different); (5) registry log files .LOG1, .LOG2, .LOG next to the file, put into a copy in memory only (rla, byte for byte equal), and more of UserAssist, RecentDocs, RunMRU, TypedPaths (RECmd, 497, 1 different: a name for a number); (6) all of them in `run.py timeline`, each with its kind of time (512 times, 0 different). None of them proves that a person did something; "first noted" and "last opened" of shellbags are estimates. Limits: G52, G56, G62.
  - **Excel 4 macros (2026-12-21c, branch `xlm-01` on `gui-07`, in `main`):** .xls, .xlsm and (since `xlm-02`) .xlsb macro-sheet formulas as text; nothing calculated; oracle 106/106, .xlsb 19/20 (sheet names by number); limits G71.
  - **GUI (2026-12-21, branches `gui-01` to `gui-07`, in `main`):** `run.py serve --gui`: every built feature as a page, every button runs the same code as run.py; runbook section "The GUI"; screenshots `docs/gui/`; limits G70.
  - Stage 0 foundation: cases, authorization, hashing (Complete), custody log with lock (Complete), evidence register, findings notebook, packs, add-ons, Coverage Board.
  - Stage 1 Programs and Malware: PE and ELF parsers, strings, own rule engine, capabilities, summary (oracles: pefile 142/144, readelf 63/63). Stage 1.5 false-alarm tuning (Windows and Linux scans).
  - **RE (runs 2026-12-19 and 20, row by row in `docs/RE_PROGRESS.md`):** UPX unpacking; obfuscation signs; hidden texts (XOR, RC4, stack, encodings); functions looked up while running and hidden as numbers; C library functions named in stripped static programs (x86, ARM); archives (ZIP, 7z, RAR, CAB, CHM, Inno, MSI ...) looked into; Office macros, PDF, scripts; signatures with time stamp and trust list; files up to 16 GiB; Code Viewer with rebuilt C# and Java source, Android, own x86 disassembler and simple pseudo-C.
  - **VA (same runs, `docs/VA_PROGRESS.md`), `run.py vuln`:** services, safe checks, TLS, SSH lists, web, SNMP, offline CVE list, Ubuntu/Debian/RPM packages, settings (CIS), login check over SSH, import of Nessus and OpenVAS reports. Versions are matched, nothing is attacked; "possible" is not "vulnerable". Not compared with OpenVAS yet (after Monday).
  - Stage 2 Pictures (0.1.0): own JPEG, PNG, GIF, BMP, WebP, TIFF/EXIF, XMP readers; indicators; AI-image estimate from metadata only.
  - Stage 3: HTML and own PDF report with honesty checks, `--share`, chat helper (`ask`), local web page (`serve`), optional local AI wording (`ask --ai`, off by default), one question to a local model (`ask --ai-chat`, command line only, EXPERIMENTAL, G60).
  - Stage 4 (part): disk images (MBR, GPT), FAT12/16/32, NTFS (boot sector, MFT records, default 200, `--ntfs-records`; folder paths from parent references; file content hashed and extracted since 0.6.0, compressed and encrypted not read), ext2/3/4, carving (`--carve`), read/time limit options, encrypted-files check (0.7.0), possible exfiltration traces (0.8.0). `analyze` without `--addon` chooses the add-on by content (pictures, disk images, otherwise programs_malware). Timeline: `run.py timeline` (FAT, NTFS, ext, picture times). Oracles: sfdisk 57/57, FAT 185/185, NTFS 490/490, NTFS paths 108/108 (ntfsls), NTFS content 1,236/1,236 (icat), ext4 21236/21236, timeline 339 equal with fls -m (32 differences explained), encrypted files hand count 6/6.
  - Stage 10 (part): Accuracy Scoring 0.2.1 (`run.py score`, planted files and planted actions); scenario 3: 33 of 36 planted found, the 3 missed (ext4 deleted) are found by neither tool (G51); scenario 1 files 69/69, deleted 10/12, planted actions 11/11; scenario 2 files 64/64, carved archive 1/1, deleted 1/61 (G51), planted actions 3/3 (G54). Demo runbook `docs/DEMO_RUNBOOK.md` (scenarios 1 to 7, 4b, 7-offline, tour; 8 in `docs/DEMO_RUNBOOK_8.md`); `lab/demo_run.py 1|2|3|4|4b|5|6|7|7-offline|8|tour|gui-1 ... gui-8` prints PASS/FAIL; images and files in `lab/demo/` (git-ignored, read-only) and `lab/demo_files/` (own harmless files, in git). Numbers and rehearsals: `docs/HISTORY.md`, `docs/oracle/`.
  - Stage 8 (part): live USB ISO with early write guard. **Newest ISO `eefc497`** (2026-12-18, `lab/out/forensicsre-live-eefc497-20261218-030515.iso`, SHA-256 `5f2bcc7d...c453c323`): all eight QEMU boot tests PASS; not yet on a real PC. **Fallback ISO `ec24cb1`** (SHA-256 `05134aeb...58ae`, `lab/out`): all eight QEMU boot tests PASS and all PASS on a real HP EliteBook 840r G4 (2026-12-17, Secure Boot off; `docs/REAL_BOOT_TEST.md` section 10); not yet repeated on the 820 G3. Older ISOs and boot tests: `docs/HISTORY.md`, `docs/LIVE_USB_REPORT.md`, G50.
- **Not built:** adapters for other decompilers, 3b Threat Intelligence, copying a real disk (the code exists, never tried), rest of Web Activity (built: Chrome and Edge history), process memory and the memory capture slot (done-check of plan Stage 5 not met), Safe Run Box, Memory analysis. Decided limits: MPRESS not unpacked (no legal copy), AutoIt scripts read only from our own test files.
- **Branch rule:** name branches by topic (`fs-ext4`, `live-usb`), not by stage number; branch `stage5` holds Stage 4 follow-up work, not plan Stage 5.
- **Access (owner decision 2026-12-14):** full access on Windows and in the Ubuntu VM (`ssh forensicsre-vm`, passwordless sudo there). Still denied: `git reset`, `rebase`, `push`, `checkout`, `clean`, `stash`, `config`, deleting files (by any means: scripts included, even own temp files; leave them in `lab/out` or another git-ignored folder; owner rule 2026-12-14), pip/winget on Windows, reading `D:\Backups`, `.ssh`, `D:\ClaudeData`, `.claude/**`. **Three rules stay:** never delete evidence files or anything in `D:\Backups`; never rewrite git history; make a git bundle in `D:\Backups` before any risky step, then print its exact file name and a ready `! sha256sum /d/Backups/<name>` line (owner hashes it).
- **Safety reminder:** never run unknown samples on the host. Everything built so far reads files and never runs them.

### Open gaps (summary; details in `docs/GAPS.md`)

78 gaps recorded (G72 to G76 added 2026-12-22, G77 and G78 with GUI v2 on 2026-12-23): 64 open or in progress, 14 closed (G2, G11, G12, G15, G16, G17, G18, G19, G21, G22, G24, G31, G49, G64).

| Area | Open gaps |
|---|---|
| Programs and Malware | G71 Excel 4 macros, G1 other ELF kinds, G3 signatures (revocation by CRL/OCSP built in re-36; open points in G3), G4 packers (UPX and some installers only), G5 hidden strings, G6 false alarms, G7 no real malware tested, G8 other file kinds, G9 large files, G10 rule count, G14 PE resources, G20 .NET checks, G23 programs without imports, G55 .NET listing, G63 archives, G65 obfuscation signs, G66 functions looked up while running, G67 Android, G68 disassembler and pseudo-C |
| Platforms | G13 Debian not tested |
| Report, notebook, chat, web, AI | G25 to G30, G32 to G37, G60 AI chat (checks words, not meaning; one model tried; no web button), G61 CSV export (findings only), G70 GUI (no scripts, jobs in memory, scope per session) |
| Pictures | G38 (no pixel checks, no calibrated score) |
| Disk | G39 partitions and E01, G72 evidence copier (no real disk tried), G73 search (packed content not searched), G40 FAT, G41 NTFS (compressed content not read, first records only), G47 ext (journal not replayed or searched), G48 carving (no fragments), G53 encrypted-files check (extracted files only) |
| Accuracy Scoring, timeline | G51 one image, Sleuth Kit only, deleted FAT/ext files by path only; G52 timeline sources and local times; G54 demo scenarios 1 and 2 (no Windows traces, no network recording; points 2 and 3 closed) |
| Network | G74 recordings (no encrypted content; only our own recordings read) |
| Windows artifacts | G75 anti-cover-up checks, G76 live collector (no memory), G56 registry (hives as their own files, no deleted keys), G57 event logs (more than "log cleared" only with `--all-traces`), G62 Prefetch, shortcuts, jump lists (single files, no Windows 11 file checked) |
| Web Activity | G59 browser history (Chrome and Edge History file only) |
| Vulnerability Check | G58 (CVE ids are a version match, not tested; safe checks only; what each check leaves out stands in the finding) |
| Stage 3 review | G42 custody has no outside anchor, G43 link-check time gap, G44 lock on network drives, G45 finding id pattern, G46 localhost resolved twice |
| Live USB | G50 real hardware: 840r G4 PASS with `ec24cb1` (Secure Boot off); 820 G3 to repeat; Secure Boot on, T8, T9 open |

### Next

- **No merge is waiting.** Run 5 left: real malware (G7) (Excel 4 formulas: built on `xlm-01` and `xlm-02`, 2026-12-21), the rest in the NOT done columns of the progress files. Scenario 7 (safe scan of the owner's Metasploitable VM) works; if the VM does not start: 7-offline (our own nmap file). After Monday (Samba's version from nmap's text: done in vx-04): change `starter-guides` itself, the AI button on the web page (G60), comparison with OpenVAS.
- **Demo (case names end in `-LIVE` since 1.0):** all scenarios run on Windows from `main` in `D:\ForensicsRE`. **The USB stick holds ISO `ec24cb1`; it is used for boot, write guard and menu only.** ISO `eefc497` was never started on a real PC. Fallback: tag `v1.1.0` (bundle v1.1.0), older: tag `v1.0.1` (bundle v1.0.1), older: main before the release `18424ff` (bundle main-final), older: before the REVA more run `d8a3fb7` (bundle join-03), older: before GUI v2 `0efa120` (bundle join-02), older: before the Windows traces `c3deb60` (bundle main-c3deb60), older: `9a832b0` (bundle 22k), `aa73aa5` (bundle 22d), tag `demo-fallback-c4f5e74`.
- **Owner:** run "Real-PC test 2" (`docs/REAL_BOOT_TEST.md` section 10) on the 820 G3 too, and once with Secure Boot on; then T8 and T9; LM Studio model name and a real model try (G37); open decisions in the run logs.
- **Build:** demo build list in `docs/DEMO_PLAN.md`: items 1 to 5 and 7 done 2026-12-14, scenarios 1 and 2 built and scored, runbook and `lab/demo_run.py` ready; 8 (registry, USB part) and 9 (EVTX, "log cleared") done 2026-12-17; item 6 (network) done on `net-01` 2026-12-22; next: section 12 (memory capture slot, Threat Intelligence, Safe Run Box).

---

## 15. Working agreement for every stage

1. Restate the stage goal and its done-check in simple words.
2. Write tests first or alongside.
3. Build in small steps. After each step, give the exact command and the expected output.
4. Check results against oracles on real files.
5. Test on Windows and on Debian or Ubuntu.
6. Update the Coverage Board data, `docs/`, and section 14 of this file.
7. **Every checkpoint ends with a review of `docs/GAPS.md`.** Any new limit found is added to it before the commit. Gaps closed by the checkpoint are marked closed, with the date.
8. Commit with a clear message.
9. Finish with a short summary: what works, what was tested, what was not, and what is next.

Never claim something is tested if it was not run. Report failures plainly and fix them.

---

## 16. Glossary (simple)

- **Evidence image:** an exact copy of a disk or memory, so the original stays untouched.
- **Hash (fingerprint):** a short code that changes completely if even one byte of the file changes.
- **Chain of custody:** the diary of who did what to the evidence, and when.
- **Finding:** one discovery recorded in the standard format.
- **Add-on:** an optional feature the user installs.
- **Pack:** a numbered knowledge update (rules, version maps, formats, guides, models).
- **Slot:** an empty place for a plug-in or connector.
- **Plug-in or connector:** an outside program or service used through a slot.
- **Oracle (answer key):** a trusted tool used only in the lab to check our results.
- **Canary file:** a decoy file placed in a sandbox to see whether malware touches it.
- **Boot mode and live mode:** examining a shut-down PC from our USB, or collecting from a running PC.
- **IOC (indicator):** a hash, IP, domain or URL that points to malicious activity.

---

## 17. What is left (long term)

- Next steps are in section 14 ("Next"); open gaps in `docs/GAPS.md`.
- The owner: free API keys for the threat intelligence sources (kept out of the chat and the repository); the four lab VMs with clean snapshots and a host-only network; the test data listed in section 11.
- Later: strong encryption, macOS, cloud collection, team processing, content review with proper permission, own decompiler, own capture driver, model packs.
