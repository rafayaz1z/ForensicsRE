# win-01: more Windows traces, anti-cover-up checks, live response collector (2026-12-22, on find-01)

Result: **PARTLY**. The three add-ons work and stay Partial. Not built: see "Differences from the plan" and "Not built".

## 1. More Windows traces (`windows_activity` 0.4.0)
| File given as evidence | New |
|---|---|
| SYSTEM | background runs (BAM/DAM: program, user number, time), services and drivers (start type, program, outside the Windows folder or not), computer name, time zone, last shutdown, Prefetch and log settings |
| SOFTWARE | version and installation date, installed programs, user folders, known networks, autostart (Run keys) |
| NTUSER.DAT | programs started (UserAssist: count, last time), recent files, Run box, typed paths, mounted devices, autostart, programs of this user |
| .evtx | meaning of logons, failed logons, account changes, installed services, clock changes of a minute or more, start and stop |
| `$I` file | Recycle Bin: old path, size, time of deletion |

For SYSTEM and .evtx the new findings come only with `analyze --all-traces`. Without it the findings and their numbers stay as they were in 0.3.0, because the runbook names finding numbers. The screen says what else is in the file.
Code: `engines/windows/traces.py`, `meaning.py`, `recycle.py`.

## 2. Anti-cover-up checks (`anti_cover_up` 0.1.0)
One evidence item at a time; every sign is low or medium and names its ordinary causes. It never says why something was done.
- Disk image (raw, E01): NTFS dates that disagree, second streams, content that does not fit the name, data outside the partitions.
- Event log: cleared, missing record numbers, times that go back, clock changes.
- SYSTEM, NTUSER.DAT, Prefetch: settings that keep fewer traces; programs that can remove traces (short list of names).
Code: `engines/windows/cover.py`, `addons/anti_cover_up/analyze.py`.

## 3. Live response collector (`live_response` 0.1.0): `run.py collect --case ID`
Windows and Linux: system facts, processes, connections, services, logon sessions, volumes, network neighbours, autostart. It asks the system itself, starts no other program and sends nothing. It writes `work/live-NNN.json`, one finding, and two custody entries that hold what was touched. It asks for a confirmation first, because running it changes the computer a little.
Code: `platform/live.py`, `live_windows.py`, `live_linux.py`, `addons/live_response/collect.py`.
Tried only on this PC (Windows 11, without administrator rights) and in the Ubuntu VM (user and root). The result files hold personal data; none is in the repository.

## Differences from the plan
- Plan Stage 5 (CLAUDE.md 9.3 and 12) also has process memory capture, the memory capture slot with WinPmem, and the done-check "Capture RAM of a lab machine". The order asks for a collector that only reads and lists, so none of these is built. **The done-check of plan Stage 5 is not met.**
- `--all-traces` is not in the plan or the order; reason above.

## Not built, and why
- Jump lists, ShimCache, AmCache, shell bags: no test file without personal data, and no known tool here to compare with.
- RAM and process memory: see above; RAM also needs an outside driver.

## Oracles
Windows files: SYSTEM, System.evtx and Security.evtx of the owner's test VM, read only.

| Compared | Tool | Checks | Different |
|---|---|---|---|
| SYSTEM file: 19 background runs, 655 services | hivex, w32tm | 674 | 0 |
| Event logs: service installs, start and stop | Get-WinEvent | 46 | 0 |
| Registry of this PC, read live: services, version, time zone, programs, users, last shutdown | CIM, tzutil, Get-Package, reg, w32tm | 840 | 6 |
| NTFS signs on an own image, 120 files | fls, istat, icat with file, dd | 100 | 0 |
| Collector on Windows | CIM, netstat, arp, quser, reg | 1,402 | 9 |
| Collector on Ubuntu, user / root | ps, ss, systemctl, who, findmnt, ip, uptime | 563 / 567 | 0 / 0 |

Counting: a value that differs counts twice (missing in one, extra in the other). The differences:
- 6 (registry): two services whose start type CIM calls "Unknown" while the registry has a value; one user entry whose key ends in `.bak`, which CIM lists without it.
- 9 (collector): three drivers that `sc query` knows and CIM leaves out; three processes whose program file was renamed while they ran (CIM gives the old name, we the present one).
- One of four runs of the collector check showed 10 different rows instead of 9; the tenth row was not saved. Looked at again on branch show-01: see `show-01.md`, "The tenth row".
- The clock events of the logs were under a minute, as Windows' own text says, so the rule was never met by a real event.
Found by the oracles and fixed: `StartOverride` of 52 boot drivers, programs installed for one user, Linux services with groups of their own.
Scripts: `lab/oracle_live.py`, `lab/oracle_traces.py`, `lab/oracle_cover.py`. They print numbers, not names (except differences on our own image and the clock texts).

**Without an oracle:** UserAssist, recent files, Run box, typed paths, mounted devices and `$I` files were checked only with files built by hand; their findings say so. SOFTWARE as a *file* too (its keys were compared live). The default NTUSER.DAT of Windows opens without an error, but holds almost nothing. Logons, failed logons and account changes: hand-built events only. Known networks: Windows shows them to administrators only.

## Does NOT check
- Files inside a disk image are not opened by `windows_activity`; extract them first.
- Registry log files (.LOG1, .LOG2), deleted keys, older copies.
- Change journal, `$LogFile`, shadow copies, steganography, HPA/DCO, tools under another name, FAT and ext dates.
- Whether a sign has a bad or an ordinary cause; who sat at the computer.
- Collector: memory, programs that hide from the system, scheduled tasks, details of other users without administrator rights. Not tried: Windows as administrator, Windows 10, Debian.
- No GUI page for the collector and no GUI box for `--all-traces`; the anti-cover-up checks are in the GUI list.

## Tests
`tests/test_win_traces.py` 17, `tests/test_live.py` 7. Full suites, 0 failed: Windows 11 2,678 run, 10 skipped (591 s, 3 workers, two parts); Ubuntu 26.04.1 2,678 run, 4 skipped (249 s).
The run before had 1 failure on both systems: a chat sentence longer than 140 characters; the sentence was shortened.
Existing tests changed: `test_board_corrections.py` (the word "recent files" is now built, "jump lists" is not), `test_prefetch_lnk.py` (version 0.4.0).
The search oracle of find-01 was run again on this branch, because `places.py` changed: 32,246 checks, 0 different.
