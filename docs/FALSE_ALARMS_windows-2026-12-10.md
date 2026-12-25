# False-alarm measurement, Windows: 2026-12-10

Gap **G6**, checkpoint 6a: **measure only, no rule changed.** Lab script: `lab/falsealarm_scan.py`.

All files here are harmless Windows system files, so every hit below is a false alarm or a true but harmless ability (for example a network library really can make network connections). **This measures noise only. It does not show that the rules catch real malware (that is G7).**

## Setup

* Tool version 0.1.0; packs: capabilities-core 0.1.0, starter-guides 0.1.0
* Folders (with subfolders, links and junctions not followed): `C:\Windows\System32`, `C:\Windows\SysWOW64`
* File kinds: .dll, .exe, .sys
* Same steps and limits as `run.py analyze`: read-only, files over 256 MiB not analyzed, strings and rules read the first 64 MiB, 10 s time limit per step. Run as a normal user (no administrator rights).
* Started 2026-12-10 19:26:10, took 29.5 minutes.

## Files

| | Files |
|---|---|
| Candidate files found | 9469 |
| Could not be opened (no permission or in use) | 0 |
| Too large (over 256 MiB, not analyzed) | 1 |
| Crashed (should be 0) | 0 |
| **Analyzed** | **9468** |
| of these: could not be parsed as a program | 19 |
| of these: rule matching stopped early (size or time limit) | 88 |
| Folders that could not be listed | 28 |

File types among the analyzed files: pe 9455, file 13.

Percentages below are out of the analyzed files.

## Attention level across all analyzed files

| Attention | Files | Percent |
|---|---|---|
| HIGH | 34 | 0.4% |
| MEDIUM | 549 | 5.8% |
| LOW | 1902 | 20.1% |
| NONE FOUND | 6983 | 73.8% |

Attention comes from the highest capability severity and from structure anomalies (see `forensicsre/engines/binary/summary.py`): high or critical rule gives HIGH; a medium rule or a medium/high anomaly gives MEDIUM; a low rule or any other anomaly gives LOW.
Of the 1902 LOW files, 1184 are LOW only because of a structure anomaly (no low-severity rule fired).

## Capability rules

Sorted by severity, then by percent of files hit. Rules that never fired are listed too.

| Rule | Title | Severity | Files hit | Percent | Examples |
|---|---|---|---|---|---|
| `win.inject.remote_thread` | Can inject code into another running program | high | 13 | 0.1% | `C:\Windows\System32\AppVEntSubsystemController.dll`<br>`C:\Windows\System32\Faultrep.dll`<br>`C:\Windows\System32\kernel32.dll` |
| `win.evasion.disable_defender` | Tries to switch off or weaken Microsoft Defender | high | 9 | 0.1% | `C:\Windows\System32\MpSigStub.exe`<br>`C:\Windows\System32\SecurityHealthCore.dll`<br>`C:\Windows\System32\SystemSettingsAdminFlows.exe` |
| `win.inject.apc` | Can inject code by queuing it to another program's thread (APC) | high | 5 | 0.1% | `C:\Windows\System32\kernel32.dll`<br>`C:\Windows\System32\shsvcs.dll`<br>`C:\Windows\SysWOW64\dbgeng.dll` |
| `win.credentials.lsass_dump` | Can copy the memory of LSASS (where Windows keeps log-on secrets) | high | 4 | 0.0% | `C:\Windows\System32\KernelBase.dll`<br>`C:\Windows\System32\Taskmgr.exe`<br>`C:\Windows\SysWOW64\KernelBase.dll` |
| `win.evasion.clear_event_logs` | Can clear Windows event logs | high | 4 | 0.0% | `C:\Windows\System32\els.dll`<br>`C:\Windows\System32\rasmontr.dll`<br>`C:\Windows\SysWOW64\els.dll` |
| `win.inject.hollowing` | Can replace the code of another program while it starts (process hollowing) | high | 2 | 0.0% | `C:\Windows\System32\kernel32.dll`<br>`C:\Windows\SysWOW64\kernel32.dll` |
| `win.privilege.uac_bypass` | Contains a known trick to skip the Windows UAC prompt | high | 2 | 0.0% | `C:\Windows\System32\mmc.exe`<br>`C:\Windows\SysWOW64\mmc.exe` |
| `any.impact.cryptominer` | Contains signs of a cryptocurrency miner | high | 0 | 0.0% |  |
| `any.impact.delete_backups` | Contains commands that delete backups or switch off Windows recovery | high | 0 | 0.0% |  |
| `elf.exec.bind_shell` | Can open a port that hands out a command shell (bind shell) | high | 0 | 0.0% |  |
| `elf.exec.reverse_shell` | Can give a remote computer a command shell (reverse shell) | high | 0 | 0.0% |  |
| `elf.persist.ld_preload` | Mentions /etc/ld.so.preload (can force its code into every program) | high | 0 | 0.0% |  |
| `win.impact.ransomware_pattern` | Has the building blocks of ransomware (encrypt + list files + delete backups or ransom note) | high | 0 | 0.0% |  |
| `win.collect.keylogger` | Can record key presses | medium | 127 | 1.3% | `C:\Windows\System32\certmgr.dll`<br>`C:\Windows\System32\comctl32.dll`<br>`C:\Windows\System32\comdlg32.dll` |
| `win.persist.run_key` | Can start itself automatically at log-on (Run key or Startup folder) | medium | 93 | 1.0% | `C:\Windows\System32\AcLayers.dll`<br>`C:\Windows\System32\ActionQueue.dll`<br>`C:\Windows\System32\advpack.dll` |
| `win.persist.service` | Can create a Windows service | medium | 67 | 0.7% | `C:\Windows\System32\adsnt.dll`<br>`C:\Windows\System32\advapi32.dll`<br>`C:\Windows\System32\AppXDeploymentExtensions.desktop.dll` |
| `win.privilege.debug` | Can give itself the debug privilege (access to other programs' memory) | medium | 67 | 0.7% | `C:\Windows\System32\AppVEntSubsystemController.dll`<br>`C:\Windows\System32\appverif.exe`<br>`C:\Windows\System32\bcdboot.exe` |
| `win.exec.powershell` | Runs PowerShell commands | medium | 45 | 0.5% | `C:\Windows\System32\acmigration.dll`<br>`C:\Windows\System32\AppManagementConfiguration.dll`<br>`C:\Windows\System32\AppResolver.dll` |
| `win.net.download` | Can download files from the internet | medium | 14 | 0.1% | `C:\Windows\System32\bitsadmin.exe`<br>`C:\Windows\System32\browserbroker.dll`<br>`C:\Windows\System32\cmdl32.exe` |
| `win.evasion.packed` | Looks packed or compressed (real code hidden until it runs) | medium | 9 | 0.1% | `C:\Windows\System32\auditpolmsg.dll`<br>`C:\Windows\System32\mcupdate_GenuineIntel.dll`<br>`C:\Windows\System32\miguiresource.dll` |
| `any.embedded.windows_program` | Contains another Windows program inside it | medium | 8 | 0.1% | `C:\Windows\System32\vmfirmware.dll`<br>`C:\Windows\System32\WinUSBCoInstaller2.dll`<br>`C:\Windows\System32\DriverStore\FileRepository\android_general.inf_amd64_ba6d6c70048ad29d\amd64\WinUSBCoInstaller2.dll` |
| `win.exec.cmd` | Runs Windows command-shell (cmd.exe) commands | medium | 7 | 0.1% | `C:\Windows\System32\forfiles.exe`<br>`C:\Windows\System32\nettrace.dll`<br>`C:\Windows\System32\ResetEngine.dll` |
| `win.persist.scheduled_task` | Can create a scheduled task | medium | 5 | 0.1% | `C:\Windows\System32\IsoSessionCli.exe`<br>`C:\Windows\System32\IsoSessionClient.dll`<br>`C:\Windows\System32\IsoSessionServer.dll` |
| `any.impact.ransom_note` | Contains words typical of a ransom note | medium | 0 | 0.0% |  |
| `any.net.tor` | Mentions a Tor hidden-service (.onion) address | medium | 0 | 0.0% |  |
| `elf.credentials.shadow` | Mentions /etc/shadow (where Linux keeps password hashes) | medium | 0 | 0.0% |  |
| `elf.evasion.clear_history` | Can clear or disable shell command history | medium | 0 | 0.0% |  |
| `elf.evasion.packed` | Looks packed or compressed (real code hidden until it runs) | medium | 0 | 0.0% |  |
| `elf.net.download_exec` | Can download a file and make it runnable | medium | 0 | 0.0% |  |
| `elf.persist.cron` | Mentions cron job locations (can schedule itself) | medium | 0 | 0.0% |  |
| `elf.persist.ssh_keys` | Mentions SSH authorized_keys (can add a log-in key) | medium | 0 | 0.0% |  |
| `elf.persist.systemd` | Can install itself as a systemd service | medium | 0 | 0.0% |  |
| `win.anti.vm` | Looks for signs of a virtual machine or sandbox | medium | 0 | 0.0% |  |
| `win.evasion.self_delete` | Can delete itself after running | medium | 0 | 0.0% |  |
| `win.anti.debug` | Checks whether it is being debugged | low | 568 | 6.0% | `C:\Windows\System32\AcLayers.dll`<br>`C:\Windows\System32\ActivationManager.dll`<br>`C:\Windows\System32\advapi32.dll` |
| `any.obfuscation.base64` | Holds many base64-looking text blocks (possibly hidden data) | low | 271 | 2.9% | `C:\Windows\System32\accountaccessor.dll`<br>`C:\Windows\System32\actxprxy.dll`<br>`C:\Windows\System32\apphelp.dll` |
| `win.collect.screen` | Can take screenshots | low | 108 | 1.1% | `C:\Windows\System32\atl.dll`<br>`C:\Windows\System32\atl100.dll`<br>`C:\Windows\System32\atl110.dll` |
| `elf.anti.debug` | Checks whether it is being debugged | low | 0 | 0.0% |  |
| `win.evasion.dynamic_api` | Finds most Windows functions while running (hides its real import list) | low | 0 | 0.0% |  |
| `any.indicators.network` | Contains web addresses or IP addresses | info | 4154 | 43.9% | `C:\Windows\System32\07409496-a423-4a3e-b620-2cfb01a9318d_HyperV-ComputeNetwork.dll`<br>`C:\Windows\System32\0ae3b998-9a38-4b72-a4c4-06849441518d_Servicing-Stack.dll`<br>`C:\Windows\System32\3bc29097-7317-41d3-93b9-38a48f99d48a_mssrch.dll` |
| `win.discovery.files` | Can list files and folders | info | 1301 | 13.7% | `C:\Windows\System32\acmigration.dll`<br>`C:\Windows\System32\AdmTmpl.dll`<br>`C:\Windows\System32\advapi32.dll` |
| `win.crypto.api` | Uses Windows encryption functions | info | 621 | 6.6% | `C:\Windows\System32\aadauthhelper.dll`<br>`C:\Windows\System32\aadcloudap.dll`<br>`C:\Windows\System32\aadtb.dll` |
| `win.net.http` | Can talk to web servers (HTTP) | info | 317 | 3.3% | `C:\Windows\System32\aadauthhelper.dll`<br>`C:\Windows\System32\aadcloudap.dll`<br>`C:\Windows\System32\apds.dll` |
| `win.discovery.processes` | Can list running programs | info | 126 | 1.3% | `C:\Windows\System32\accessibilitycpl.dll`<br>`C:\Windows\System32\AcSpecfc.dll`<br>`C:\Windows\System32\aeinv.dll` |
| `win.collect.clipboard` | Can read the clipboard | info | 50 | 0.5% | `C:\Windows\System32\avicap32.dll`<br>`C:\Windows\System32\azroleui.dll`<br>`C:\Windows\System32\comuid.dll` |
| `any.net.sockets` | Can make network connections | info | 17 | 0.2% | `C:\Windows\System32\CloudRecoveryDownloadTool.dll`<br>`C:\Windows\System32\doclient.dll`<br>`C:\Windows\System32\hpmldm02.dll` |

## Structure anomalies (from the PE parser)

These are not rules, but they also raise the attention level. Counted once per file (a file with three odd sections counts once; the 2026-12-10 first version counted sections).

| Anomaly | Severity | Files hit | Percent | Examples |
|---|---|---|---|---|
| `raw_size_zero` | low, medium | 239 | 2.5% | `C:\Windows\System32\07409496-a423-4a3e-b620-2cfb01a9318d_HyperV-ComputeNetwork.dll`<br>`C:\Windows\System32\0ae3b998-9a38-4b72-a4c4-06849441518d_Servicing-Stack.dll`<br>`C:\Windows\System32\3bc29097-7317-41d3-93b9-38a48f99d48a_mssrch.dll` |
| `high_entropy_section` | low, medium | 139 | 1.5% | `C:\Windows\System32\aitstatic.exe`<br>`C:\Windows\System32\ApproveChildRequest.exe`<br>`C:\Windows\System32\AudioEng.dll` |
| `writable_executable_section` | medium | 86 | 0.9% | `C:\Windows\System32\drivers\amdsbs.sys`<br>`C:\Windows\System32\drivers\bcmfn2.sys`<br>`C:\Windows\System32\drivers\HpSAMD.sys` |
| `tiny_import_table` | medium | 36 | 0.4% | `C:\Windows\System32\hvax64.exe`<br>`C:\Windows\System32\hvix64.exe`<br>`C:\Windows\System32\mcupdate_AuthenticAMD.dll` |
| `overlay` | medium, low | 8 | 0.1% | `C:\Windows\System32\MRT.exe`<br>`C:\Windows\System32\OneDriveSetup.exe`<br>`C:\Windows\System32\DriverStore\FileRepository\iigd_dch.inf_amd64_6dbda5f65ac7a369\opencl-clang232.dll` |
| `entry_point_zero` | medium | 6 | 0.1% | `C:\Windows\System32\tzsync.exe`<br>`C:\Windows\System32\AppV\AppVStreamingUX.exe`<br>`C:\Windows\System32\DriverStore\FileRepository\cui_dch.inf_amd64_9e0fe91378671ddd\GfxDownloadWrapper.exe` |
| `entry_outside_sections` | medium | 4 | 0.0% | `C:\Windows\System32\MRT.exe`<br>`C:\Windows\System32\OneDriveSetup.exe`<br>`C:\Windows\System32\DriverStore\FileRepository\iigd_dch.inf_amd64_6dbda5f65ac7a369\opencl-clang232.dll` |
| `timestamp_future` | medium | 1 | 0.0% | `C:\Windows\System32\MRT.exe` |
| `odd_section_name` | low | 1052 | 11.1% | `C:\Windows\System32\AppVEntVirtualization.dll`<br>`C:\Windows\System32\AppXDeploymentExtensions.desktop.dll`<br>`C:\Windows\System32\audiodg.exe` |

## Could not parse: reasons

| Reason | Files |
|---|---|
| could not parse: not a Windows (PE) or Linux (ELF) program | 13 |
| could not parse: no PE signature at e_lfanew (maybe a plain DOS program) | 6 |

## Not analyzed: too large

* `C:\Windows\System32\Microsoft-Edge-WebView\msedge.dll` (over 256 MiB)

## Rule matching stopped early

88 files: 8 because they are over 64 MiB (only the start is searched), 80 because the 10-second time limit ran out (typical size of these files: 19.8 MiB; 6 files were analyzed at once, which slows each one). Their rule results are partial: some hits may be missing, so the counts above are a lower bound for these files. (Seconds below are for all steps together; each step has its own 10-second limit.)

* `C:\Windows\System32\MRT.exe` (226.7 MiB, 64.976 s)
* `C:\Windows\System32\DriverStore\FileRepository\iigd_dch.inf_amd64_6dbda5f65ac7a369\opencl-clang264.dll` (144.1 MiB, 45.05 s)
* `C:\Windows\System32\DriverStore\FileRepository\iigd_dch.inf_amd64_6dbda5f65ac7a369\opencl-clang232.dll` (117.8 MiB, 43.335 s)
* `C:\Windows\System32\OneDriveSetup.exe` (85.6 MiB, 48.298 s)
* `C:\Windows\System32\DriverStore\FileRepository\iigd_dch.inf_amd64_6dbda5f65ac7a369\igxess.dll` (85.5 MiB, 36.444 s)

## Limits of this measurement

* One Windows 11 PC, one day's system files. Other Windows versions, third-party programs and Linux files (`/usr/bin`, `/usr/lib`) are not measured yet.
* 28 folders could not be listed without administrator rights, so their files were not seen at all.
* A hit is counted per file, not per finding; one file can hit many rules.
* Hits are not reviewed one by one yet. Some may be true, harmless abilities rather than mistakes. Review and tuning are checkpoint 6b.
* Harmless files only. Nothing here says how well the rules find malware (G7).

## Proposals (not applied)

**Update 2026-12-11:** P3 and P4 were applied in 6c Group 1. P2, P5 and P6 (Windows part) were applied in
6c Group 2 as rule pack 0.2.0. See "Applied in checkpoint 6c Group 2" and the re-scan section at the end. The
text below is the proposal as written in 6b.

Checkpoint 6b, written 2026-12-10. **Nothing below has been applied.** No rule, test or product code
was changed. Each proposal waits for the owner's "apply". Facts come from the saved scan results,
from re-reading a few files read-only, from the pefile oracle, and from `lab/falsealarm_simulate.py`.

Correction to the first version of this report: the structure-anomaly table counted every odd
*section*, not every *file*. `odd_section_name` is on **1,052 files (11.1%)**, not 1,704.
`high_entropy_section` is on 139 files, not 142. The attention counts were always correct.
Only the report step of `lab/falsealarm_scan.py` changed (count once per file); the raw scan data
was not re-made and is unchanged.

### How these numbers were made

Every number in this report comes from one of these lab scripts (none is part of the product).
Raw outputs are in `lab/out/`, which git ignores, so keep that folder if the numbers must be checked again.

| Script | Reads | Makes | Used for |
|---|---|---|---|
| `lab/falsealarm_scan.py scan` | the files in `C:\Windows\System32` and `C:\Windows\SysWOW64` (read-only) | `lab/out/falsealarm-windows.jsonl` (run 2026-12-10, 29.5 min, 6 workers) | the raw results; not re-run for 6b |
| `lab/falsealarm_scan.py report` | `lab/out/falsealarm-windows.jsonl` | the tables above "Proposals" | attention, rule and anomaly counts |
| `lab/falsealarm_oddnames.py` | `lab/out/falsealarm-windows.jsonl` and the 1,052 files it names (read-only; each file's SHA-256 must equal the scan's) | `lab/out/oddnames.json` | P3 (odd section names) |
| `lab/falsealarm_simulate.py` | `lab/out/falsealarm-windows.jsonl`, `lab/out/oddnames.json` | printed tables only | P3 and P5 predictions |
| `lab/g16_profile.py` | the rule packs and one file, `igdrcl64.dll` (read-only) | printed timings only | P4 (G16) |
| pefile 2024.8.26 (lab oracle, `.venv-lab`), a one-off check, not a saved script | `C:\Windows\System32\kernel32.dll` | printed import list | P1 check (repeated 2026-12-11: the same 8 imports from the same libraries) |

Re-made on 2026-12-11 after a power cut lost two scratch scripts: `lab/falsealarm_oddnames.py` and
`lab/g16_profile.py` are rebuilt versions. `oddnames.json` came out the same: 1,052 files, 216 names, and the same
names for each file. All 1,052 files still had the SHA-256 recorded by the scan. The only difference is the
order of names that have the same count. The G16 timings came out slightly different; see the note in P4.

### P1. The 34 HIGH files, and kernel32.dll

Every HIGH result comes from exactly one kind of high ability (or several rules of the *same* kind),
and none of these files has a packing or hiding sign of the kinds listed in P5.

| File (System32 and/or SysWOW64) | Copies | High rule(s) | Why it fired |
|---|---|---|---|
| `kernel32.dll` | 2 | `win.inject.remote_thread`, `win.inject.apc`, `win.inject.hollowing` | imports VirtualAllocEx, WriteProcessMemory, CreateRemoteThread(Ex), QueueUserAPC, NtUnmapViewOfSection, (Wow64)SetThreadContext |
| `dbgeng.dll` (SysWOW64 only) | 1 | `win.inject.remote_thread`, `win.inject.apc` | the debugger engine imports the same functions |
| `shsvcs.dll` | 2 | `win.inject.apc` | imports WriteProcessMemory + QueueUserAPC |
| `Faultrep.dll` (error reporting) | 2 | `win.inject.remote_thread` | imports the injection trio |
| `mavinject.exe` (App-V injector) | 2 | `win.inject.remote_thread` | imports the injection trio. **A true hit:** this program injects DLLs for a living and is a known "living off the land" tool (ATT&CK T1218.013) |
| `ttdinject.exe` (Time Travel Debugging) | 2 | `win.inject.remote_thread` | imports the injection trio (debugger) |
| `AppVEntSubsystemController.dll` | 1 | `win.inject.remote_thread` | imports the injection trio |
| `copilotapp.exe`, `mscopilot.exe`, `msedgewebview2.exe` (Edge WebView) | 3 | `win.inject.remote_thread` | imports the injection trio (browser sandbox / crash handler) |
| `KernelBase.dll` | 2 | `win.credentials.lsass_dump` | **strings only**: "lsass", "MiniDumpWriteDump", "comsvcs.dll" |
| `Taskmgr.exe` | 2 | `win.credentials.lsass_dump` | imports MiniDumpWriteDump and mentions "lsass" (Task Manager can save a dump of any process) |
| `els.dll` (Event Viewer), `rasmontr.dll` (netsh RAS) | 4 | `win.evasion.clear_event_logs` | imports ClearEventLogW (admin tools really can clear logs) |
| `MpSigStub.exe`, `SecurityHealthCore.dll` (2), `SystemSettingsAdminFlows.exe`, `wpx.dll`, `wscapi.dll` (2), `wscinterop.dll` (2) | 9 | `win.evasion.disable_defender` | strings "DisableAntiSpyware" / "DisableRealtimeMonitoring": Windows' own security components name their own settings |
| `mmc.exe` | 2 | `win.privilege.uac_bypass` | string "MSCFile\shell\Open\command": mmc's own file association |

**kernel32.dll: the rules fire because kernel32 really imports these functions, not because of its exports.**
kernel32 is a thin layer over KernelBase.dll: its exported `CreateRemoteThread`, `VirtualAllocEx`, and so on
are small wrappers that call the real functions, which kernel32 imports from the API-set libraries
(`api-ms-win-core-processthreads-l1-1-0.dll`, `api-ms-win-core-memory-l1-1-0.dll`, ...) and from `ntdll.dll`.
One export (`CreateRemoteThreadEx`) is a forwarder. Checked two ways:

* our parser: all 8 functions are in kernel32's **import** table, with the importing library named;
* the pefile 2024.8.26 oracle lists the same 8 imports from the same libraries (8 of 8 match).

The feature builder (`build_features` in `forensicsre/engines/binary/capabilities.py`) keeps `import`
(import and delay-import tables) and `export` (export table) apart. **It does not count exports or
forwarders as imports.** No bug here. The hit is factually right: it is the toolbox, not a break-in.
Proposal: no rule change for this. Later (optional), add a "why" note when a file also *exports*
the function it imports ("this file is a wrapper layer for these functions"). Do not let that
note silence the rule: a malicious DLL could cheaply export the same names.

### P2. Top 15 rules at medium or high severity

Ranked by percent of the 9,468 analyzed files.

| # | Rule | Sev. | Files | % | Examples | Why it fires on harmless files | Proposal |
|---|---|---|---|---|---|---|---|
| 1 | `win.collect.keylogger` | medium | 127 | 1.3% | `comctl32.dll`, `Narrator.exe`, `Magnify.exe` | Keyboard hook plus GetKeyState / GetAsyncKeyState: UI controls, input methods (IME) and accessibility tools. GetKeyState is mostly used to check Shift/Ctrl | Drop GetKeyState; the hook branch needs a key-state call *and* a key-to-text call (MapVirtualKey*, ToUnicode*, ToAscii*). Accessibility tools will still hit (true ability) |
| 2 | `win.persist.run_key` | medium | 93 | 1.0% | `Taskmgr.exe`, `SettingsHandlers_Startup.dll`, `advpack.dll` | Programs that manage start-up entries or are installers write Run keys | Keep (true ability, and a key malware sign). Calibration (P5) keeps it from ever raising HIGH alone |
| 3 | `win.persist.service` | medium | 67 | 0.7% | `advapi32.dll`, `defragsvc.dll`, `IntelCpHDCPSvc.exe` | Imports CreateServiceW: service managers, driver co-installers, and advapi32 itself (wrapper) | Import alone → **low**; keep **medium** for the "sc create" command string |
| 4 | `win.privilege.debug` | medium | 67 | 0.7% | `Taskmgr.exe`, `Faultrep.dll`, `bcdboot.exe` | SeDebugPrivilege plus AdjustTokenPrivileges: diagnostic and system tools | Downgrade to **low** (common in admin tools; on its own it shows power, not intent) |
| 5 | `win.exec.powershell` | medium | 45 | 0.5% | `conhost.exe`, `gpscript.exe`, `AppResolver.dll` | The word "powershell" plus CreateProcess (imported by almost every program) | Split: **medium** only with a suspicious option (`-EncodedCommand`, `-ExecutionPolicy Bypass`, `-WindowStyle hidden`, `-nop`, `Invoke-Expression`); otherwise **info** "Mentions PowerShell". Medium would drop to 5 files: `gpscript.exe` (2 copies, runs Group Policy scripts), `AppManagementConfiguration.dll` (2) and `AppManMigrationPlugin.dll`, which really do launch PowerShell hidden with policy bypass |
| 6 | `win.net.download` | medium | 14 | 0.1% | `bitsadmin.exe`, `ieframe.dll`, `cmdl32.exe` | URLDownloadToFileW import, or download command strings: these really download | Keep (true ability) |
| 7 | `win.inject.remote_thread` | high | 13 | 0.1% | `kernel32.dll`, `mavinject.exe`, `dbgeng.dll` | Wrapper layer, debuggers, injector, browser sandbox (see P1) | Keep the condition; calibration (P5) |
| 8 | `win.evasion.packed` | medium | 9 | 0.1% | `auditpolmsg.dll`, `miguiresource.dll`, `mcupdate_GenuineIntel.dll` | High entropy plus few imports: resource-only DLLs (0 imports, compressed pictures in `.rsrc`) and encrypted CPU microcode | Ignore the entropy branch when the only high-entropy section is `.rsrc` and the file has no code imports (needs a new fact `max_code_section_entropy`, sections with the execute flag only). Encrypted microcode stays flagged: it really is hidden content |
| 9 | `win.evasion.disable_defender` | high | 9 | 0.1% | `SecurityHealthCore.dll`, `wscapi.dll`, `MpSigStub.exe` | Defender and Security Center components name their own settings | Strings alone → **medium** "Mentions Defender switch-off settings". Tested idea that does **not** work well: requiring registry-write imports would clear only 2 of the 6 distinct files (`wpx.dll`, `wscinterop.dll`); the others really can change these settings. Main fix: calibration (P5) |
| 10 | `any.embedded.windows_program` | medium | 8 | 0.1% | `WinUSBCoInstaller2.dll`, `vmfirmware.dll`, `LkmdfCoInst.dll` | Driver co-installers and firmware packages carry other programs inside | Keep (true observation; extraction is G14) |
| 11 | `win.exec.cmd` | medium | 7 | 0.1% | `forfiles.exe`, `nettrace.dll`, `ResetEngine.dll` | "cmd /c" plus CreateProcess: these run commands by design | Keep (true ability) |
| 12 | `win.persist.scheduled_task` | medium | 5 | 0.1% | `IsoSessionCli.exe`, `TaskSchdPS.dll` | Task Scheduler helpers | Keep (true ability) |
| 13 | `win.inject.apc` | high | 5 | 0.1% | `kernel32.dll`, `shsvcs.dll`, `dbgeng.dll` | Wrapper layer and debugger | Keep the condition; calibration (P5) |
| 14 | `win.evasion.clear_event_logs` | high | 4 | 0.0% | `els.dll`, `rasmontr.dll` | Event Viewer and netsh helper import ClearEventLogW | Import alone → **medium**; keep **high** for the command strings `wevtutil cl` / `Clear-EventLog` (how attackers usually do it) |
| 15 | `win.credentials.lsass_dump` | high | 4 | 0.0% | `KernelBase.dll`, `Taskmgr.exe` | KernelBase contains all three words (probably a built-in block against this exact trick); Task Manager can dump any process | String-only branch needs the full command pattern: "comsvcs.dll" + "MiniDump" + "rundll32" + "lsass". Keep the import branch (Taskmgr stays: true ability) |

Just outside the top 15: `win.privilege.uac_bypass` (high, 2 files, `mmc.exe`). Proposal: require the
key to appear under the per-user hijack path (`Software\Classes\...`), not on its own.

The effect of P2 changes cannot be simulated exactly from the saved results (the scan kept rule ids and
"why" lines, not full import lists). It will be measured by re-scanning after "apply".

### P3. "Odd section name": the 20 most common names

1,052 files (11.1%) have at least one odd name; there are 216 different odd names (made by
`lab/falsealarm_oddnames.py`; confirmed again on 2026-12-11). **None of the 216 is a
packer name.** This was checked against the parser's packer list and a wider list of about 80 known
packer and protector section names (`PACKER_NAMES` in `lab/falsealarm_simulate.py`). The parser already checks packer names
first, as a separate medium anomaly (`packer_section_name`), so a whitelist of normal names cannot hide one.

| # | Name | Files | Group | Proposal |
|---|---|---|---|---|
| 1 | `GFIDS` | 705 | Microsoft linker: Control Flow Guard table (kernel-mode spelling of `.gfids`) | whitelist |
| 2 | `_RDATA` | 103 | Microsoft compiler: extra read-only data | whitelist |
| 3 | `NONPAGE` | 102 | Windows kernel convention: code that must stay in memory | whitelist |
| 4 | `_wpp_sf` | 45 | Microsoft WPP software tracing (`.wpp_sf` is already known) | whitelist |
| 5 | `PAGEDATA` | 26 | Windows kernel convention: pageable data | whitelist (prefix `PAGE`) |
| 6 | `.guids` | 25 | Vendor (Microsoft), origin not documented by us | vendor list, owner decides |
| 7 | `PAGECONS` | 20 | kernel, pageable constants | prefix `PAGE` |
| 8 | `PAGECMRC` | 17 | kernel, pageable code | prefix `PAGE` |
| 9 | `.nep` | 17 | Vendor (Microsoft), origin not documented by us | vendor list, owner decides |
| 10 | `RT_DATA` | 16 | Vendor (Microsoft audio real-time code) | vendor list |
| 11 | `RT_BSS` | 15 | same | vendor list |
| 12 | `RT_CONST` | 14 | same | vendor list |
| 13 | `malloc_h` | 13 | Vendor (Chromium / Edge memory allocator) | vendor list |
| 14 | `RT_CODE` | 12 | Vendor (Microsoft audio real-time code) | vendor list |
| 15 | `.sdbid` | 12 | Vendor (Microsoft), origin not documented by us | vendor list |
| 16 | `IPPCODE` | 12 | Vendor (Intel Performance Primitives library) | vendor list |
| 17 | `PAGELK` | 12 | kernel, lockable pageable code | prefix `PAGE` |
| 18 | `.no_bbt` | 12 | Microsoft build optimizer (BBT) opt-out | whitelist |
| 19 | `IPPDATA` | 10 | Vendor (Intel IPP) | vendor list |
| 20 | `.tPolicy` | 9 | Vendor (Microsoft isolated processes), origin not documented by us | vendor list |
| (tie) | `ALMOSTRO` | 9 | Windows kernel ("almost read-only" data) | whitelist |
| (tie) | `CPADinfo` | 9 | Vendor (Chromium / Edge) | vendor list |
| (tie) | `?g_Encry` | 9 | **Microsoft Warbird code encryption** | **keep flagged**: this really is hidden code, even though it is Microsoft's |

Proposed whitelist, in two parts (case-insensitive):

* **Normal build and kernel names (recommended):** `gfids`, `_rdata`, `_wpp_sf`, `.no_bbt`, `nonpage`,
  `nonpaged`, `initcons`, `initdata`, `almostro`, plus every name that starts with `PAGE` (the documented kernel
  convention for pageable code; it covers about 100 driver-specific names such as `PAGEcjaw`).
  Risk: someone could name a section `PAGEevil` and avoid the low-severity "odd name" note. The packer check
  runs first, and the other checks (entropy, writable and executable sections, imports) still run.
* **Vendor names (owner decides):** `.guids`, `.nep`, `.sdbid`, `.tpolicy`, `rt_code`, `rt_data`, `rt_bss`,
  `rt_const`, `ippcode`, `ippdata`, `malloc_h`, `cpadinfo`. These are seen only in signed vendor files here;
  we have not checked where each name comes from.
* **Stays flagged:** everything else, including `?g_Encry` (code encryption), `LZMADEC` (a built-in
  decompressor), the one section with an **empty** name, and names such as `awesome`, `PGAE`, `Pad1`.

Predicted effect (simulated): files with an odd name drop from 1,052 to **224** (normal names only), or to
**125** (normal and vendor names).

**Applied 2026-12-11 (6c Group 1): normal names only.** Vendor names stay flagged. Tests:
`tests/test_p3_section_names.py`. The predicted 224 is not yet confirmed by a re-scan.

### P4. G16: why rule matching takes more than 10 seconds on 20 MiB files

Measured on `igdrcl64.dll` (20.2 MiB, Intel graphics driver, same SHA-256 as in the scan), one process,
no other analysis running (`lab/g16_profile.py`, re-measured 2026-12-11):

* The rule packs use **85 different search patterns**. A Windows (PE) file is searched with the **67** of them
  whose rules apply to PE or to any file; the other 18 are for Linux files only. Each one is a separate regular
  expression that scans the whole file once. 62 of them ignore case, and 58 search for two forms
  (plain text **or** UTF-16 "wide" text).
* Text strings are turned into regex byte escapes (`\x53\x65...`). With "ignore case" or an alternation,
  Python's regex engine cannot use its fast literal search, so it tries a match at **every byte position**:
  67 passes × 20 MiB. Analogy: reading a whole book 67 times, letter by letter, once for each word you are
  looking for.
* Result: **about 10 to 13 seconds for rule matching alone** (three runs: 9.7 s, 12.5 s, 12.9 s). That is
  at or over the 10-second limit even without parallel load, and in the scan, which ran 6 files at once,
  it took 16.6 s. The slowest single pattern is the `.onion` regex (1.2 to 1.3 s).

**Note (2026-12-11), corrections to the first version of P4.** The first version said "85 passes", "11.2 s,
over the limit even without parallel load" and ".onion 0.8 s". The re-measurement shows: a PE file is searched
with 67 patterns, not 85. The time varies from run to run (9.7 to 12.9 s), so it is not always over the limit
on its own. The `.onion` pattern took 1.2 to 1.3 s. The cause and the proposed fix do not change.

Proposed fix (inside `forensicsre/engines/rules/engine.py`, behaviour unchanged):

1. When a pattern is plain text (82 of the 85), do not use the regex engine. Make **one** lower-case copy of
   the scanned bytes (`bytes.lower()` changes only A to Z, the same case folding Python's regex uses for bytes),
   then find each form with `bytes.find`, which uses a fast C search. Merge the hits in the same
   order regex `finditer` gives (leftmost first, no overlaps, first form wins at the same start).
2. Keep the regex engine for real regular expressions and hex strings with wildcards.
3. Optional: for a regex with a required piece of plain text (for example `.onion`), check for that text first
   and skip the regex when it is absent.

Prototype result (`lab/g16_profile.py`, lab code, not product code): **2.5 to 2.8 s instead of 9.7 to 12.5 s**
for the 67 PE patterns on the same file (two runs), with **identical offsets and first matches for all 67**.
Checked on all 85 patterns too: 3.1 s instead of 12.9 s, all 85 identical. (The first version said
"2.7 s instead of 11.2 s"; the speed-up of about four times holds.) Extra memory: one copy of up to 64 MiB while matching.
Tests to add on "apply": old and new search give identical offsets and counts on random data with planted
strings (ASCII, wide, mixed case, overlapping and adjacent matches, the 1,000-offset cap), plus a timing test
that a 20 MiB file finishes well under the limit. Limit: measured on one file; the re-scan will show whether
the 80 time-limited files drop to near zero.

**Applied 2026-12-11 (6c Group 1), points 1 and 2; point 3 not built.** Tests: `tests/test_g16_fast_search.py`
(the timing tests compare old and new on the same PC, or use a generous 120 s limit, so a slow PC cannot fail
them). Measured with `lab/g16_profile.py --repeat 2` on the same file: whole rule matching 1.9 s in both runs,
old search 7.0 to 7.2 s in the same runs, 67 of 67 patterns identical. Re-scan not run yet.

### P5. Attention calibration

Rule today (`forensicsre/engines/binary/summary.py`): any one high-severity ability → HIGH.

Proposed rule:

* **HIGH** only if (a) a critical ability, or (b) high abilities of **at least two different kinds**
  (the kind is the second part of the rule id: `inject`, `credentials`, `evasion`, `privilege`, `impact`, ...),
  or (c) a high ability **plus a corroborating sign** of hiding or packing:
  structure anomalies `packer_section_name`, `writable_executable_section`, `entry_outside_sections`,
  `tiny_import_table`, or rules `win.evasion.packed`, `elf.evasion.packed`, `win.anti.vm`,
  `win.evasion.dynamic_api`, `win.evasion.self_delete`, `any.net.tor`.
* One kind of high ability with no corroboration → **MEDIUM**. The summary explains it: "one high-severity
  ability without other warning signs". **The finding itself keeps severity high**; only the overall
  attention level changes.
* MEDIUM, LOW and NONE FOUND are worked out as today.
* Recommended addition: rules that already combine several signs may raise HIGH alone, through a new rule
  field (for example `"alone_is_enough": true`, documented in `docs/RULE_FORMAT.md`):
  `win.impact.ransomware_pattern`, `any.impact.delete_backups`, `elf.exec.reverse_shell`,
  `elf.exec.bind_shell`, `any.impact.cryptominer`. None of these fired on the harmless files, so the
  simulation below is the same with or without it.

Simulated on the saved results (`lab/falsealarm_simulate.py`; its self-check rebuilds today's attention
level for all 9,468 files exactly before applying anything):

| Scenario | HIGH | MEDIUM | LOW | NONE FOUND |
|---|---|---|---|---|
| A today | 34 (0.4%) | 549 (5.8%) | 1,902 (20.1%) | 6,983 (73.8%) |
| B calibration only | **0 (0.0%)** | 583 (6.2%) | 1,902 (20.1%) | 6,983 (73.8%) |
| C odd-name whitelist (normal names) only | 34 (0.4%) | 549 (5.8%) | 1,157 (12.2%) | 7,728 (81.6%) |
| D calibration + whitelist (normal names) | 0 (0.0%) | 583 (6.2%) | 1,157 (12.2%) | 7,728 (81.6%) |
| E calibration + whitelist (normal + vendor names) | 0 (0.0%) | 583 (6.2%) | 1,071 (11.3%) | 7,814 (82.5%) |

The 34 HIGH files all become MEDIUM: each has one kind of high ability and no corroborating sign
(kernel32's three rules are all the "inject" kind).

**Honest warning:** HIGH falling to zero on harmless files is the goal, but this data cannot show the cost.
A real, unpacked malware sample with just one high ability (for example a plain LSASS dumper) would also
become MEDIUM, with its high-severity finding still listed. Whether that is acceptable can only be measured on
real samples in the sandbox VM (G7). The `alone_is_enough` field limits that risk for the clearest combinations.

Existing tests that check attention, and what happens to them:

| Test | Expects | Under the proposal |
|---|---|---|
| `tests/test_stage1_capabilities.py` `EndToEndTests.test_injecting_pe` | HIGH | **Unchanged: still HIGH.** Its sample has `win.inject.remote_thread` *and* `any.impact.delete_backups` (two kinds). Simulated: "today high, proposed high" |
| `tests/test_stage1_analyze.py` `test_pe_end_to_end` | "Attention level: HIGH" | **Unchanged: still HIGH**, same sample. Simulated |
| `tests/test_stage1_capabilities.py` `EndToEndTests.test_clean_pe` | NONE FOUND | Unchanged (no abilities) |
| The 46 per-rule known-positive tests (`EXAMPLES` in `tests/test_stage1_capabilities.py`) | each rule fires | Unchanged: they check that rules fire, not attention. **But** the P2 condition changes (keylogger, powershell, lsass_dump, uac_bypass, packed) need their known-positive examples updated, plus a known-negative example for each change |

No existing test assertion would have to change for P5. New tests to add on "apply": one high ability
alone → MEDIUM; three rules of the same kind (the kernel32 case) → MEDIUM; one high plus
`packer_section_name` → HIGH; two kinds → HIGH; critical → HIGH; an `alone_is_enough` rule → HIGH; and the
summary wording for the MEDIUM case.

### P6. `any.net.sockets`

Windows facts:

* 17 files hit (0.2%). 16 of them only because of `getaddrinfo` + `WSASocketW/A`; one has the classic
  set (WSAStartup, WSASocketW, connect, send, recv).
* **The rule is mostly blind on Windows, not precise.** `curl.exe` and `ftp.exe` really make network connections,
  but the rule did not fire on either. They import most of their ws2_32 functions **by number** (26 and 20
  imports), and our parser cannot name those yet (gap G2). Only a few named ones are visible
  (`getaddrinfo`, `WSAIoctl`, `GetAddrInfoW`, `WSARecv`).

Proposal, Windows part (now): replace the shared rule with `win.net.sockets`, severity info:
`library("ws2_32") or library("wsock32") or 2 of (...the named functions, adding GetAddrInfoW and WSAConnect*...)`.
Importing the Windows sockets library at all is a fair sign of "can use the network". Expected effect:
**more** hits, because it stops missing programs like curl. That is acceptable: these are true abilities at info severity
and do not change the attention level. After G2 (ordinal names), narrow it to "creates a socket
(`socket`/`WSASocket*`) **and** connects or listens (`connect`/`WSAConnect*`, or `bind` + `listen`)".

Linux part: **on hold until we have Linux measurements.** Draft idea only: replace "2 of 10" with
"`socket` **and** (`connect` or (`bind` and `listen`))". Note: imports cannot show whether a socket is
local (for example `/bin/ls` probably talks only to local system services) or reaches the internet.

### Decisions needed from the owner

1. P5 calibration: yes or no, and whether to add `alone_is_enough` with the five rules listed.
2. P3 whitelist: normal names only, or normal + vendor names.
3. P2: which rule changes to apply (each one bumps the `capabilities-core` rule pack version).
4. P4 speed fix: yes or no (no change in results expected, only speed).
5. P6 Windows part now, Linux part later.

After "apply": re-run `lab/falsealarm_scan.py` and compare with this report.

## Applied in checkpoint 6c Group 2: rule pack 0.2.0 (2026-12-11)

Owner decisions on 2026-12-11. Frozen copy of 0.1.0 for comparison: `lab/rule_packs_0.1.0/`. Every changed
rule has a must-fire and a must-not-fire test in `tests/test_g6_rules_0_2_0.py`.

**P5 (attention calibration): applied as proposed**, in `forensicsre/engines/binary/summary.py`.
The `alone_is_enough` field is in the rule format (`docs/RULE_FORMAT.md`) and is set on **six** rules:
the five proposed, plus `win.credentials.lsass_dump` in its tightened form (owner decision). The summary now
says why it chose the level.

**P2, as proposed in the table above:**

| Rule (0.1.0) | 0.2.0 |
|---|---|
| `win.collect.keylogger` | GetKeyState dropped; hook branch needs a key-state call **and** a key-to-text call |
| `win.persist.service` | split: `win.persist.service` (medium) = "sc create" only; `win.persist.service_api` (**low**) = CreateService import |
| `win.privilege.debug` | medium → **low** |
| `win.exec.powershell` | split: `win.exec.powershell` (medium) needs a hiding/bypass option; `win.exec.powershell_mention` (**info**) = the plain mention with a process-starting function |
| `win.evasion.packed` | with no imports at all, the entropy branch needs a high-entropy **executable** section (new fact `max_code_section_entropy`) |
| `win.evasion.disable_defender` | high → **medium** "Mentions settings or commands that switch off Microsoft Defender" |
| `win.evasion.clear_event_logs` | split: the command strings stay **high**; `win.evasion.clear_event_logs_api` (**medium**) = ClearEventLog import |
| `win.credentials.lsass_dump` | tightened: lsass **and** (MiniDumpWriteDump import **or** rundll32 + comsvcs.dll + MiniDump); `alone_is_enough` |
| (new) `win.credentials.dump_names_mention` | the old loose branch, **medium, low confidence**: lsass with MiniDumpWriteDump or comsvcs.dll as text, only when the rule above does not fire. Never raises HIGH |
| `win.privilege.uac_bypass` | the key must appear under `Software\Classes\` |

**P6 (Windows part): applied.** New `win.net.sockets` (info): the ws2_32 or wsock32 library, or two named
socket functions. `any.net.sockets` is now Linux-only and otherwise unchanged (Linux part on hold).

**Known cost, the LSASS split (also in G5).** A real LSASS dumper that looks `MiniDumpWriteDump` up while
running, and has no full comsvcs command, no longer reaches the high rule. It is caught only by
`win.credentials.dump_names_mention` (MEDIUM), and only if the names are visible as plain text.

**Expected on the harmless files (to be confirmed by the re-scan):**

* `KernelBase.dll` (2 copies) holds "lsass", "MiniDumpWriteDump" and "comsvcs.dll" as text, but does not import the
  function and has no "rundll32" (checked read-only on 2026-12-11, same SHA-256 as the scan). It should stop firing the
  high rule and **fire the new MEDIUM rule `win.credentials.dump_names_mention`** instead.
* `Taskmgr.exe` (2 copies) imports `MiniDumpWriteDump` and mentions lsass, so it keeps `win.credentials.lsass_dump`
  and, through `alone_is_enough`, stays **HIGH**. **This is a true ability, not a mistake:** Task Manager can save a
  memory dump of any process ("Create dump file"), including LSASS. It is listed as such, not tuned away.

## Re-scan with rule pack 0.2.0 (2026-12-11): before and after

Same script (`lab/falsealarm_scan.py scan`), same folders, same limits, read-only, normal user, 6 workers.
Before = the 2026-12-10 scan (rule pack 0.1.0). After = 2026-12-11 14:47 (rule pack 0.2.0, with the Group 1
speed fix and whitelist). The whole scan took **12.4 minutes instead of 29.5**. Tables made by the new lab script
`lab/falsealarm_compare.py` (full output: `lab/out/compare-0.1.0-0.2.0.md`, git-ignored).

**Raw results file:** `lab/out/falsealarm-windows-0.2.0.jsonl`, **65.7 MiB** (68,906,649 bytes), git-ignored.
The first scan's file was 4.4 MiB. The difference: each record now also holds the file's **full import list**
(and delay imports, as `library!function`, or `library!#number` for imports by number), the plain list of rules
that fired, and the reason for its attention level, so later what-if runs can be exact.

**Which files are compared.** 9,468 files analyzed in both scans (1 too large in both). **9,463 have the same
SHA-256 in both** and are compared one by one. The other 5 are not rule effects: a Windows update between the
scans moved the SecurityHealth component from folder `10.0.29680.1000-0` to `10.0.29700.1004-0` (5 files each
side). No file changed its bytes under the same path.

### Attention level

| Attention | Before (all 9,468) | After (all 9,468) | Before (9,463 same files) | After (9,463 same files) |
|---|---|---|---|---|
| HIGH | 34 (0.4%) | **2 (0.0%)** | 33 (0.3%) | 2 (0.0%) |
| MEDIUM | 549 (5.8%) | 409 (4.3%) | 549 (5.8%) | 408 (4.3%) |
| LOW | 1,902 (20.1%) | 1,299 (13.7%) | 1,901 (20.1%) | 1,298 (13.7%) |
| NONE FOUND | 6,983 (73.8%) | 7,758 (81.9%) | 6,980 (73.8%) | 7,755 (82.0%) |

Compared with the 6b simulation (scenario D: HIGH 0, MEDIUM 583, LOW 1,157, NONE FOUND 7,728): the simulation
covered only P5 and P3. The real run also has the P2 rule changes (fewer MEDIUM), the owner's LSASS decision
(2 HIGH instead of 0), and the speed fix (72 files are now fully checked, see below).

### Harmless files at HIGH: 2, both through the LSASS rule

| File | Why HIGH | Label |
|---|---|---|
| `C:\Windows\System32\Taskmgr.exe` | `win.credentials.lsass_dump` is `alone_is_enough` (imports MiniDumpWriteDump, mentions lsass) | **true ability**: Task Manager can save a dump of any process, including LSASS |
| `C:\Windows\SysWOW64\Taskmgr.exe` | same | **true ability** |

`KernelBase.dll` (both copies) stopped firing the high rule and now fires **`win.credentials.dump_names_mention`
(MEDIUM)**, exactly as predicted. Its level went HIGH to MEDIUM. The Part 1 prediction (LSASS hits 4 to 2, both Taskmgr)
held. The 88 files that were cut short before added no LSASS hit.

### Hits per rule (9,463 same files)

| Rule | Severity before | Severity after | Files before | Files after | Change |
|---|---|---|---|---|---|
| `win.credentials.lsass_dump` | high | high | 4 | 2 | -2 |
| `win.evasion.clear_event_logs` | high | high | 4 | 0 | -4 |
| `win.inject.apc` | high | high | 5 | 6 | +1 |
| `win.inject.hollowing` | high | high | 2 | 2 | +0 |
| `win.inject.remote_thread` | high | high | 13 | 14 | +1 |
| `win.privilege.uac_bypass` | high | high | 2 | 0 | -2 |
| `any.embedded.windows_program` | medium | medium | 8 | 9 | +1 |
| `win.collect.keylogger` | medium | medium | 127 | 87 | -40 |
| `win.credentials.dump_names_mention` (new) | - | medium | 0 | 2 | +2 |
| `win.evasion.clear_event_logs_api` (new) | - | medium | 0 | 4 | +4 |
| `win.evasion.disable_defender` | high | medium | 8 | 8 | +0 |
| `win.evasion.packed` | medium | medium | 9 | 2 | -7 |
| `win.exec.cmd` | medium | medium | 7 | 7 | +0 |
| `win.exec.powershell` | medium | medium | 45 | 6 | -39 |
| `win.net.download` | medium | medium | 14 | 14 | +0 |
| `win.persist.run_key` | medium | medium | 93 | 96 | +3 |
| `win.persist.scheduled_task` | medium | medium | 5 | 5 | +0 |
| `win.persist.service` | medium | medium | 67 | 3 | -64 |
| `any.obfuscation.base64` | low | low | 270 | 274 | +4 |
| `win.anti.debug` | low | low | 567 | 573 | +6 |
| `win.collect.screen` | low | low | 108 | 122 | +14 |
| `win.persist.service_api` (new) | - | low | 0 | 64 | +64 |
| `win.privilege.debug` | medium | low | 66 | 67 | +1 |
| `any.indicators.network` | info | info | 4,149 | 4,157 | +8 |
| `any.net.sockets` | info | info (Linux only) | 17 | 0 | -17 |
| `win.collect.clipboard` | info | info | 50 | 54 | +4 |
| `win.crypto.api` | info | info | 621 | 642 | +21 |
| `win.discovery.files` | info | info | 1,300 | 1,364 | +64 |
| `win.discovery.processes` | info | info | 126 | 131 | +5 |
| `win.exec.powershell_mention` (new) | - | info | 0 | 42 | +42 |
| `win.net.http` | info | info | 316 | 327 | +11 |
| `win.net.sockets` (new) | - | info | 0 | 720 | +720 |

Rules that never fired in either scan are not listed. (The "Files before" numbers are for the 9,463 same files,
so a few differ by one from the 6a table, which counted all 9,468.)

**Why unchanged rules gained hits (for example `win.discovery.files` +64).** Checked file by file: **all 72 files**
that gained a rule whose condition did not change were cut short by the time limit in the first scan. Their rules
are now fully checked (G16 fix). **No file lost a rule whose condition did not change.**

**Where the split rules' hits went** (every old hit landed in one of the parts; none disappeared):

| 0.1.0 rule | Files before | Now |
|---|---|---|
| `win.persist.service` | 67 | `win.persist.service` 3, `win.persist.service_api` 64 |
| `win.exec.powershell` | 45 | `win.exec.powershell` 6, `win.exec.powershell_mention` 39 |
| `win.evasion.clear_event_logs` | 4 | `win.evasion.clear_event_logs` 0, `win.evasion.clear_event_logs_api` 4 |
| `win.credentials.lsass_dump` | 4 | `win.credentials.lsass_dump` 2, `win.credentials.dump_names_mention` 2 |
| `any.net.sockets` | 17 | `win.net.sockets` 17 (and 703 more files, as P6 expected) |

### Rules that fired before and fire on no file now: investigated

* `any.net.sockets`: by design. It is Linux-only now; all 17 Windows files fire `win.net.sockets` instead.
* `win.evasion.clear_event_logs` (high): by design. Its 4 hits (`els.dll`, `rasmontr.dll`, 2 copies each) came from
  the ClearEventLog **import** only; none contains `wevtutil cl` or `Clear-EventLog`. All 4 now fire the medium
  `win.evasion.clear_event_logs_api`.
* `win.privilege.uac_bypass` (high): by design. `mmc.exe` (2 copies) holds its own file association
  `MSCFile\shell\Open\command` without the `Software\Classes\` hijack path.

None of the three is a lost detection on these files. **But** the two high rules now have zero hits on harmless
files and are tested only on hand-built samples, so how well they catch real malware is unknown (G7).

### Files that changed level (9,463 same files)

**982 files changed level.**

| From | To | Files | Main reasons (files) |
|---|---|---|---|
| HIGH | MEDIUM | 29 | P5, one kind of high ability, no hiding sign (14, e.g. `kernel32.dll`, `mavinject.exe`, `Faultrep.dll`); Defender rule high to medium (8); event-log import split (4); LSASS split, `KernelBase.dll` (2); other (1) |
| HIGH | LOW | 2 | `mmc.exe` (2): UAC-bypass and keylogger rules no longer fire |
| MEDIUM | LOW | 140 | debug privilege now low (54 files involve it); service import now low (46; 3 of them overlap with the 54); keylogger narrowed (19); PowerShell plain mention now info (7); `packed` no longer fires on resource-only DLLs (6, e.g. `auditpolmsg.dll`) |
| MEDIUM | NONE FOUND | 47 | keylogger narrowed (28, e.g. `comdlg32.dll`); PowerShell plain mention now info (17); 2 large files whose false structure notes went away (see G17 below) |
| LOW | NONE FOUND | 743 | odd-name whitelist P3 (743, e.g. `cdd.dll`) |
| LOW | MEDIUM | 6 | files cut short before, now fully checked: more rules fire (`mfc140d.dll`, `mfc140ud.dll`, `wmp.dll`, ...) |
| NONE FOUND | MEDIUM | 11 | files cut short before, now fully checked (e.g. System32 `dbgeng.dll` now shows its injection imports, at MEDIUM under P5; `shell32.dll`, `mshtml.dll`) |
| NONE FOUND | LOW | 4 | files cut short before, now fully checked |

The 21 files that went **up** were all cut short before: they are not new false alarms caused by the rule
changes, but results that were missing before.

### The 80 slow files (G16)

* Before: 80 files were stopped by the 10-second rule time limit (plus 8 over 64 MiB, of which only the start is searched).
* After: **79 of the 80 now finish inside the limit.** One still stops early:
  `C:\Windows\System32\DriverStore\FileRepository\iigd_dch.inf_amd64_6dbda5f65ac7a369\igdkmdn64.sys`
  (60.3 MiB, 19.7 s for all steps, 6 files at once). It is three times bigger than the 20 MiB files the fix was
  measured on.
* All files stopped early now: 9 (the 8 over 64 MiB, plus `igdkmdn64.sys`).
* On these 80 files the whole analysis now takes a median of 6.6 s (slowest 22.1 s), with 6 files at once.

### New problem found: false structure notes when the PE parser runs out of time (G17)

Three large files (`opencl-clang232.dll`, `opencl-clang264.dll`, `OneDriveSetup.exe`, all over 64 MiB) had the
notes `entry_outside_sections` and `overlay` in the first scan and not in the second, although the parser checks did
not change. Reproduced read-only on `opencl-clang232.dll`: with the time limit at 2, 4 or 6 seconds the parser stops
while reading the section table ("could not parse sections: time limit reached"), then still runs its structure
checks on an **empty** section table and reports "entry point outside every section" and "overlay". Alone, with no
other load, it needs 8.8 s, close to the 10 s limit, so a busy PC tips it over. `MRT.exe` (226.7 MiB) still has
`entry_outside_sections` in the new scan, probably for the same reason (not yet checked one by one).

Why it matters: `entry_outside_sections` is one of P5's "hiding" signs, so on a busy PC a file with one high ability
could be raised to HIGH by a note that comes from the time-out, not from the file. That did not happen in either scan
(none of these files has a high ability). Not fixed here (no product change beyond the agreed scope); recorded as
**G17** in `docs/GAPS.md` with a proposed fix.

### Limits of this comparison

* Harmless files on one Windows 11 PC only. Nothing here measures detection of real malware (G7).
* Linux is not measured (`/usr/bin`, `/usr/lib`); the Linux part of P6 waits for it.
* The level-change reasons come from comparing rule ids and notes per file; they show what differs, not every rule
  that was evaluated.
* Timings depend on this PC and on 6 files being analyzed at once.

## Re-scan with rule pack 0.3.0 (6d-2 Part B, 2026-12-12)

Same folders, script, limits and safeguards; 14.8 min. Full before/after with the simulation, the level changes
and their reasons, the watched rules and the time-limit results for both Windows sets:
`docs/FALSE_ALARMS_windows-programfiles-2026-12-11.md`, section "6d-2 Part B".

| Attention | 0.2.0 (2026-12-11) | 0.3.0 (2026-12-12) |
|---|---|---|
| HIGH | 2 | 2 (both `Taskmgr.exe`, LSASS rule, true ability) |
| MEDIUM | 409 | 404 |
| LOW | 1,299 | 1,302 |
| NONE FOUND | 7,758 | 7,760 |

11 of 9,468 files changed level:
* 6 .NET programs lost `entry_point_zero` (Q3).
* 4 Intel graphics files got the new low `certificate_large` note.
* `OneDriveSetup.exe` went LOW to MEDIUM because its rule matching got further under different load (G16/G9).

No file is stopped by the rule time limit any more (`igdkmdn64.sys` finishes). The 8 files over 64 MiB are cut
short by the size cap, as before.
