# False-alarm measurement, Linux: 2026-12-12

Gap **G6**, checkpoint 6e, Linux part: **measure only, no rule changed.** Lab script: `lab/falsealarm_scan.py`.

All files here are harmless Linux system files, so every hit below is a false alarm or a true but harmless ability (for example a network library really can make network connections). **This measures noise only. It does not show that the rules catch real malware (that is G7).**

## Setup

* Tool version 0.1.0; packs: capabilities-core 0.5.0, starter-guides 0.1.0
* Folders (with subfolders, links and junctions not followed): `/usr/bin`, `/usr/sbin`, `/usr/lib`
* File kinds: (ELF magic, any name)
* Selection (links, hard links, non-ELF files): hard_link_already_counted 127, link_broken 1, link_not_elf 2781, link_not_to_a_file 8, link_outside_folders 86, link_to_counted_file 1454, links_seen 4330, not_elf 36178, unreadable_kept_as_candidate 1
* Platform linux, Python 3.14.4
* Same steps and limits as `run.py analyze`: read-only, files over 256 MiB not analyzed, strings and rules read the first 64 MiB, 10 s time limit per step. Run as a normal user (no administrator rights).
* Started 2026-12-12 06:09:54, took 3.3 minutes.

## Files

| | Files |
|---|---|
| Candidate files found | 4234 |
| Could not be opened (no permission or in use) | 1 |
| Too large (over 256 MiB, not analyzed) | 0 |
| Crashed (should be 0) | 0 |
| **Analyzed** | **4233** |
| of these: could not be parsed as a program | 0 |
| of these: rule matching stopped early (size or time limit) | 4 |
| Folders that could not be listed | 0 |

File types among the analyzed files: elf 4233.

Percentages below are out of the analyzed files.

## Attention level across all analyzed files

| Attention | Files | Percent |
|---|---|---|
| HIGH | 0 | 0.0% |
| MEDIUM | 67 | 1.6% |
| LOW | 257 | 6.1% |
| NONE FOUND | 3909 | 92.3% |

Attention comes from the highest capability severity and from structure anomalies (see `forensicsre/engines/binary/summary.py`): high or critical rule gives HIGH; a medium rule or a medium/high anomaly gives MEDIUM; a low rule or any other anomaly gives LOW.
Of the 257 LOW files, 197 are LOW only because of a structure anomaly (no low-severity rule fired).

## Capability rules

Sorted by severity, then by percent of files hit. Rules that never fired are listed too.

| Rule | Title | Severity | Files hit | Percent | Examples |
|---|---|---|---|---|---|
| `elf.exec.reverse_shell` | Can give a remote computer a command shell (reverse shell) | high | 16 | 0.4% | `/usr/bin/btmon`<br>`/usr/bin/bash`<br>`/usr/bin/perl` |
| `elf.exec.bind_shell` | Can open a port that hands out a command shell (bind shell) | high | 11 | 0.3% | `/usr/bin/btmon`<br>`/usr/bin/perl`<br>`/usr/bin/ssh` |
| `elf.evasion.libc_hooks` | Replaces C library functions (can hide files, processes or log-ins when preloaded) | high | 3 | 0.1% | `/usr/lib/x86_64-linux-gnu/libeatmydata.so.1.3.0`<br>`/usr/lib/x86_64-linux-gnu/gprofng/libgp-iotrace.so`<br>`/usr/lib/x86_64-linux-gnu/libv4l/libv4l2tracer.so` |
| `any.impact.cryptominer` | Contains signs of a cryptocurrency miner | high | 0 | 0.0% |  |
| `any.impact.delete_backups` | Contains commands that delete backups or switch off Windows recovery | high | 0 | 0.0% |  |
| `elf.evasion.preload_rootkit` | Replaces C library functions and names /etc/ld.so.preload (preload rootkit pattern) | high | 0 | 0.0% |  |
| `elf.exec.compact_remote_shell` | Small program built around a network shell (reverse or bind shell) | high | 0 | 0.0% |  |
| `win.credentials.lsass_dump` | Can copy the memory of LSASS (where Windows keeps log-on secrets) | high | 0 | 0.0% |  |
| `win.evasion.clear_event_logs` | Contains commands that clear Windows event logs | high | 0 | 0.0% |  |
| `win.impact.ransomware_pattern` | Has the building blocks of ransomware (encrypt + list files + delete backups or ransom note) | high | 0 | 0.0% |  |
| `win.inject.apc` | Can inject code by queuing it to another program's thread (APC) | high | 0 | 0.0% |  |
| `win.inject.hollowing` | Can replace the code of another program while it starts (process hollowing) | high | 0 | 0.0% |  |
| `win.inject.remote_thread` | Can inject code into another running program | high | 0 | 0.0% |  |
| `win.privilege.uac_bypass` | Contains a known trick to skip the Windows UAC prompt | high | 0 | 0.0% |  |
| `elf.credentials.shadow` | Mentions /etc/shadow (where Linux keeps password hashes) | medium | 28 | 0.7% | `/usr/bin/busybox`<br>`/usr/bin/chage`<br>`/usr/bin/chfn` |
| `any.embedded.windows_program` | Contains another Windows program inside it | medium | 11 | 0.3% | `/usr/bin/grub-mkstandalone`<br>`/usr/bin/grub-mknetdir`<br>`/usr/bin/bpftrace` |
| `elf.persist.ssh_keys` | Mentions SSH authorized_keys (can add a log-in key) | medium | 7 | 0.2% | `/usr/bin/seahorse`<br>`/usr/sbin/sshd`<br>`/usr/lib/snapd/snapd` |
| `elf.persist.cron` | Mentions cron job locations (can schedule itself) | medium | 3 | 0.1% | `/usr/bin/busybox`<br>`/usr/bin/crontab`<br>`/usr/sbin/cron` |
| `elf.persist.ld_preload` | Mentions /etc/ld.so.preload (can force its code into every program) | medium | 3 | 0.1% | `/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2`<br>`/usr/lib/snapd/snapd`<br>`/usr/lib/man-db/libman-2.13.1.so` |
| `elf.persist.systemd` | Can install itself as a systemd service | medium | 2 | 0.0% | `/usr/lib/x86_64-linux-gnu/systemd/libsystemd-shared-259.so`<br>`/usr/lib/snapd/snapd` |
| `any.impact.cryptominer_mention` | Mentions crypto-mining software (XMRig or CryptoNight) | medium | 0 | 0.0% |  |
| `any.impact.ransom_note` | Contains words typical of a ransom note | medium | 0 | 0.0% |  |
| `any.net.tor` | Mentions a Tor hidden-service (.onion) address | medium | 0 | 0.0% |  |
| `elf.evasion.clear_history` | Can clear or disable shell command history | medium | 0 | 0.0% |  |
| `elf.evasion.packed` | Looks packed or compressed (real code hidden until it runs) | medium | 0 | 0.0% |  |
| `elf.net.download_exec` | Can download a file and make it runnable | medium | 0 | 0.0% |  |
| `win.anti.vm` | Looks for signs of a virtual machine or sandbox | medium | 0 | 0.0% |  |
| `win.collect.keylogger` | Can record key presses | medium | 0 | 0.0% |  |
| `win.credentials.dump_names_mention` | Only mentions credential-dump names (lsass with MiniDumpWriteDump or comsvcs.dll) | medium | 0 | 0.0% |  |
| `win.evasion.clear_event_logs_api` | Can clear Windows event logs | medium | 0 | 0.0% |  |
| `win.evasion.disable_defender` | Mentions settings or commands that switch off Microsoft Defender | medium | 0 | 0.0% |  |
| `win.evasion.packed` | Looks packed or compressed (real code hidden until it runs) | medium | 0 | 0.0% |  |
| `win.evasion.self_delete` | Can delete itself after running | medium | 0 | 0.0% |  |
| `win.exec.cmd` | Runs Windows command-shell (cmd.exe) commands | medium | 0 | 0.0% |  |
| `win.exec.powershell` | Runs PowerShell with options that hide it or bypass policy | medium | 0 | 0.0% |  |
| `win.net.download` | Can download files from the internet | medium | 0 | 0.0% |  |
| `win.persist.run_key` | Can start itself automatically at log-on (Run key or Startup folder) | medium | 0 | 0.0% |  |
| `win.persist.scheduled_task` | Can create a scheduled task | medium | 0 | 0.0% |  |
| `win.persist.service` | Contains a command that creates a Windows service (sc create) | medium | 0 | 0.0% |  |
| `any.obfuscation.base64` | Holds many base64-looking text blocks (possibly hidden data) | low | 52 | 1.2% | `/usr/bin/gpg`<br>`/usr/bin/bpftrace-aotrt`<br>`/usr/bin/gpgsm` |
| `elf.anti.debug` | Checks whether it is being debugged | low | 16 | 0.4% | `/usr/bin/peekfd`<br>`/usr/bin/bpftrace`<br>`/usr/bin/trace-cmd` |
| `win.anti.debug` | Checks whether it is being debugged | low | 0 | 0.0% |  |
| `win.collect.screen` | Can take screenshots | low | 0 | 0.0% |  |
| `win.evasion.dynamic_api` | Finds most Windows functions while running (hides its real import list) | low | 0 | 0.0% |  |
| `win.persist.service_api` | Can create a Windows service | low | 0 | 0.0% |  |
| `win.privilege.debug` | Can give itself the debug privilege (access to other programs' memory) | low | 0 | 0.0% |  |
| `any.indicators.network` | Contains web addresses or IP addresses | info | 761 | 18.0% | `/usr/bin/gnucsplit`<br>`/usr/bin/gnubasenc`<br>`/usr/bin/update-mime-database` |
| `any.net.sockets` | Uses socket functions (local or network; not decided) | info | 344 | 8.1% | `/usr/bin/nstat`<br>`/usr/bin/ssh-keygen`<br>`/usr/bin/hwctl` |
| `elf.net.connect` | Can connect to other computers | info | 149 | 3.5% | `/usr/bin/ssh-keygen`<br>`/usr/bin/hwctl`<br>`/usr/bin/brltty` |
| `elf.net.accept` | Can accept network connections | info | 95 | 2.2% | `/usr/bin/nstat`<br>`/usr/bin/brltty`<br>`/usr/bin/nping` |
| `win.collect.clipboard` | Can read the clipboard | info | 0 | 0.0% |  |
| `win.crypto.api` | Uses Windows encryption functions | info | 0 | 0.0% |  |
| `win.discovery.files` | Can list files and folders | info | 0 | 0.0% |  |
| `win.discovery.processes` | Can list running programs | info | 0 | 0.0% |  |
| `win.exec.powershell_mention` | Mentions PowerShell and can start programs | info | 0 | 0.0% |  |
| `win.net.http` | Can talk to web servers (HTTP) | info | 0 | 0.0% |  |
| `win.net.sockets` | Can make network connections | info | 0 | 0.0% |  |

## Structure anomalies (from the ELF parser)

These are not rules, but they also raise the attention level. Counted once per file (a file with three odd sections counts once; the 2026-12-10 first version counted sections).

| Anomaly | Severity | Files hit | Percent | Examples |
|---|---|---|---|---|
| `writable_executable_section` | medium | 1 | 0.0% | `/usr/lib/grub/i386-pc/kernel.img` |
| `writable_executable_segment` | medium | 1 | 0.0% | `/usr/lib/grub/i386-pc/kernel.img` |
| `odd_section_name` | low | 138 | 3.3% | `/usr/bin/vmware-checkvm`<br>`/usr/bin/vmware-toolbox-cmd`<br>`/usr/bin/grub-file` |
| `high_entropy_section` | low | 84 | 2.0% | `/usr/bin/gnome-font-viewer`<br>`/usr/bin/foo2lava`<br>`/usr/bin/foo2hp` |

## Rule matching stopped early

4 files: 4 because they are over 64 MiB (only the start is searched), 0 because the 10-second time limit ran out (typical size of these files: 132.1 MiB; 2 files were analyzed at once, which slows each one). Their rule results are partial: some hits may be missing, so the counts above are a lower bound for these files. (Seconds below are for all steps together; each step has its own 10-second limit.)

* `/usr/lib/x86_64-linux-gnu/libLLVM.so.22.1` (142.7 MiB, 18.145 s)
* `/usr/lib/x86_64-linux-gnu/libLLVM.so.21.1` (132.1 MiB, 17.39 s)
* `/usr/lib/x86_64-linux-gnu/libwebkit2gtk-4.1.so.0.21.10` (90.1 MiB, 12.689 s)
* `/usr/lib/x86_64-linux-gnu/libwebkitgtk-6.0.so.4.16.10` (89.2 MiB, 13.258 s)

## Limits of this measurement

* One Linux VM, one day's system files. Other distributions (Debian, G13) and other Linux folders are not measured.
* 0 folders could not be listed without administrator rights, so their files were not seen at all.
* A hit is counted per file, not per finding; one file can hit many rules.
* Hits are not reviewed one by one yet. Some may be true, harmless abilities rather than mistakes. Review and tuning are checkpoint 6b.
* Harmless files only. Nothing here says how well the rules find malware (G7).
