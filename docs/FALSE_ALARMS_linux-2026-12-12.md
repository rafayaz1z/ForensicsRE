# False-alarm measurement, Linux (Ubuntu 26.04.1): 2026-12-12

Gap **G6**, checkpoint **6e-2** (Part D). **Review and proposals only: no rule, test or product code was
changed.** The scan ran in the owner's Ubuntu VM on 2026-12-12 with rule pack 0.3.0. The review and the
simulation were done on the Windows host from the saved records.

All files here are harmless Linux system files from the distribution. So every hit below is a false alarm
or a true but harmless ability. **This measures noise only. It does not show how well the rules catch
real malware (G7).**

## Setup and evidence

| Item | Value |
|---|---|
| System | Ubuntu 26.04.1 LTS, kernel 7.0.0-48-generic, Python 3.14.4, GNU readelf 2.46 (`docs/oracle/linux-6e/env-6e.txt`) |
| Tool and packs | ForensicsRE 0.1.0, capabilities-core 0.3.0, starter-guides 0.1.0 |
| Folders | `/usr/bin`, `/usr/sbin`, `/usr/lib` (with subfolders), files picked by the ELF magic, any name |
| Selection | 4,229 candidate files (1.96 GiB); each real file counted once; 4,328 links seen and none followed (`count-linux-6e.txt`) |
| Run | `lab/falsealarm_scan.py --format elf`, 2 workers, normal user, read-only, 3.5 min (`scan-log-6e.txt`) |
| Raw records | `lab/out/falsealarm-linux-0.3.0.jsonl` (12.4 MB, git-ignored) |
| Generated report | `docs/oracle/linux-6e/FALSE_ALARMS_linux-0.3.0.md` (copied at the end of this file) |
| Same day, same VM | 267 tests OK (`tests-ubuntu-6e.txt`); readelf check 63/63 fields on 3 files (`elf-oracle-6e.txt`); scan self-check 13 passed (`elf-selfcheck-6e.txt`) |
| Simulation | `lab/falsealarm_simulate_linux.py` (new, lab only; reads the saved records, opens no system file) |

## Summary in plain words

* **4,229 files, 4,228 analyzed, 0 crashes.** The one file not analyzed is
  `/usr/lib/netplan/00-network-manager-all.yaml`, a network setting file (not a program) that only root
  may read. It was kept as a candidate because its first bytes could not be read to check.
* **Attention:** HIGH 41 (1.0%), MEDIUM 127 (3.0%), LOW 505 (11.9%), NONE FOUND 3,555 (84.1%).
  For comparison, the Windows sets with the same rule pack: System32 HIGH 2, Program Files HIGH 0.
* **All 41 HIGH files come from two rules only:** `elf.exec.bind_shell` (33 files) and
  `elf.exec.reverse_shell` (16 files; 8 files have both). Both rules are marked "alone is enough",
  so one hit makes the file HIGH. No other rule or sign was needed.
* **Correction to the task text:** the 3 `elf.persist.ld_preload` hits are **MEDIUM, not HIGH**. That
  rule has severity high but is not "alone is enough", so the P5 calibration (6c) keeps a file with
  one kind of high ability at MEDIUM.
* **Of the 41 HIGH files, by my judgment** (from what each program is for; I did not read their
  source code): 32 false alarms, 7 true abilities of legitimate programs (bash, the Perl, Python
  and Tcl interpreters and their libraries, the libssh library), 2 unclear.
* **One rule mistake found:** the rules accept any import that starts with `exec`. That also
  matches a program's own helper names. `systemd-executor` is HIGH only because it imports
  `exec_context_done`, `exec_command_done` and similar names from systemd's shared library. It
  imports no real `exec` function.
* **MEDIUM (127):** 85 come from a structure note only (84 `high_entropy_section`, 1 writable and
  executable section in GRUB's boot image). 39 come from medium rules (mostly `/etc/shadow` in password
  tools, and Windows program templates in GRUB and binutils tools), 3 from `ld_preload`. Every rule-based
  MEDIUM file I looked at is a true ability of a legitimate tool or a harmless template.
* **LOW (505):** 451 of them only because of `odd_section_name` (515 files have it). The records store
  only the note, not the section names, so this cannot be reviewed from this scan (see "Not measured").
* **Info rules:** `any.indicators.network` 758 files (17.9%), `any.net.sockets` 340 (8.0%). Info rules
  never change the attention level. They make the report noisy.

### Attention: what moves it (all 4,228 files)

| Attention | Files | Why, in this scan |
|---|---|---|
| HIGH | 41 | `bind_shell` and/or `reverse_shell` ("alone is enough") |
| MEDIUM | 127 | 85 structure note only; 39 medium rules; 3 one kind of high ability (`ld_preload`) |
| LOW | 505 | 451 structure note only (`odd_section_name`); 54 low rules (`any.obfuscation.base64`, `elf.anti.debug`) |
| NONE FOUND | 3,555 | nothing matched (info rules may still have fired) |

## The 41 HIGH files

**How to read the verdicts.** *True ability*: the program can really do what the rule title says,
by design (give a command shell over a network connection). *False alarm*: the program has the
building blocks (listen or connect, copy a handle with `dup2`, start a program), but uses them for
something else, for example it listens on a local socket and, somewhere else, starts a helper
program. *Unclear*: I cannot decide without reading the code. Judgments come from what each program
is for. I did not trace the code paths.

"What made it fire" lists the exact imports and strings from the scan's "why" lines.
`bind` means `elf.exec.bind_shell`, `reverse` means `elf.exec.reverse_shell`.

### Shells and language runtimes (7)

| File | Size (bytes) | Imports | Rule | What made it fire | Verdict | Why |
|---|---|---|---|---|---|---|
| `/usr/bin/bash` | 1,540,520 | 237 | reverse | dup2; connect; execve; "/bin/sh" at offset 0x35c87 (2 times) | True ability | bash can open network connections itself (`/dev/tcp/host/port`), the classic reverse-shell one-liner |
| `/usr/bin/perl` | 4,064,448 | 265 | bind | bind; listen; accept, accept4; dup2; execl, execv, execvp | True ability | script interpreter: a script can do this; the interpreter offers every building block |
| ″ | | | reverse | dup2; connect; execl, execv, execvp; "/bin/sh" at offset 0x3b2440 (1 time) | | |
| `/usr/bin/python3.14` | 7,477,160 | 545 | bind | bind; listen; accept, accept4; dup2; execv, execve | True ability | script interpreter: a script can do this |
| `/usr/lib/initramfs-tools/bin/busybox` | 330,080 | 254 | reverse | dup2; connect; execv, execve, execvp; "/bin/sh" at offset 0x4dd42 (1 time) | Unclear | many tools in one (early-boot copy); whether network tools that start a shell are built in depends on its build options, not checked |
| `…/x86_64-linux-gnu/libperl.so.5.40.1` | 3,910,808 | 267 | bind | bind; listen; accept, accept4; dup2; execl, execv, execvp | True ability | the Perl interpreter as a library |
| ″ | | | reverse | dup2; connect; execl, execv, execvp; "/bin/sh" at offset 0x2695f0 (1 time) | | |
| `…/x86_64-linux-gnu/libpython3.14.so.1.0` | 8,247,200 | 551 | bind | bind; listen; accept, accept4; dup2; execv, execve | True ability | the Python interpreter as a library |
| `…/x86_64-linux-gnu/libtcl8.6.so` | 1,786,736 | 200 | bind | bind; listen; accept; dup2; execvp | True ability | the Tcl interpreter as a library |

### Remote access and network clients (7)

| File | Size (bytes) | Imports | Rule | What made it fire | Verdict | Why |
|---|---|---|---|---|---|---|
| `/usr/bin/rsync` | 627,904 | 278 | bind | bind; listen; accept; dup2; execlp, execvp | False alarm | file copy: daemon mode listens; starts a remote-shell program (ssh) as its transport |
| `/usr/bin/ssh` | 924,800 | 385 | bind | bind; listen; accept; dup2; execl, execlp, execv, execvp | False alarm | SSH client: starts local helper commands through `/bin/sh` (ProxyCommand, LocalCommand) and listens for port forwarding; it receives a shell from a server, it does not hand one out |
| ″ | | | reverse | dup2; connect; execl, execlp, execv, execvp; "/bin/sh" at offset 0xa32cc (1 time) | | |
| `/usr/bin/ssh-agent` | 313,864 | 213 | bind | bind; listen; accept; dup2; execlp, execvp | False alarm | key agent: listens on a local socket; starts the command it is given (`ssh-agent bash`) |
| `…/x86_64-linux-gnu/libssh.so.4.10.3` | 511,560 | 328 | bind | bind; listen; accept; dup2; execv | True ability | SSH library; its server part is used to build programs that give remote shells by design |
| ″ | | | reverse | dup2; connect; execv; "/bin/sh" at offset 0x6060a (2 times) | | |
| `/usr/sbin/openvpn` | 998,240 | 488 | bind | bind; listen; accept; dup2; execve | False alarm | VPN: runs up/down scripts; its management interface listens |
| `/usr/sbin/pppd` | 441,040 | 284 | reverse | dup2; connect; execl, execve; "/bin/sh" at offset 0x5a89b (1 time) | False alarm | network link: runs ip-up/ip-down scripts |
| `/usr/sbin/pptp` | 68,768 | 86 | bind | bind; listen; accept; dup2; execvp | False alarm | VPN client: starts pppd |

### Daemons and services (8)

| File | Size (bytes) | Imports | Rule | What made it fire | Verdict | Why |
|---|---|---|---|---|---|---|
| `/usr/bin/VGAuthService` | 133,768 | 269 | bind | bind; listen; accept; dup2; execv | False alarm | VMware Tools guest authentication service |
| `/usr/bin/Xwayland` | 2,410,256 | 763 | bind | bind; listen; accept; dup2; execl | False alarm | X server: listens for X clients, starts helpers such as xkbcomp |
| `/usr/bin/speech-dispatcher` | 215,536 | 237 | bind | bind; listen; accept; dup2; execvp | False alarm | speech server: listens on a local socket, starts speech modules |
| `/usr/bin/sudo.ws` | 282,080 | 257 | bind | bind; listen; accept; dup2; execl, execve | False alarm | sudo: starts commands by design for a local user; why it listens was not traced |
| `/usr/lib/systemd/systemd-executor` | 154,176 | 371 | reverse | dup2; connect; exec_command_done, exec_context_apply_tty_size, exec_context_done, exec_context_dump, exec_context_fdname ...; "/bin/sh" at offset 0x1d913 (2 times) | False alarm (rule mistake) | fired only because `exec*` matched its own helper names (`exec_context_done` ...); it imports no real exec function (S1) |
| `/usr/sbin/dnsmasq` | 524,880 | 227 | bind | bind; listen; accept; dup2; execl | False alarm | DNS and DHCP server: runs an optional dhcp-script |
| `/usr/sbin/sudo_logsrvd` | 254,544 | 270 | bind | bind; listen; accept; dup2; execv, execve | False alarm | sudo's log server |
| `/usr/sbin/sulogin` | 43,480 | 119 | reverse | dup2; connect; execl; "/bin/sh" at offset 0x801c (1 time) | False alarm | rescue login: starts a root shell **on the console** by design; a local shell, not one handed to a remote computer |
| ″ | | | elf.credentials.shadow (medium) | "/etc/shadow" at offset 0x8444 (1 time) | | |

### Developer and diagnostic tools (6)

| File | Size (bytes) | Imports | Rule | What made it fire | Verdict | Why |
|---|---|---|---|---|---|---|
| `/usr/bin/btmon` | 1,163,984 | 128 | bind | bind; listen; accept; dup2; execl, execlp | False alarm | Bluetooth monitor |
| ″ | | | reverse | dup2; connect; execl, execlp; "/bin/sh" at offset 0xd8edb (1 time) | | |
| `/usr/bin/crash` | 14,830,064 | 601 | reverse | dup2; connect; execl, execv, execvp; "/bin/sh" at offset 0xaa2ea9 (3 times) | False alarm | kernel crash-dump reader built on gdb |
| ″ | | | any.embedded.windows_program (medium) | "This program cannot be run in DOS mode" at offset 0xa8f66e (3 times); "MZ" at offset 0xe2a9 (24 times) | | |
| `/usr/bin/gdb` | 10,894,536 | 902 | reverse | dup2; connect; execl, execvp; "/bin/sh" at offset 0x7c33cb (1 time) | False alarm | debugger: starts the program it debugs, connects to remote debug servers |
| ″ | | | any.embedded.windows_program (medium) | "This program cannot be run in DOS mode" at offset 0x7b466e (3 times); "MZ" at offset 0x1e583d (15 times) | | |
| `/usr/bin/perf` | 25,214,552 | 708 | bind | bind; listen; accept, accept4; dup2; execl, execlp, execve, execvp | False alarm | profiler: starts the program it measures |
| ″ | | | reverse | dup2; connect; execl, execlp, execve, execvp; "/bin/sh" at offset 0x3d93a8 (1 time) | | |
| `/usr/bin/trace-cmd` | 466,992 | 357 | bind | bind; listen; accept; dup2; execve | False alarm | kernel tracing: `listen` mode receives traces over the network; starts the program to trace |
| `/usr/bin/watchgnupg` | 22,912 | 49 | bind | bind; listen; accept; dup2; execlp | False alarm | small GnuPG log viewer: listens on a socket for log lines; the smallest HIGH file (closest to an implant's profile) |

### Libraries (13)

| File | Size (bytes) | Imports | Rule | What made it fire | Verdict | Why |
|---|---|---|---|---|---|---|
| `…/x86_64-linux-gnu/libLLVM.so.21.1` | 138,567,144 | 455 | bind | bind; listen; accept; dup2; execv, execve | False alarm | compiler library: wraps process and socket functions for its tools |
| `…/x86_64-linux-gnu/libLLVM.so.22.1` | 149,622,136 | 594 | bind | bind; listen; accept; dup2; execv, execve | False alarm | same, newer version |
| `…/x86_64-linux-gnu/libasound.so.2.0.0` | 1,178,432 | 176 | bind | bind; listen; accept; dup2; execve | False alarm | ALSA sound library |
| `…/x86_64-linux-gnu/libdbus-1.so.3.38.3` | 321,920 | 129 | bind | bind; listen; accept, accept4; dup2; execv, execvp | False alarm | D-Bus library: listens on local sockets, can start the bus |
| `…/x86_64-linux-gnu/libnetsnmpagent.so.40.2.1` | 469,456 | 324 | bind | bind; listen; accept; dup2; execv | False alarm | SNMP agent library: can run administrator-configured commands for SNMP queries; not a shell |
| `…/x86_64-linux-gnu/libnspr4.so` | 250,440 | 175 | bind | bind; listen; accept; dup2; execv, execve | False alarm | portability library: wraps nearly every system function |
| `…/x86_64-linux-gnu/libsystemd.so.0.42.0` | 1,127,960 | 246 | bind | bind; listen; accept4; dup2; execlp, execvp | False alarm | systemd client library |
| `…/x86_64-linux-gnu/libuv.so.1.0.0` | 225,376 | 230 | bind | bind; listen; accept4; dup2; execvp | False alarm | event-loop library: wraps sockets and starting processes |
| `…/x86_64-linux-gnu/libvmtools.so.0.0.0` | 676,160 | 402 | bind | bind; listen; accept; dup2; execv, execve, execvp | False alarm | VMware Tools library |
| ″ | | | reverse | dup2; connect; execv, execve, execvp; "/bin/sh" at offset 0x7b0d8 (2 times) | | |
| `…/x86_64-linux-gnu/libvulkan_nouveau.so` | 18,378,144 | 622 | bind | bind; listen; accept4; dup2; execvp | Unclear | GPU driver; why it imports listen, accept and exec was not checked |
| `…/x86_64-linux-gnu/libwinpr3.so.3.33.1` | 1,369,648 | 464 | bind | bind; listen; accept, accept4; dup2; execve | False alarm | FreeRDP's Windows API layer: wraps sockets and starting processes |
| `…/x86_64-linux-gnu/samba/libroken-private-samba.so.0` | 72,448 | 101 | reverse | dup2; connect; execv, execve, execvp; "/bin/sh" at offset 0xe362 (1 time) | False alarm | Heimdal/Samba helper library: wraps network and process helpers |
| `…/x86_64-linux-gnu/systemd/libsystemd-shared-259.so` | 5,017,560 | 603 | bind | bind; listen; accept4; dup2; execlp, execv, execve, execvp | False alarm | systemd's shared code (services, sockets, starting programs) |
| ″ | | | reverse | dup2; connect; execlp, execv, execve, execvp; "/bin/sh" at offset 0x369f9f (2 times) | | |
| ″ | | | elf.persist.systemd (medium) | "/etc/systemd/system" at offset 0x37336b (6 times); "[Service]" at offset 0x39cded (5 times); "ExecStart=" at offset 0x39ce18 (5 times) | | |


**Counts by type:** shells and language runtimes 7, remote access and network clients 7, daemons and
services 8, developer and diagnostic tools 6, libraries 13.
**Counts by verdict:** false alarm 32, true ability 7, unclear 2.

What the HIGH files have in common:

* **They are large and do many things.** The smallest is `watchgnupg` (22,912 bytes, 49 imported
  names). The median of the 41 is 270 imported names (most: 902, `gdb`). A plain reverse or bind shell needs about 10
  to 20 (socket, connect or bind/listen/accept, dup2, an exec function, plus start-up names).
* **The building blocks are spread out.** A library such as `libuv` or `libnspr4` wraps almost every
  system function for its callers, so it imports all the building blocks without combining them.
* **`bind_shell` does not ask for a shell path.** `reverse_shell` needs a string such as `/bin/sh`;
  `bind_shell` needs only imports. Of the 33 bind hits, 8 have a shell path (their reverse rule
  fired too), 21 have none, and for 4 it is not known from the records (see S2).

## The 3 `elf.persist.ld_preload` hits (all MEDIUM)

| File | Type | Size (bytes) | Imports | Level | What made it fire | Other medium rules | Verdict | Why |
|---|---|---|---|---|---|---|---|---|
| `…/x86_64-linux-gnu/ld-linux-x86-64.so.2` | Loader | 254,864 | 0 | MEDIUM | "/etc/ld.so.preload" at offset 0x33720 (1 time) | none | True ability | the dynamic loader **is** the program that reads /etc/ld.so.preload; the feature lives here (0 imports: it is the loader) |
| `/usr/lib/snapd/snapd` | Daemon | 37,314,008 | 61 | MEDIUM | "/etc/ld.so.preload" at offset 0x13d6abd (1 time) | `elf.credentials.shadow`, `elf.persist.ssh_keys`, `elf.persist.systemd` | Unclear (legitimate program) | snap package daemon (Go, 61 imports); names many system files; why it names this one was not checked |
| `/usr/lib/man-db/libman-2.13.1.so` | Library | 299,696 | 180 | MEDIUM | "/etc/ld.so.preload" at offset 0x2e8c4 (1 time) | none | True, harmless (likely) | man-db's library; very likely its sandbox checks this file because preloaded code can break the sandbox; not verified in the source |

## MEDIUM files by rule (rule-based: all 42; structure-only: a sample)

### `elf.credentials.shadow` (27 MEDIUM files; verdict: true ability of legitimate tools; `snap-update-ns` and Samba's `libhcrypto` not checked one by one)

What they are: password, user and login tools, PAM, the C library (`getspnam`), name-service modules, system setup: they read or update /etc/shadow by design.

| File | Size (bytes) | What made it fire |
|---|---|---|
| `/usr/bin/busybox` | 2,190,672 | "/etc/shadow" at offset 0x1e80ff (1 time) |
| `/usr/bin/chage` | 85,256 | "/etc/shadow" at offset 0xe316 (2 times) |
| `/usr/bin/chfn` | 72,840 | "/etc/shadow" at offset 0xf8a0 (1 time) |
| `/usr/bin/passwd` | 93,640 | "/etc/shadow" at offset 0x11995 (2 times) |
| `/usr/bin/systemd-firstboot` | 60,296 | "/etc/shadow" at offset 0xa51d (3 times) |
| `/usr/bin/systemd-sysusers` | 68,224 | "/etc/shadow" at offset 0xc378 (2 times) |
| `/usr/lib/snapd/snap-update-ns` | 7,765,376 | "/etc/shadow" at offset 0x4a6511 (1 time) |
| `/usr/lib/snapd/snapd` | 37,314,008 | "/etc/shadow" at offset 0x126c033 (2 times) |
| `…/x86_64-linux-gnu/libc.so.6` | 2,190,608 | "/etc/shadow" at offset 0x1df62e (1 time) |
| `…/x86_64-linux-gnu/libnss_compat.so.2` | 43,736 | "/etc/shadow" at offset 0x907d (1 time) |
| `…/x86_64-linux-gnu/samba/libhcrypto-private-samba.so.0` | 216,032 | "/etc/shadow" at offset 0x28065 (1 time) |
| `…/x86_64-linux-gnu/security/pam_unix.so` | 59,704 | "/etc/shadow" at offset 0xb1ce (1 time) |
| `/usr/sbin/chpasswd` | 72,872 | "/etc/shadow" at offset 0xc36a (2 times) |
| `/usr/sbin/groupadd` | 73,000 | "/etc/shadow" at offset 0xca10 (4 times) |
| `/usr/sbin/groupdel` | 68,680 | "/etc/shadow" at offset 0xb848 (4 times) |
| `/usr/sbin/groupmod` | 72,904 | "/etc/shadow" at offset 0xcd6a (2 times) |
| `/usr/sbin/ldconfig` | 1,083,728 | "/etc/shadow" at offset 0xd1d25 (1 time) |
| `/usr/sbin/newusers` | 89,128 | "/etc/shadow" at offset 0x14e20 (1 time) |
| `/usr/sbin/pwck` | 59,848 | "/etc/shadow" at offset 0xd760 (1 time) |
| `/usr/sbin/pwconv` | 47,432 | "/etc/shadow" at offset 0xab40 (1 time) |
| `/usr/sbin/pwunconv` | 47,432 | "/etc/shadow" at offset 0x8805 (2 times) |
| `/usr/sbin/unix_update` | 35,208 | "/etc/shadow" at offset 0x712d (1 time) |
| `/usr/sbin/update-passwd` | 35,104 | "/etc/shadow" at offset 0x6f94 (1 time) |
| `/usr/sbin/useradd` | 135,184 | "/etc/shadow" at offset 0x19848 (4 times) |
| `/usr/sbin/userdel` | 89,256 | "/etc/shadow" at offset 0xfa78 (4 times) |
| `/usr/sbin/usermod` | 130,888 | "/etc/shadow" at offset 0x193bb (2 times) |
| `/usr/sbin/vipw` | 58,184 | "/etc/shadow" at offset 0xcf40 (1 time) |

### `any.embedded.windows_program` (9 MEDIUM files; verdict for all: False alarm (template, not a program))

What they are: GRUB image tools write EFI (PE) boot files; gdb, crash, bpftrace and libbfd use binutils, which can write PE files: a header template, not a hidden program.

| File | Size (bytes) | What made it fire |
|---|---|---|
| `/usr/bin/bpftrace` | 8,452,656 | "This program cannot be run in DOS mode" at offset 0x6ada0e (4 times); "MZ" at offset 0x39318 (11 times) |
| `/usr/bin/bpftrace-aotrt` | 4,114,632 | "This program cannot be run in DOS mode" at offset 0x2e658e (4 times); "MZ" at offset 0xafaaf (6 times) |
| `/usr/bin/grub-editenv` | 1,368,360 | "This program cannot be run in DOS mode" at offset 0xfabce (1 time); "MZ" at offset 0x44ef0 (3 times) |
| `/usr/bin/grub-mkimage` | 411,048 | "This program cannot be run in DOS mode" at offset 0x4620e (1 time); "MZ" at offset 0x461c0 (1 time) |
| `/usr/bin/grub-mknetdir` | 468,936 | "This program cannot be run in DOS mode" at offset 0x52b0e (1 time); "MZ" at offset 0x52ac0 (1 time) |
| `/usr/bin/grub-mkrescue` | 1,128,552 | "This program cannot be run in DOS mode" at offset 0xda82e (1 time); "MZ" at offset 0x552f0 (2 times) |
| `/usr/bin/grub-mkstandalone` | 555,272 | "This program cannot be run in DOS mode" at offset 0x624ce (1 time); "MZ" at offset 0x62480 (1 time) |
| `…/x86_64-linux-gnu/libbfd-2.46-system.so` | 1,503,136 | "This program cannot be run in DOS mode" at offset 0x143b6e (4 times); "MZ" at offset 0x6b00b (5 times) |
| `/usr/sbin/grub-install` | 1,505,992 | "This program cannot be run in DOS mode" at offset 0x115d2e (1 time); "MZ" at offset 0x597f0 (3 times) |

### `elf.persist.cron` (3 MEDIUM files; verdict for all: True ability of legitimate tools)

What they are: the cron daemon, crontab and busybox's cron applet.

| File | Size (bytes) | What made it fire |
|---|---|---|
| `/usr/bin/busybox` | 2,190,672 | "/var/spool/cron" at offset 0x1e9767 (2 times) |
| `/usr/bin/crontab` | 39,744 | "/var/spool/cron" at offset 0x70a8 (1 time); "/etc/cron.d" at offset 0x7633 (1 time) |
| `/usr/sbin/cron` | 60,160 | "/etc/crontab" at offset 0xb08b (1 time); "/var/spool/cron" at offset 0xb7a6 (1 time); "/etc/cron.d" at offset 0xb0b4 (1 time) |

### `elf.persist.ssh_keys` (3 MEDIUM files; verdict for all: True ability of legitimate tools)

What they are: SSH key manager (seahorse), systemd's SSH generator, snapd.

| File | Size (bytes) | What made it fire |
|---|---|---|
| `/usr/bin/seahorse` | 1,141,952 | "authorized_keys" at offset 0x1715f (4 times) |
| `/usr/lib/snapd/snapd` | 37,314,008 | "authorized_keys" at offset 0x127b300 (1 time) |
| `/usr/lib/systemd/system-generators/systemd-ssh-generator` | 27,128 | "authorized_keys" at offset 0x4199 (3 times) |

### `elf.persist.ld_preload` (3 MEDIUM files; verdict for all: see above)

What they are: see the table above.

| File | Size (bytes) | What made it fire |
|---|---|---|
| `/usr/lib/man-db/libman-2.13.1.so` | 299,696 | "/etc/ld.so.preload" at offset 0x2e8c4 (1 time) |
| `/usr/lib/snapd/snapd` | 37,314,008 | "/etc/ld.so.preload" at offset 0x13d6abd (1 time) |
| `…/x86_64-linux-gnu/ld-linux-x86-64.so.2` | 254,864 | "/etc/ld.so.preload" at offset 0x33720 (1 time) |

### `elf.persist.systemd` (1 MEDIUM files; verdict for all: True ability of legitimate tools)

What they are: systemd's shared code and snapd install services by design.

| File | Size (bytes) | What made it fire |
|---|---|---|
| `/usr/lib/snapd/snapd` | 37,314,008 | "/etc/systemd/system" at offset 0x128ec17 (2 times); "[Service]" at offset 0x1269978 (3 times); "ExecStart=" at offset 0x1273afb (4 times) |

Medium rules also fired on HIGH files (listed in the HIGH tables): `any.embedded.windows_program` 2, `elf.credentials.shadow` 1, `elf.persist.systemd` 1.

### Structure note only (85 MEDIUM files)

| Type | Files |
|---|---|
| other | 17 |
| graphics and desktop programs and libraries | 16 |
| math, crypto, compression and audio libraries | 14 |
| GRUB modules (crypto and test modules) | 14 |
| character-set tables (gconv, Encode, codecs) | 12 |
| printer drivers (foo2zjs) | 6 |
| speech voices (flite) | 5 |
| writable and executable section (GRUB boot image `kernel.img`) | 1 |

Verdict for the named types: harmless data inside the program (lookup tables, crypto constants, compressed data, voices). For the 17 "other" files (for example `gzip`, `libstdc++`, `fwupd`'s engine, `ippeveprinter`) the cause was **not checked**. Which section was flagged is not recorded, so all of this is a judgment by file type, not by section. GRUB's `kernel.img` is a 32-bit boot image, not a normal Linux program; writable code is expected there. All files of this group are listed in the raw records.


## Proposals (not applied)

The owner asked for stronger rule logic, **not** an allow-list of file names, paths or hashes. None of
the proposals below names a program. Every number in this section comes from
`lab/falsealarm_simulate_linux.py` on the saved records. **Self-check first:** the script uses the
product's own attention function (imported read-only). It reproduced the recorded attention of
**4,228 of 4,228** files, and the `bind_shell` result of 4,228 of 4,228 files from their imports, before
it simulated anything.

**Limit of the simulation:** the records keep imports, sizes, rule "why" lines and anomaly ids, but
**no strings, no exports and no section names**. A string is known only where a rule that needs it
fired. Where a proposal needs an unknown string, the script counts both cases (string present and
string absent).

### S1. Real `exec` functions only (both shell rules)

Today: `import("exec*")`. Proposed: the C library's exec family by name: `execl`, `execle`,
`execlp`, `execv`, `execve`, `execvp`, `execvpe`, `execveat`, `fexecve` (plus `system`, and for
reverse also `posix_spawn`, `posix_spawnp`, as today).

* **Effect:** HIGH 41 to **40**. Only `systemd-executor` changes (HIGH to LOW).
* **Guard samples:** none change (`reverse_shell_elf` uses `execve`, `bind_shell_elf` uses `execl`).
  New must-not-fire test: `dup2`, `connect`, `exec_context_done` and `/bin/sh` without a real exec function.
* **Cost on real malware:** a program that reaches exec only through a name outside this list would
  be missed. Programs that call the system directly (`syscall`) are invisible to import rules today
  already.

### S2. A bind shell must also contain a shell path

Today the reverse rule needs `$sh` (`/bin/sh`, `/bin/bash`, `/bin/zsh`, `/bin/dash`); the bind rule
does not. A bind shell has to start a shell too, so give it the same string condition.

* **Effect (with S1):** HIGH 41 to **19** if the 4 files whose string is unknown do contain it, to **15**
  if they do not. 22 or 26 files change; most go to NONE FOUND or LOW, because the bind rule was
  their only finding.
* **Guard samples:** `bind_shell_elf` has **no** `/bin/sh` today, so it would stop firing. The sample
  must get a `/bin/sh` string (an owner decision: the sample changes, the must-fire set does not).
  The same applies to the known-positive example of `elf.exec.bind_shell` in
  `tests/test_stage1_capabilities.py`.
* **Cost on real malware:** a bind shell that starts the shell by a bare name (`execlp("sh", ...)`
  through PATH), builds the path at run time, or encodes it (G5) would no longer fire this rule.
  Many public bind shells write the full path, but this has not been measured (G7).

### S3. "Alone is enough" only for a small, single-purpose program

The main difference between an implant and a large program in this scan: how much else the file
does. Proposal: split each shell rule in two.

* `elf.exec.bind_shell` and `elf.exec.reverse_shell` keep their (S1, S2) conditions and severity
  high, but **lose "alone is enough"**. So on a large program they give MEDIUM, unless there is a
  second kind of high ability or a sign of hiding or packing (P5).
* New rule `elf.exec.compact_remote_shell` (severity high, **alone is enough**): one of the two shell
  combinations **and** `import_count <= 40` (and more than 0). It says why: "a small program whose
  imports are mostly a network connection plus a shell".
* The two shell rules have the same kind (`exec`), so both together still count as one kind.

| Import limit (S1+S2+S3) | Files still HIGH |
|---|---|
| 20, 30 or 40 | 0 |
| 50 to 100 | 1 (`watchgnupg`, 49 imports) |
| 150 | 4 (`btmon`, `watchgnupg`, `sulogin`, `libroken-private-samba.so.0`) |

* **Why 40:** the guard samples have 5 and 7 imports. Small C shells usually have about 10 to 20.
  The smallest harmless HIGH file here has 49. 40 leaves room on both sides. **It is a guess
  from harmless files only.** It must be checked on real samples (G7) before it is trusted.
* **File size as a second condition: considered, not proposed.** In this scan the import count
  alone separates all files. Size also counts data (icons, tables), and padding makes it easy to
  dodge.
* **Effect (S1+S2+S3):** HIGH 41 to **0**. MEDIUM 127 to 146, LOW 505 to 513, NONE FOUND 3,555 to 3,569.
  The 20 files that still have a shell rule stay MEDIUM, and the finding keeps severity high.
* **Guard samples:** `reverse_shell_elf` (5 imports) and `bind_shell_elf` (7 imports, with the S2
  string) stay HIGH through the new compact rule, and still fire their old rules. New sample: the
  same combination with 60 imports, which must give MEDIUM. The test lists of "alone is enough" rules
  in `tests/test_g6_rules_0_2_0.py` and `tests/test_g6_rules_0_3_0.py` would change (owner decision).
* **Cost on real malware:** a dynamically linked backdoor that does much more than a shell (file
  transfer, encryption, a proxy) and imports more than 40 names drops from HIGH to MEDIUM. It is still
  listed, with severity high. An attacker can add imports on purpose to get to MEDIUM. This only lowers
  the level. It does not hide the finding. **Statically linked implants (no imports at all) are missed
  by both shell rules today and after the change.** That is a new gap (G23, below).

**Should the two shell rules stay "alone is enough"?** **No, not in their broad form.** On Linux they
are the whole HIGH count: 41 files, at least 32 of them false alarms. **Yes in the compact form (S3).**
There the combination plus "does little else" is the real sign of an implant.

### L1. `/etc/ld.so.preload`: tell a mention apart from a hooking library

The 3 hits are the dynamic loader itself (the program that **reads** this file, by design), snapd
and man-db's library. All are legitimate. Because of P5 they are already MEDIUM.

* **L1a:** change `elf.persist.ld_preload` from high to **medium** ("mentions /etc/ld.so.preload"),
  confidence low. **Effect on attention: none** (0 files change level; the 3 stay MEDIUM). The
  finding's severity drops from high to medium. **Cost:** an installer that writes this file and
  shows no other sign gives MEDIUM, as today.
* **L1b (new rule, needs a re-scan to measure):** what makes a preload **rootkit** is the library it
  forces in. That library replaces C library functions: it **exports** names such as `readdir`,
  `readdir64`, `opendir`, `fopen`, `fopen64`, `open`, `open64`, `stat`, `lstat`, `__xstat`,
  `accept`, `pam_authenticate`, and it **imports `dlsym`** to call the real ones. Proposed rule
  `elf.evasion.libc_hooks` (high, not alone): `import("dlsym")` and 3 or more such exports. Its kind
  (`evasion`) differs from `persist`. So a file with the hooks **and** the preload path would be HIGH
  (two kinds). The hooks alone would be MEDIUM.
  **Cannot be simulated:** the records do not keep exports. **Expected true hits:** legitimate preload
  tools (fakeroot, libeatmydata, torsocks or proxychains, sanitizer runtimes) do exactly this. They
  would be true abilities, and must be counted in the re-scan.
  **Guard:** no guard sample uses `ld_preload` today. Add one hook-library sample and one
  "mention only" sample.

### N1. `any.net.sockets` (info, 340 files, 8.0%)

Today: any 2 of 10 network imports. So `socket` plus `send` is enough, and a local (UNIX) socket
looks like a network connection. Proposed: two clearer info statements.

* "Can connect to other computers": `socket`, `connect`, and an address or name function
  (`getaddrinfo`, `gethostbyname*`, `getnameinfo`, `inet_pton`, `inet_aton`, `inet_addr`, `inet_ntop`).
  **146 files.**
* "Can accept network connections": `socket`, `bind`, `listen`, `accept*`. **93 files.**
* Everything else that fires today (`socket` and `connect` without any address function: 95; neither
  pattern: 81) is reported as "Uses sockets (local or network; not decided)", or not at all.
* **Effect on attention: none** (info). **Cost:** a small implant that writes its address straight into
  the socket structure (no `inet_*` call) would move to the vaguer statement. So the vague statement
  should stay, not be dropped. Windows keeps its own rule (`win.net.sockets`, P6).

### I1. `any.indicators.network` (info, 758 files, 17.9%)

This rule fires when the strings contain any URL or IP-like text. In system programs that is mostly
help and licence links and numbers that look like addresses. It is **not an ability**. It is a list of
things to look up later (Stage 3b).

* **Proposal:** move it out of "what it can do" into a separate "Addresses found (for lookups)" line
  in the summary, with the count. Every address still goes to the indicator list. Then, to tighten
  the IP check, use the structure of the text, not a list of known sites: four numbers 0 to 255 that
  are not part of a longer run of digits and dots (`1.2.3.4.5`), not directly after `v` or
  `version`, and not in a private or documentation range, unless asked.
* **Effect on attention: none** (info). **Cannot be simulated:** the records do not keep the strings.
  The re-scan should store each file's indicator counts by kind and its first 20 values.
* **Cost:** none for detection. The indicators are still extracted for threat intelligence.

### Ideas for the medium rules (not simulated, for later)

* `elf.credentials.shadow` (28 files, all password, login or system-setup tools): the mention alone is
  normal for them. A stronger sign of theft is the mention **plus** a way to send data out (a network
  connection) or a hash-cracking format. Measure before proposing levels.
* `any.embedded.windows_program` (11 files): GRUB's image tools and binutils-based tools (gdb, crash,
  bpftrace, libbfd) contain a **Windows program header template** (they write PE/EFI files), not a hidden
  program. In `grub-mkimage` the DOS text sits exactly 0x4E bytes after `MZ`, where a real header has it.
  A stronger check would parse the header at each `MZ` (a `PE\0\0` signature at `e_lfanew`, a sane
  section table) and count real embedded programs. That needs a parser fact, which is a product
  change.
* `high_entropy_section` (84 files, MEDIUM): crypto modules, code-page and voice tables, compressed data.
  On Windows, P2 moved the packed rule to executable sections only. The ELF note should probably work
  the same way. The records do not keep section names, so this needs the re-scan.

### All proposals together (S1+S2+S3, L1a)

| Attention | Today | After | Change |
|---|---|---|---|
| HIGH | 41 | **0** | -41 |
| MEDIUM | 127 | 146 | +19 |
| LOW | 505 | 513 | +8 |
| NONE FOUND | 3,555 | 3,569 | +14 |

(N1, I1 and L1b do not change attention. L1b and I1 cannot be simulated from the saved records.)

## What this scan did not cover

* **Other folders:** `/opt`, `/usr/local`, `/snap` (snap packages are mounted images there),
  `/var/lib/flatpak`, `/etc`, `/home`, `/root`, `/var`, `/tmp`, `/dev/shm` and `/boot`. Places where
  implants are often dropped (`/tmp`, `/dev/shm`, `/var/tmp`, home folders) were not looked at. 86 links
  pointed outside the three folders and were skipped on purpose.
* **Plugin `.so` files outside `/usr/lib`:** browser, snap and flatpak plugins, `/usr/local/lib`, and
  Python packages installed with pip outside `/usr/lib`. Plugins inside `/usr/lib` (gconv, krb5, spa,
  wireplumber, Python `lib-dynload`) were scanned.
* **Kernel modules: 0 scanned.** Only the 6 `vdso` images under `/usr/lib/modules` are plain ELF
  files. The modules themselves are very likely stored compressed (`.ko.zst`, normal on Ubuntu; not
  checked in the VM), so they do not start with the ELF magic and were not picked. Kernel rootkits are
  therefore not covered at all (G8 note).
* **The 1 unreadable file:** `/usr/lib/netplan/00-network-manager-all.yaml` (permission denied as a
  normal user). It is a settings file, not a program. Other root-only files would also be unreadable,
  but only this one was met. No folder failed to list.
* **32-bit files: 303,** of which 299 are GRUB's i386 modules and objects in `/usr/lib/grub/i386-pc`
  (relocatable objects, not programs). The others are 3 `vdso32.so` images and 1 file in kexec-tools.
  **No 32-bit user program** was in the set.
* **ARM, MIPS, big-endian:** the records do not store the machine or byte order. On an x86-64 VM,
  probably none were present. They remain tested on hand-built samples only (G1).
* **Statically linked programs: 61 files have no imports at all** (for example `/usr/bin/busybox`,
  `ldconfig`, `snap-update-ns`, the dynamic loader). The import-based rules (both shell rules,
  `any.net.sockets`, `elf.anti.debug` by import) can never fire on them (G23).
* **Large files:** 4 files over 64 MiB (`libLLVM` 21 and 22, two WebKit libraries) were searched only
  in their first 64 MiB (G9). None was stopped by the time limit.
* **What was not recorded:** strings, exports, section names, section entropies, machine and byte
  order, and the parser's unfinished steps. Several proposals need a re-scan that saves them (lab change).
* **One distribution, one day:** Ubuntu 26.04.1 only (Debian: G13). Here `/bin/ls` is the Rust
  coreutils program (G12 note), so results for core tools differ from GNU systems.
* **No malware** (G7): nothing here shows that the rules catch real implants.

## Suggested next steps (owner decides)

1. Decide on S1, S2, S3 and L1a (and the two guard-sample changes they need).
2. Lab change: let `lab/falsealarm_scan.py` also save exports, section names and entropies, indicator
   values, machine and byte order. Then re-scan the same three folders to measure L1b, I1 and the
   structure notes.
3. Optionally widen the set: `/opt`, `/usr/local`, `/snap` and decompressed kernel modules, as a second set.

## How these numbers were made

* Attention, rule and anomaly counts: the generated report below (`lab/falsealarm_scan.py` report step,
  run in the VM).
* File lists, "why" lines and the MEDIUM breakdown: read from `lab/out/falsealarm-linux-0.3.0.jsonl`.
* All simulated counts: `py -3.14 lab/falsealarm_simulate_linux.py --list` (self-check 4,228/4,228).
* Judgments (true / false / unclear) are mine, made from what each program is for. They are not
  checked against the source code.

## 6e-3: what was applied (owner decision 2026-12-12)

**Applied as rule pack 0.4.0:** S1, S2, S3 (limit 40, **provisional until real samples are measured, G7**) and
L1a. **Held until the Linux re-scan:** L1b, N1, I1. The frozen 0.3.0 is in `lab/rule_packs_0.3.0`.

| Rule (0.4.0) | Change |
|---|---|
| `elf.exec.reverse_shell` | real exec functions only (S1); no longer "alone is enough" (S3) |
| `elf.exec.bind_shell` | real exec functions only (S1); needs a shell path (S2); no longer "alone is enough" (S3) |
| `elf.exec.compact_remote_shell` (new) | either shell combination plus a shell path, 1 to 40 imports; "alone is enough" (S3) |
| `elf.persist.ld_preload` | medium, low confidence (was high, medium) (L1a) |

* **Tests first:** on rule pack 0.3.0 the new and changed tests gave 19 failures and 1 error
  (`docs/oracle/g6-6e3-tests-first-2026-12-12.txt`). With 0.4.0: 291 tests pass.
* **A gain found by the tests:** the old wildcard `exec*` did not match `fexecve` (it starts with `f`). S1
  lists it by name, so a shell that starts the program with `fexecve` is now seen.
* **Guard (33 samples):** only the two approved changes. `exec_helper_names_elf` goes HIGH to NONE FOUND (S1).
  `big_program_shell_elf` (60 imports) goes HIGH to MEDIUM (S3). `reverse_shell_elf` and `bind_shell_elf` (with
  `/bin/sh` added, S2) stay HIGH through the compact rule.
* **Windows unchanged:** `windows.json` and `common.json` are byte-identical to 0.3.0. On the golden data,
  0.4.0 gives 0.3.0's results for every Windows and any-file rule. The frozen 0.1.0, 0.2.0 and 0.3.0 give their
  recorded results.
* **The real pack on the saved Linux facts** (`lab/falsealarm_simulate_linux.py --replay`): HIGH 0, MEDIUM 146,
  LOW 513, NONE FOUND 3,569; 41 files change level; 0 files differ from the simulation. Same assumption as the
  simulation for the 4 files whose shell path is unknown. The re-scan will show the real value.
* **Lab scan for the re-scan:** ELF records now also keep exports, sections (name, size, flags, entropy),
  indicator counts and the first 20 URL, IP, domain and e-mail values, machine, byte order, type, linking,
  stripped and unfinished parser steps. Windows records are unchanged. Commands: `lab/LINUX_SCAN.md`, section
  "Re-scan after 6e-3". **Not run yet.**

## 6e-3 re-scan: rule pack 0.4.0 on the real files (2026-12-12)

Run over ssh in the same Ubuntu VM (alias `forensicsre-vm`, key login, host-only network) from the zip of commit
`7f435e4` (built with autocrlf off, 142 files, no CR bytes, SHA-256 `4be8a8a4…099ef`, verified on the VM).
Everything was written inside `~/forensicsre-6e3` (temporary files too); no sudo, no installing, no scanned file
run. Outputs: `docs/oracle/linux-6e3/`; raw records `lab/out/falsealarm-linux-0.4.0.jsonl` (51.2 MB, git-ignored,
SHA-256 `aa1ebdd8…04d7` on both sides).

* **Tests on Ubuntu:** 291, OK (`tests-ubuntu-6e3.txt`). **readelf:** 21/21 on each of the 3 files (63/63), same
  SHA-256 as before (`elf-oracle-6e3.txt`). **Scan self-check:** 18 passed, 0 failed, 0 skipped (`elf-selfcheck-6e3.txt`).
* **Scan:** 4,234 candidates (5 more than in 6e), 4,233 analyzed, 1 could not be opened (the same root-only netplan
  YAML), **0 crashed**, 3.0 min.

| Attention | Simulated (6e-3) | Real, all files | Real, the 4,228 unchanged files |
|---|---|---|---|
| HIGH | 0 | **0** | 0 |
| MEDIUM | 146 | **148** | 144 |
| LOW | 513 | **513** | 513 |
| NONE FOUND | 3,569 | **3,572** | 3,571 |

**Every difference explained** (files matched by path and SHA-256; no file changed content, none disappeared):

* **2 unchanged files differ from the simulation**, both among the 4 whose shell path was unknown: `watchgnupg` and
  `libnetsnmpagent.so.40.2.1` have no shell path, so `elf.exec.bind_shell` (S2) does not fire. Simulated MEDIUM
  (worst case), real NONE FOUND. The other two, `Xwayland` and `sudo.ws`, do contain a shell path. They stay MEDIUM,
  as simulated. The other 4,226 unchanged files got exactly the simulated level.
* **5 new files: the OpenSSH server**, installed in the VM since the 6e scan (very likely for the ssh access used for
  this run; not checked when): `/usr/sbin/sshd`, `/usr/lib/systemd/system-generators/sshd-socket-generator`,
  `/usr/lib/openssh/sshd-auth` (each MEDIUM, `elf.persist.ssh_keys`), `/usr/lib/openssh/sshd-session` (MEDIUM: bind
  and reverse shell fire, one kind, the compact rule does not) and `/usr/lib/openssh/sftp-server` (NONE FOUND).
  `sshd-session` really gives remote shells, so it is a true ability. It is a real-file case of S3 that did not exist in
  the first scan: with 0.3.0 it would have been HIGH.
* **`elf.exec.compact_remote_shell` fired on no real file.** Rule hits now: `reverse_shell` 16 (the 15 old ones without
  `systemd-executor`, plus `sshd-session`), `bind_shell` 11, `ssh_keys` 7, `ld_preload` 3 (all MEDIUM).

What this does not show: that the compact rule catches real implants (G7); the limit of 40 stays provisional.

## 6e-4: review of L1b, N1, I1 and the ELF structure notes (review only, nothing applied)

Written 2026-12-12. **No rule, test or product code was changed.** Every number below comes from the new lab
script `lab/falsealarm_review_linux_6e4.py` (add `--list` for every file). It reads the records of the 0.4.0 re-scan
(4,233 analyzed files, now with exports, sections, indicator values and ELF facts). **Self-check first:** the
product's attention rule, applied to each record's saved findings with the installed pack's "alone is enough" flags,
reproduces the recorded attention of **4,233 of 4,233** files. The `high_entropy_section` note, recomputed from the
saved sections, matches on 4,232 files. The one left (`libsoxr.so.0.1.2`, `.rodata`) is a rounding edge: saved as
7.2, the true value is just below the limit, and the recorded note decides. Judgments (true ability, false alarm)
come from what each program is for, not from reading its source.

### Where the 7 true-ability and 2 unclear files from the old HIGH list are now

| File | Imports | Old (0.3.0) | Now (0.4.0) | Why now |
|---|---|---|---|---|
| `/usr/bin/bash` (true) | 237 | HIGH | **MEDIUM** | `reverse_shell` (high), one kind, too many imports for the compact rule |
| `/usr/bin/perl` (true) | 265 | HIGH | **MEDIUM** | `bind_shell` + `reverse_shell` (one kind, `exec`) |
| `/usr/bin/python3.14` (true) | 545 | HIGH | **LOW** | no shell rule any more: it has no shell path, so S2 stops `bind_shell`; left: odd section name `.PyRuntime` |
| `…/libperl.so.5.40.1` (true) | 267 | HIGH | **MEDIUM** | `bind_shell` + `reverse_shell` |
| `…/libpython3.14.so.1.0` (true) | 551 | HIGH | **LOW** | as `python3.14` (no shell path; `.PyRuntime`) |
| `…/libtcl8.6.so` (true) | 200 | HIGH | **NONE FOUND** | no shell path, so S2 stops `bind_shell`; nothing else |
| `…/libssh.so.4.10.3` (true) | 328 | HIGH | **MEDIUM** | `bind_shell` + `reverse_shell` |
| initramfs `busybox` (unclear) | 254 | HIGH | **MEDIUM** | `reverse_shell` |
| `…/libvulkan_nouveau.so` (unclear) | 622 | HIGH | **NONE FOUND** | no shell path, so S2 stops `bind_shell`; nothing else |

Plain words: 5 of the 9 still show the shell finding at MEDIUM with severity high. The three interpreters without a
shell path (Python ×2, Tcl) **no longer show it at all**. That is the S2 cost on real files. Their ability is real,
but it lives in the scripts they run, not in a fixed shell path. A rule cannot see that from the program.

### L1b: a library that replaces C library functions (`elf.evasion.libc_hooks`, held)

Proposed in 6e-2: imports `dlsym` and exports 3 or more of `readdir`, `readdir64`, `opendir`, `fopen`, `fopen64`,
`open`, `open64`, `stat`, `lstat`, `__xstat`, `accept`, `pam_authenticate`. The rule engine already has the
`export("…")` fact, so this needs **only a rule-pack change**, no product code.

**What the real data shows:**

* 210 files import `dlsym`. Only 6 of them export any hook name: `libeatmydata` (open, open64), `libpam` (pam_authenticate),
  `libsysprof-speedtrack-6` (open64), `libzvbi-chains` (open), gprofng's `libgp-iotrace` (fopen, open, open64,
  readdir) and `libv4l2tracer` (open, open64). Most of these are **preload tools by design**: they are loaded
  in front of a program to watch or change its file calls. That is exactly the technique, used for harmless work.
* `libc.so.6` exports all 12 names but does **not** import `dlsym`. The `dlsym` condition is what keeps the C library out.
* No file has both hooks and the `/etc/ld.so.preload` text (0 of 4,233). The 3 files that mention it (the loader,
  snapd, man-db) import no `dlsym` and export no hook names.
* Export lists are complete for every file except the two `libLLVM` libraries (about 56,000 exports, above the
  scan's cap of 50,000). They import no hook-relevant name, so this does not change any number.

| Variant | Files hit | Attention change (4,233 files) | Verdict on the hits |
|---|---|---|---|
| N = 3 (as proposed) | 1 (`libgp-iotrace`) | NONE FOUND to MEDIUM: 1 | true ability (I/O tracer) |
| **N = 2** | 3 (+ `libeatmydata`, `libv4l2tracer`) | NONE FOUND to MEDIUM: 3 | all 3 true abilities (preload tools) |
| N = 1 | 6 | (not simulated) | + PAM itself, two single-hook shims |

**Something changed since 6e-2:** L1a made `ld_preload` medium. So "hooks plus the preload path gives two high
kinds, so HIGH" **is no longer true**: hooks (high) plus the mention (medium) gives MEDIUM. If that combination
should still be HIGH, it needs its own condition. **Option L1b-c:** a rule `elf.evasion.preload_rootkit`
("alone is enough"): the hook condition **and** the `/etc/ld.so.preload` text. It hits **0** harmless files here.
A hiding library often names that file, because it hides it from `cat` and `ls`. **Not measured on real samples (G7).**

**Cost in detection:**

* With N = 3, a small hider that replaces only `readdir` and `readdir64` is missed. From memory, the well-known
  public example `libprocesshider` does exactly that (**not checked here; G7**). N = 2 catches that shape, and in
  this set it costs 2 more MEDIUM files, both genuine preload tools.
* Hooks under other names (`readdir64_r`, `stat64`, `lstat64`, `fstatat`, `__lxstat`, `unlink`, `kill`, `write`,
  the `pam_*` family) are not counted. Adding names was **not simulated**.
* A hider that avoids `dlsym` (`dlvsym`, raw system calls) is missed.
* A static program cannot be preloaded at all, so G23 does not apply here.

**Guard and test changes if applied:**

* A known-positive example in `tests/test_stage1_capabilities.py` (every rule needs one).
* New guard samples:
  * a hook library (imports `dlsym`, exports `readdir` and `readdir64`): must fire, MEDIUM;
  * the same plus `/etc/ld.so.preload`: HIGH, only if L1b-c is chosen;
  * a wrapper library that exports `open`, `fopen` and `readdir` **without** `dlsym`, like the C library: must not fire;
  * a "mention only" sample (`/etc/ld.so.preload`, no hooks): `ld_preload` medium, hook rule must not fire.
* The `ALONE_IS_ENOUGH_0_4_0` set gains `elf.evasion.preload_rootkit` if L1b-c is chosen.

### N1: split `any.net.sockets` (info, 344 files, 8.1%)

Today any 2 of 10 network imports count, so `socket` plus `send`, or a local (UNIX) socket, reads as "Can make network
connections". **Real data** (the 6e-2 numbers, now with the 5 OpenSSH files):

| Group (from imports) | Files |
|---|---|
| connect: `socket` + `connect` + an address or name function (`getaddrinfo`, `gethostbyname*`, `getnameinfo`, `inet_*`) | 90 |
| connect and accept | 59 |
| accept: `socket` + `bind` + `listen` + `accept*` | 36 |
| `socket` + `connect`, no address function | 77 |
| neither pattern (most often `socket` + `bind`: 19; `connect` + `recv` + `send`: 10) | 82 |

So **"Can connect to other computers": 149**, **"Can accept network connections": 95**, **"Uses socket functions
(local or network; not decided)": 159**. In 33 of the 159 vague files a URL or IP also appears. That still does
not show whether the socket is local or network.

* **Attention change: 0** (all info).
* **Suggested shape:** two new info rules (for example `elf.net.connect`, `elf.net.accept`), and keep
  `any.net.sockets` with the same condition under a more honest title ("Uses socket functions (local or network)").
  No result disappears, and the old tests stay valid. Rule-pack change only.
* **Cost:** a small implant that writes its address straight into the socket structure (no `inet_*` call) gets
  only the vague statement. Our own guard sample `reverse_shell_elf` (socket, connect, dup2, execve) is such a
  file. Many C reverse shells call `inet_addr` or `inet_aton`, but not all. Detection itself does not change.
* **Guard and test changes:** must-fire and must-not-fire tests for the two new rules. `test_reverse_shell_elf`
  keeps `any.net.sockets`. If the title changes, the golden files do not change: they record ids and "why" lines,
  not titles. That needs one check when applying.

### I1: `any.indicators.network` (info, 761 files, 18.0%)

Fires on any URL or IP-like text: **URL only 581, IP only 123, both 57**. In **619** files it is the only rule that fires.

**What the URLs are:** help, licence, bug-report and translation links. Hosts by files: `gnu.org` 171, `launchpad.net` 126,
`translationproject.org` 104, `w3.org` 43 (XML namespaces), `github.com` 41, `bugs.launchpad.net` 24,
`bugs.gnupg.org` 21, `sourceware.org` 20, `freedesktop.org` 19. Also, 69 URL values contain `%` (format text such as
`http://%s/`), and 7 point to localhost. 19 files have more than 20 URLs (only the first 20 are kept).

**What the IPs are** (the first 20 values per file; 9 files have more):

| Range | Values | Files |
|---|---|---|
| looks public, but is an **object identifier** (OID: first number 0 to 2, second below 40, for example `2.5.4.3` = X.509 "common name", `2.5.29.19`, `1.2.3.3`) | 399 | (most of the 79 "public" files) |
| other public | 44 | |
| loopback `127.x` | 66 | 63 |
| private `10/8`, `172.16/12`, `192.168/16` | 52 | 16 |
| `0.0.0.0` | 48 | 48 |
| multicast, broadcast, documentation, link-local | 9 / 7 / 7 / 4 | |

The 44 "other public" are mostly real but harmless: the DNS root servers in DNS tools (`198.41.0.4`, `192.58.128.30` ...),
Google DNS `8.8.8.8` and `8.8.4.4`, and a few version-like values (`13.0.10.0`). Typical IP-only files:
`nslookup`, `dig`, `host` and `chronyc` (only `127.0.0.1`); `ping` and `nc.openbsd` (only `0.0.0.0`).

| Variant | Rule fires on | Change |
|---|---|---|
| today | 761 | |
| (a) special ranges do not count (loopback, `0.0.0.0`, private, link-local, multicast, broadcast, documentation, reserved) | **692** | 69 IP-only files drop |
| (b) = (a) + OID-shaped values do not count | **652** (647 if 5 files with more than 20 IPs also drop) | 109 drop |
| (c) move it out of "what it can do" into an "Addresses found (for lookups)" line | 0 ability lines | 619 files then show no ability at all |

* **Attention change: 0** in every variant (info).
* **This is a product change, not a rule change.** (c) changes `summary.py`. (a) and (b) need a new fact (for example
  `public_ips`) in `capabilities.py`. The indicator extractor stays as it is, so the threat-intelligence list keeps
  **every** value, private ones included.
* **Windows is affected.** The rule's scope is "any". The Windows records have no indicator values, so the effect
  on Windows cannot be simulated. That needs a Windows re-scan with values first, or limiting the change to ELF.
* **Cost:**
  * (a) hides a private address (internal command server, lateral movement) from this one statement. It stays in the
    list, so the summary should say "N private addresses" rather than drop them.
  * (b) also skips real public addresses of that shape (for example `1.1.1.1`) in the statement only.
  * The idea from 6e-2 to skip values "directly after `v`" cannot be checked from the saved values. The extractor already
    skips values with "version" in the 16 characters before them.
* **Guard and test changes:**
  * `test_not_a_program` (a URL) is unchanged by (a) and (b); (c) changes it.
  * The known-positive example (`urls 1, ips 0`) stays for (a)/(b).
  * New tests: `127.0.0.1` alone and `2.5.4.3` alone must not fire; `8.8.8.8` must fire.

### ELF structure notes: what the new records show

**Facts** (4,233 files):

| Fact | Values |
|---|---|
| machine | x86-64 3,930; x86 (i386) 303 (299 GRUB i386 modules and tools, 3 `vdso32`, 1 kexec-tools file) |
| byte order | little 4,233. **No big-endian, ARM or MIPS file: G1 is still tested on hand-built samples only** |
| type | DYN (library or PIE) 3,873; REL (object file) 308; EXEC 52 |
| stripped | yes 3,865; no 368 (298 GRUB, 28 `/usr/lib/debug`, 24 `linux-tools`, a few others) |
| linking | dynamic 3,911; static 322, but 308 of these are object files. **Static programs: 14** (`busybox`, `klibc`, snap tools, `rtla` and `acpidbg` ×3, GRUB `kernel.img`, `kexec_test.static`, klibc `gunzip`) |
| no imports | 61: the 14 static programs, 33 klibc programs, 6 `vdso` images, the loader, `ldconfig`, object files (G23) |
| unfinished parser steps | 0 files (G17/G18 never triggered on Linux) |

**Structure notes that fired (files):** `odd_section_name` 515, `high_entropy_section` 84,
`writable_executable_section` and `writable_executable_segment` 1 (both GRUB `kernel.img`, a 32-bit boot image:
expected). **Notes that never fired** on 4,233 harmless files: missing section table, executable stack, entry point
outside or not executable, UPX, overlay, text relocations, risky RPATH/RUNPATH. They cost nothing in this set, so they
should stay as they are.

**`high_entropy_section` (MEDIUM, 84 files). All 84 are on non-executable sections:** `.rodata` 54, `.data` 10,
`.gnu.hash` 7 (a hash table looks random by nature), and about 22 `.gresource.*` sections (compressed GLib resource bundles).
These are printer-driver and code-page tables, voices, crypto constants and compressed resources. The **highest
entropy of any executable section** (4 KiB or more) is **6.83** (`libdav1d` `.text`), far below the limit of 7.2.

| Variant (product change in `elf.py`) | Attention (4,233) | Cost |
|---|---|---|
| today | MEDIUM 148, LOW 513, NONE FOUND 3,572 | |
| E1: only executable sections count (like Windows P2 for the packed rule) | MEDIUM **64**, LOW 549, NONE FOUND 3,620 (84 change) | an encrypted payload or config in `.rodata`/`.data` gives nothing |
| **E2: non-executable sections give a low note** | MEDIUM **64**, LOW 597, NONE FOUND 3,572 (84 MEDIUM to LOW) | the same file gives LOW, still listed |

Packed programs without a section table are checked through their segments (`high_entropy_segment`). That check is unchanged.

**`odd_section_name` (low, 515 files; in 456 files it is the only reason for LOW). 110 different names:**
* GRUB module sections `.module_license`, `.modname` and `.moddeps` (about 300 files, mostly object files).
* Program-chosen names that are plain C identifiers: systemd's `SYSTEMD_STATIC_DESTRUCT` (52) and
  `SYSTEMD_BUS_ERROR_MAP`, PipeWire's `spa_log_topic` (32), `protodesc_cold`. A program names its own section
  this way so the linker gives it start and stop markers. It is a normal technique.
* Toolchain names missing from our list: `.relro_padding` (newer linkers), `rodata.cst32`, `.note`, `.probes`,
  `.altinstructions`, and GLib's `.gresource.*`.

| Variant (product change in `elf.py`; attention MEDIUM never changes, low note only) | Files keeping the note | LOW / NONE FOUND |
|---|---|---|
| today | 515 | 513 / 3,572 |
| O1: skip object files (REL) | 216 | 228 / 3,857 |
| O1 + toolchain names | 138 | |
| O1 + C-identifier names | 114 | 139 / 3,946 |
| O1 + both | 33 | 81 / 4,004 |

* Left after "O1 + both": `.module_license` in GRUB's own tools 16, `.modinfo` in VMware Tools plugins 8,
  `.dep-v0` (sudo-rs) 3, `.PyRuntime` 2, JavaScriptCore `__DATA,…` 2, `.noinstr.text` 1, `.AsyncioDebug` 1.
* **Cost:**
  * O1: kernel modules (`.ko`) are also object files. They are not scanned today (stored compressed), but a future
    module scan would lose this note. The check could be limited to programs and shared libraries.
  * The C-identifier step is the broadest: any program, including malware, may name a section `payload` and lose
    this low note.
  * The toolchain names are the narrowest.

**Is an ELF structure rule needed?** **No new alarm rule, in my view.** In this set the strong structure signs (no
section table, UPX, W+X, odd entry point, overlay) were quiet, and the noise comes from two over-eager notes. A
package that fits the data:
* E2;
* O1 limited to object files that are not kernel modules, or simply O1;
* the toolchain names, without the C-identifier step;
* plus L1b with N = 2.

Simulated together: **HIGH 0, MEDIUM 67, LOW 257, NONE FOUND 3,909** (427 files change: 340 LOW to NONE FOUND, 84 MEDIUM
to LOW, 3 NONE FOUND to MEDIUM through L1b; 138 files keep an odd-name note). N1 and I1 do not move attention.

**Not covered by this review:**
* Real Linux malware (G7). Every cost above is reasoned, not measured.
* Exports of statically linked files (they have none to compare).
* Windows effects of I1.
* Any folder outside `/usr/bin`, `/usr/sbin` and `/usr/lib`.

**Owner decides.** Decisions needed:
* L1b: N = 2 or 3, and with or without L1b-c;
* N1: as suggested, or not;
* I1: (a), (b), (c), and Windows first or ELF only;
* E1 or E2;
* which O-steps.

E and O, and I1, are product changes (`elf.py`, `capabilities.py`, `summary.py`), so they need tests first and a
tool-version note. L1b and N1 are rule-pack changes (0.5.0).

## 6e-5: what was applied (owner decision 2026-12-12)

**Applied:** L1b with **2** hook functions plus the combined rule (L1b-c), N1, and E2 (lower, not drop).
**Held:** I1. **Not applied yet:** the odd-section-name steps. Rule pack **0.5.0** (frozen 0.4.0 in
`lab/rule_packs_0.4.0`), plus one ELF parser change.

| Change | What it does |
|---|---|
| `elf.evasion.libc_hooks` (new, high, not alone) | imports `dlsym` and exports 2 or more of the 12 names |
| `elf.evasion.preload_rootkit` (new, high, **alone is enough**) | the same plus the text `/etc/ld.so.preload` |
| `elf.net.connect`, `elf.net.accept` (new, info) | "Can connect to other computers", "Can accept network connections" |
| `any.net.sockets` | same condition, title "Uses socket functions (local or network; not decided)" |
| ELF parser: `high_entropy_section` | low note on a section that is not executable; executable sections keep the medium note |

The `libprocesshider` remark from 6e-4 was not used as a reason. The two-function limit rests on the hand-built
guard sample `readdir_hook_lib_elf` (only `readdir` and `readdir64`), which must reach MEDIUM.

* **Tests first:** 316 tests, 49 failures and 1 error on the old code (`docs/oracle/g6-6e5-tests-first-2026-12-12.txt`).
  After the changes: 316 pass. Two errors after the change were mistakes in the new test file (it read `condition`
  and `scope` from the compiled rules, which do not keep them). It now reads them from the rule files, same checks.
* **Guard (38 samples):** only the 3 approved changes. `readdir_hook_lib_elf` NONE FOUND to MEDIUM,
  `preload_rootkit_elf` MEDIUM to HIGH, `rodata_noise_elf` MEDIUM to LOW. `code_noise_elf` (high-entropy `.text`)
  stays MEDIUM, and `hook_wrapper_no_dlsym_elf` (exports the names, no `dlsym`) stays NONE FOUND.
* **Unchanged:**
  * the frozen 0.1.0 to 0.4.0 give their recorded results;
  * 0.5.0 gives 0.4.0's results for every Windows and any-file rule (`windows.json` byte-identical; in
    `common.json` only the title and description of `any.net.sockets`);
  * `pe.py` is untouched, and the pefile six-file check is still 142/144;
  * `build_elf` without the new `rodata` option builds old samples byte for byte.
* **Real pack and parser on the saved Linux records** (`lab/falsealarm_review_linux_6e4.py --replay-0-5-0`): HIGH 0,
  MEDIUM 67, LOW 597, NONE FOUND 3,569. 87 files change (84 MEDIUM to LOW, 3 NONE FOUND to MEDIUM: `libeatmydata`,
  gprofng's `libgp-iotrace`, `libv4l2tracer`). 0 files differ from the simulation. Connect 149, accept 95, combined rule 0.

## 6e-5 re-scan: rule pack 0.5.0 on the real files (2026-12-12)

Run over ssh in the same Ubuntu VM from the zip of commit `68b589f` (autocrlf off, 159 files, no CR bytes, SHA-256
`25c25a58…63113`, verified on the VM). Written only inside `~/forensicsre-6e3` (new folders `src-6e5`, `out-6e5`;
temporary files in `tmp`); no sudo, no installing, no scanned file run. Outputs: `docs/oracle/linux-6e5/`; raw records
`lab/out/falsealarm-linux-0.5.0.jsonl` (51.2 MB, git-ignored, SHA-256 `06bfaf0a…5658` on both sides).

* **Tests on Ubuntu:** 316, OK. **readelf:** 63/63, same SHA-256 as before. **Scan self-check:** 18 passed, 0 failed.
* **Scan:** 4,234 candidates, 4,233 analyzed, 1 could not be opened (the same root-only netplan YAML), **0 crashed**, 2.9 min.

| Attention | Simulation (6e-5 replay) | Real re-scan |
|---|---|---|
| HIGH | 0 | **0** |
| MEDIUM | 67 | **67** |
| LOW | 597 | **597** |
| NONE FOUND | 3,569 | **3,569** |

* **No difference:** all 4,233 files have the same content as in the 0.4.0 re-scan, and every one got exactly its
  simulated level. Compared with the 0.4.0 re-scan, 87 files changed level: 84 MEDIUM to LOW (E2), 3 NONE FOUND to MEDIUM.
* **`elf.evasion.libc_hooks` fired on exactly 3 files**, all preload tools by design (true abilities):
  `libeatmydata.so.1.3.0` (exports `open`, `open64`), gprofng's `libgp-iotrace.so` (`readdir`, `fopen`, `open`,
  `open64`) and `libv4l2tracer.so` (`open`, `open64`). Each is MEDIUM.
* **`elf.evasion.preload_rootkit` fired on no real file.** That shows it is quiet on harmless files, not that it
  catches real rootkits (G7).
* `elf.net.connect` 149 files, `elf.net.accept` 95. All 94 `high_entropy_section` notes (84 files) are now low: no
  harmless file has a high-entropy code section.

## 6e-6: odd section names, what was applied (2026-12-12)

Owner decision: apply O1 (only for object files that are **not** kernel modules) and the toolchain names; do **not**
apply C-identifier names; I1 still held. This is **product code**, not a rule-pack change: the check lives in the ELF
parser, `forensicsre/engines/binary/elf.py` (`KNOWN_SECTIONS`, `KNOWN_SECTION_PREFIXES`, new
`KERNEL_MODULE_SECTIONS`, and the `names_checked` gate in `_find_anomalies`). Rule pack 0.5.0 is unchanged; tool
version unchanged.

* **O1:** an object file (ELF type REL) without a `.modinfo` or `.gnu.linkonce.this_module` section gets no
  `odd_section_name` note. A kernel module is recognised **only by those sections** (structure); the parser never
  sees the file name or path. Text such as "modinfo" inside a section does not count (test).
* **Toolchain names:** `.relro_padding`, `.note`, `.probes`, `.altinstructions`, `.altinstr_replacement`, and the
  prefixes `rodata.cst` and `.gresource.` are normal names. Near misses such as `.gresource`, `.notes`,
  `.relro_padding2` still get the note (test).
* **Not applied:** C-identifier names. `payload`, `SYSTEMD_STATIC_DESTRUCT` and similar still get the note (tests and
  guard sample `payload_section_elf`).
* No allow-list of file names, paths or hashes is used.

Tests first: new `tests/test_g6_odd_names_6e6.py`, golden `tests/data/golden_rules_6e6.json` (installed 0.5.0,
written before the change), `build_elf(extra_sections=...)` (old samples byte-identical), guard samples
`object_odd_name_elf` (LOW to NONE FOUND), `toolchain_names_elf` (LOW to NONE FOUND), `kernel_module_odd_name_elf`
(stays LOW) and `payload_section_elf` (stays LOW). On the old code: 327 tests, **14 failures**
(`docs/oracle/g6-6e6-tests-first-2026-12-12.txt`); after the change **327 OK**.

Proofs: (1) guard 42 samples, only the 2 approved changes; (2) golden: frozen 0.1.0 to 0.4.0 and installed 0.5.0 give
the recorded results (Windows and any-file results included), rule files and `pe.py` identical to `68b589f`, pefile
six-file check 142/144; (3) `lab/falsealarm_review_linux_6e4.py --replay-6e6` runs the real parser check on the saved
0.5.0 records: self-check 4,233/4,233; simulation and real both **HIGH 0, MEDIUM 67, LOW 257, NONE FOUND 3,909**,
0 files differ; 340 files LOW to NONE FOUND; the note stays on 138 files.

No kernel module was in the scanned folders (`.ko` files live in `/usr/lib/modules`, not scanned), so the kernel-module
safeguard is tested only on hand-built samples. Eight VMware Tools files have a `.modinfo` section but are shared
objects (DYN), so O1 does not touch them.

## 6e-6 re-scan: the 6e-6 parser on the real files (2026-12-12)

Run over ssh in the same Ubuntu VM from the zip of commit `67a95e5` (autocrlf off, 170 files, no CR bytes, SHA-256
`4a9f9af5…9e15`, verified on the VM). Written only inside `~/forensicsre-6e3` (new folders `src-6e6`, `out-6e6`;
temporary files in `tmp`, empty afterwards); no sudo, no installing, no scanned file run. Outputs:
`docs/oracle/linux-6e6/`; raw records `lab/out/falsealarm-linux-0.5.0-6e6.jsonl` (git-ignored, SHA-256 `c0ab8a7a…012e`
on both sides; the 6e-5 records are kept under their old name).

* **Tests on Ubuntu:** 327, OK. **readelf:** 63/63, same SHA-256 as before. **Scan self-check:** 18 passed.
* **Scan:** 4,234 candidates, 4,233 analyzed, 1 could not be opened (the same root-only netplan YAML), **0 crashed**, 3.3 min.

| Attention | Simulation (`--replay-6e6`) | Real re-scan |
|---|---|---|
| HIGH | 0 | **0** |
| MEDIUM | 67 | **67** |
| LOW | 257 | **257** |
| NONE FOUND | 3,909 | **3,909** |

* **No difference:** all 4,233 files have the same content as in the 6e-5 re-scan and every one got exactly its
  simulated level. No file changed in its rules or in any note other than `odd_section_name`; exactly 340 files moved
  LOW to NONE FOUND.
* **The note stays on 138 files.** Most frequent remaining names: `SYSTEMD_STATIC_DESTRUCT` (52 files),
  `spa_log_topic` (32), `.module_license` (16), `.modinfo` (8, the VMware Tools shared objects), `SYSTEMD_BUS_ERROR_MAP`
  (4). Most are program-chosen C-identifier names, the accepted cost of not applying that step.
* **Object files:** none of the 308 keeps the note; none of them has a kernel-module section. The 3 files under
  `/usr/lib/modules` that keep the note are not object files.
* **No real kernel module was scanned** (`.ko` files are outside the scanned folders), so the kernel-module safeguard
  is tested only on hand-built samples.
* I1 is still held.

---

## Generated report from the Ubuntu run (`docs/oracle/linux-6e/FALSE_ALARMS_linux-0.3.0.md`, unchanged)

Gap **G6**, checkpoint 6e, Linux part: **measure only, no rule changed.** Lab script: `lab/falsealarm_scan.py`.

All files here are harmless Linux system files, so every hit below is a false alarm or a true but harmless ability (for example a network library really can make network connections). **This measures noise only. It does not show that the rules catch real malware (that is G7).**

### Setup

* Tool version 0.1.0; packs: capabilities-core 0.3.0, starter-guides 0.1.0
* Folders (with subfolders, links and junctions not followed): `/usr/bin`, `/usr/sbin`, `/usr/lib`
* File kinds: (ELF magic, any name)
* Selection (links, hard links, non-ELF files): hard_link_already_counted 127, link_broken 1, link_not_elf 2780, link_not_to_a_file 8, link_outside_folders 86, link_to_counted_file 1453, links_seen 4328, not_elf 36156, unreadable_kept_as_candidate 1
* Platform linux, Python 3.14.4
* Same steps and limits as `run.py analyze`: read-only, files over 256 MiB not analyzed, strings and rules read the first 64 MiB, 10 s time limit per step. Run as a normal user (no administrator rights).
* Started 2026-12-12 03:53:11, took 3.5 minutes.

### Files

| | Files |
|---|---|
| Candidate files found | 4229 |
| Could not be opened (no permission or in use) | 1 |
| Too large (over 256 MiB, not analyzed) | 0 |
| Crashed (should be 0) | 0 |
| **Analyzed** | **4228** |
| of these: could not be parsed as a program | 0 |
| of these: rule matching stopped early (size or time limit) | 4 |
| Folders that could not be listed | 0 |

File types among the analyzed files: elf 4228.

Percentages below are out of the analyzed files.

### Attention level across all analyzed files

| Attention | Files | Percent |
|---|---|---|
| HIGH | 41 | 1.0% |
| MEDIUM | 127 | 3.0% |
| LOW | 505 | 11.9% |
| NONE FOUND | 3555 | 84.1% |

Attention comes from the highest capability severity and from structure anomalies (see `forensicsre/engines/binary/summary.py`): high or critical rule gives HIGH; a medium rule or a medium/high anomaly gives MEDIUM; a low rule or any other anomaly gives LOW.
Of the 505 LOW files, 451 are LOW only because of a structure anomaly (no low-severity rule fired).

### Capability rules

Sorted by severity, then by percent of files hit. Rules that never fired are listed too.

| Rule | Title | Severity | Files hit | Percent | Examples |
|---|---|---|---|---|---|
| `elf.exec.bind_shell` | Can open a port that hands out a command shell (bind shell) | high | 33 | 0.8% | `/usr/bin/rsync`<br>`/usr/bin/ssh-agent`<br>`/usr/bin/btmon` |
| `elf.exec.reverse_shell` | Can give a remote computer a command shell (reverse shell) | high | 16 | 0.4% | `/usr/bin/btmon`<br>`/usr/bin/bash`<br>`/usr/bin/perl` |
| `elf.persist.ld_preload` | Mentions /etc/ld.so.preload (can force its code into every program) | high | 3 | 0.1% | `/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2`<br>`/usr/lib/snapd/snapd`<br>`/usr/lib/man-db/libman-2.13.1.so` |
| `any.impact.cryptominer` | Contains signs of a cryptocurrency miner | high | 0 | 0.0% |  |
| `any.impact.delete_backups` | Contains commands that delete backups or switch off Windows recovery | high | 0 | 0.0% |  |
| `win.credentials.lsass_dump` | Can copy the memory of LSASS (where Windows keeps log-on secrets) | high | 0 | 0.0% |  |
| `win.evasion.clear_event_logs` | Contains commands that clear Windows event logs | high | 0 | 0.0% |  |
| `win.impact.ransomware_pattern` | Has the building blocks of ransomware (encrypt + list files + delete backups or ransom note) | high | 0 | 0.0% |  |
| `win.inject.apc` | Can inject code by queuing it to another program's thread (APC) | high | 0 | 0.0% |  |
| `win.inject.hollowing` | Can replace the code of another program while it starts (process hollowing) | high | 0 | 0.0% |  |
| `win.inject.remote_thread` | Can inject code into another running program | high | 0 | 0.0% |  |
| `win.privilege.uac_bypass` | Contains a known trick to skip the Windows UAC prompt | high | 0 | 0.0% |  |
| `elf.credentials.shadow` | Mentions /etc/shadow (where Linux keeps password hashes) | medium | 28 | 0.7% | `/usr/bin/busybox`<br>`/usr/bin/chage`<br>`/usr/bin/chfn` |
| `any.embedded.windows_program` | Contains another Windows program inside it | medium | 11 | 0.3% | `/usr/bin/grub-mkstandalone`<br>`/usr/bin/grub-mknetdir`<br>`/usr/bin/bpftrace` |
| `elf.persist.cron` | Mentions cron job locations (can schedule itself) | medium | 3 | 0.1% | `/usr/bin/busybox`<br>`/usr/bin/crontab`<br>`/usr/sbin/cron` |
| `elf.persist.ssh_keys` | Mentions SSH authorized_keys (can add a log-in key) | medium | 3 | 0.1% | `/usr/bin/seahorse`<br>`/usr/lib/snapd/snapd`<br>`/usr/lib/systemd/system-generators/systemd-ssh-generator` |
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
| `any.indicators.network` | Contains web addresses or IP addresses | info | 758 | 17.9% | `/usr/bin/gnucsplit`<br>`/usr/bin/gnubasenc`<br>`/usr/bin/update-mime-database` |
| `any.net.sockets` | Can make network connections | info | 340 | 8.0% | `/usr/bin/nstat`<br>`/usr/bin/ssh-keygen`<br>`/usr/bin/hwctl` |
| `win.collect.clipboard` | Can read the clipboard | info | 0 | 0.0% |  |
| `win.crypto.api` | Uses Windows encryption functions | info | 0 | 0.0% |  |
| `win.discovery.files` | Can list files and folders | info | 0 | 0.0% |  |
| `win.discovery.processes` | Can list running programs | info | 0 | 0.0% |  |
| `win.exec.powershell_mention` | Mentions PowerShell and can start programs | info | 0 | 0.0% |  |
| `win.net.http` | Can talk to web servers (HTTP) | info | 0 | 0.0% |  |
| `win.net.sockets` | Can make network connections | info | 0 | 0.0% |  |

### Structure anomalies (from the ELF parser)

These are not rules, but they also raise the attention level. Counted once per file (a file with three odd sections counts once; the 2026-12-10 first version counted sections).

| Anomaly | Severity | Files hit | Percent | Examples |
|---|---|---|---|---|
| `high_entropy_section` | medium | 84 | 2.0% | `/usr/bin/gnome-font-viewer`<br>`/usr/bin/foo2lava`<br>`/usr/bin/foo2hp` |
| `writable_executable_section` | medium | 1 | 0.0% | `/usr/lib/grub/i386-pc/kernel.img` |
| `writable_executable_segment` | medium | 1 | 0.0% | `/usr/lib/grub/i386-pc/kernel.img` |
| `odd_section_name` | low | 515 | 12.2% | `/usr/bin/gnome-font-viewer`<br>`/usr/bin/vmware-checkvm`<br>`/usr/bin/yelp` |

### Rule matching stopped early

4 files: 4 because they are over 64 MiB (only the start is searched), 0 because the 10-second time limit ran out (typical size of these files: 132.1 MiB; 2 files were analyzed at once, which slows each one). Their rule results are partial: some hits may be missing, so the counts above are a lower bound for these files. (Seconds below are for all steps together; each step has its own 10-second limit.)

* `/usr/lib/x86_64-linux-gnu/libLLVM.so.22.1` (142.7 MiB, 19.255 s)
* `/usr/lib/x86_64-linux-gnu/libLLVM.so.21.1` (132.1 MiB, 19.581 s)
* `/usr/lib/x86_64-linux-gnu/libwebkit2gtk-4.1.so.0.21.10` (90.1 MiB, 13.44 s)
* `/usr/lib/x86_64-linux-gnu/libwebkitgtk-6.0.so.4.16.10` (89.2 MiB, 13.642 s)

### Limits of this measurement

* One Linux VM, one day's system files. Other distributions (Debian, G13) and other Linux folders are not measured.
* 0 folders could not be listed without administrator rights, so their files were not seen at all.
* A hit is counted per file, not per finding; one file can hit many rules.
* Hits are not reviewed one by one yet. Some may be true, harmless abilities rather than mistakes. Review and tuning are checkpoint 6b.
* Harmless files only. Nothing here says how well the rules find malware (G7).

