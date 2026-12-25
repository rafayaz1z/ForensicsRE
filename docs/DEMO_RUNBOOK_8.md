# Demo runbook, scenario 8 (new evidence types)

This file belongs to `docs/DEMO_RUNBOOK.md` and is written in the same way. It shows what the branches `img-01`, `net-01`, `copy-01`, `find-01` and `win-01` added.

**Before the demo:** the Ubuntu VM must be running (steps 11 to 13 need it; the other steps do not). Type the commands in PowerShell in the
project folder. A case name works once only: for a second try use another ending than `-LIVE`, also in steps 12 and 13.

**One-command check:** `py -3.14 lab/demo_run.py 8` and, through the GUI, `py -3.14 lab/demo_run.py gui-8`. Both print `PASS` or `FAIL`.

## Scenario 8: new evidence types (about 5 s of commands)

Story (made up): a USB stick was copied into an E01 file, and the network was recorded. A plan called LANTERN-7 is on the stick. Was it sent
somewhere? All files were made by our own scripts (`lab/demo8/build.py`): `stick.E01` (24 MiB disk, 171 KB) and `traffic.pcap` (our own servers in
a network that existed only inside one program). Names end in `.invalid`: such addresses cannot exist.

**Commands: copy from here, one line at a time:**

```
py -3.14 run.py init --case-id DEMO-P8-LIVE --examiner "Your name" --title "New evidence types" --authorized  # step 1
py -3.14 run.py copy --case DEMO-P8-LIVE --source lab\demo8\stick.E01 --dest cases\DEMO-P8-LIVE\work\stick-copy.E01  # step 2
py -3.14 run.py evidence add cases\DEMO-P8-LIVE\work\stick-copy.E01 --case DEMO-P8-LIVE  # step 3
py -3.14 run.py analyze --case DEMO-P8-LIVE --evidence E001  # step 4
py -3.14 run.py finding show --case DEMO-P8-LIVE F0004  # step 5
py -3.14 run.py evidence add lab\demo8\traffic.pcap --case DEMO-P8-LIVE  # step 6
py -3.14 run.py analyze --case DEMO-P8-LIVE --evidence E002  # step 7
py -3.14 run.py finding show --case DEMO-P8-LIVE F0010  # step 8
py -3.14 run.py search --case DEMO-P8-LIVE --text LANTERN-7 --pattern "[a-z]+@demo[.]invalid"  # step 9
py -3.14 run.py evidence verify --case DEMO-P8-LIVE  # step 10
py -3.14 lab\demo8\to_vm.py  # step 11
ssh forensicsre-vm 'cd par2/show8 && sed -e s/$USER/NAME-HIDDEN/g -e s/$HOSTNAME/COMPUTER-HIDDEN/g <(python3 run.py init --case-id DEMO-P8-LIVE --examiner Demo --authorized; python3 run.py collect --case DEMO-P8-LIVE --yes)'  # step 12
ssh forensicsre-vm 'cd par2/show8 && python3 run.py custody verify --case DEMO-P8-LIVE'  # step 13
py -3.14 run.py custody verify --case DEMO-P8-LIVE  # step 14
py -3.14 run.py report --case DEMO-P8-LIVE --share  # step 15
```

The table gives the expected lines. **Do not copy its commands:** they keep the name `DEMO-P8`, because `lab/demo_run.py 8` and a test read them.

| # | Command | Time | Expected lines |
|---|---|---|---|
| 1 | `py -3.14 run.py init --case-id DEMO-P8 --examiner "Your name" --title "New evidence types" --authorized` | 0.2 s | `Case DEMO-P8 created ...`, `Authorization recorded in the custody log.` |
| 2 | `py -3.14 run.py copy --case DEMO-P8 --source lab\demo8\stick.E01 --dest cases\DEMO-P8\work\stick-copy.E01` | 0.2 s | `SHA-256: b2b8e1c8...06494e66`, `Unreadable sectors: none`, `Second read: source and copy are equal.` |
| 3 | `py -3.14 run.py evidence add cases\DEMO-P8\work\stick-copy.E01 --case DEMO-P8` | 0.2 s | `E001 added`, `sha256 b2b8e1c8...06494e66` |
| 4 | `py -3.14 run.py analyze --case DEMO-P8 --evidence E001` | 0.5 s | `disk (the content is a disk image)`, `Container: E01, 1 segment file`, `768 of 768 chunks read and their checksums fit.`, `Stored hash: MD5 matches the data.`, `FAT volume in partition MBR 1: FAT16`, `NTFS volume in partition MBR 2` |
| 5 | `py -3.14 run.py finding show --case DEMO-P8 F0004` | 0.2 s | `"/draft.txt": 80 bytes, first cluster 4`, `recovery possible (confidence low)` |
| 6 | `py -3.14 run.py evidence add lab\demo8\traffic.pcap --case DEMO-P8` | 0.2 s | `E002 added`, `sha256 f035d5aa...23f021c` |
| 7 | `py -3.14 run.py analyze --case DEMO-P8 --evidence E002` | 0.2 s | `network (the content is a network recording)`, `Network recording read: 32 packets, 4 connections`, `DNS names in the recording: 2 names asked for`, `HTTP requests in the recording: 2 to 2 hosts` |
| 8 | `py -3.14 run.py finding show --case DEMO-P8 F0010` | 0.2 s | `POST files.demo.invalid /upload/plan.txt?token=[hidden]` |
| 9 | `py -3.14 run.py search --case DEMO-P8 --text LANTERN-7 --pattern "[a-z]+@demo[.]invalid"` | 0.6 s | `text "LANTERN-7": 7 hits`, `/draft.txt, byte 34; image byte 1,103,906; free space, where a deleted file was`, `/plans/plan.txt`, `traffic.pcap, byte 10,553`, `courier@demo.invalid`, `Not found does not mean that it is not there` |
| 10 | `py -3.14 run.py evidence verify --case DEMO-P8` | 0.2 s | `E001  OK        fingerprints match`, `E002  OK        fingerprints match` |
| 11 | `py -3.14 lab\demo8\to_vm.py` | 1.2 s | `The tool is in the VM: ... files and folders in ~/par2/show8` |
| 12 | `ssh forensicsre-vm 'cd par2/show8 && sed -e s/$USER/NAME-HIDDEN/g -e s/$HOSTNAME/COMPUTER-HIDDEN/g <(python3 run.py init --case-id DEMO-P8 --examiner Demo --authorized; python3 run.py collect --case DEMO-P8 --yes)'` | 0.8 s | `Case DEMO-P8 created`, `This lists what is running on this computer now.`, `Ubuntu 26.04.1 LTS`, `processes: /proc/PID/stat, cmdline and exe of every process`, `Finding saved: F0001` |
| 13 | `ssh forensicsre-vm 'cd par2/show8 && python3 run.py custody verify --case DEMO-P8'` | 0.6 s | `OK: chain intact (4 entries)` |
| 14 | `py -3.14 run.py custody verify --case DEMO-P8` | 0.2 s | `OK: chain intact (14 entries)` |
| 15 | `py -3.14 run.py report --case DEMO-P8 --share` | 0.3 s | `Report R0001 saved in ...` |

**What to say** (one plain sentence for each step, same numbers):

1. "This is a new case, and the tool writes down that we have permission."
2. "We never work on the original: the tool copies it, reads both files again, and they are equal."
3. "The copy goes into the case, and it has the same fingerprint as the original."
4. "E01 is the box that many forensic programs use for a disk; our own reader opens it, checks every piece, and finds two file systems inside."
5. "One file on this stick was deleted, but its name is still there."
6. "The second piece of evidence is a recording of network traffic."
7. "The tool sees by the content that this is a recording, and lists who talked to whom."
8. "Something was sent to files.demo.invalid, and the tool hides the secret token on purpose."
9. "One search over everything: the same word is in a normal file, in the deleted file, and in the network recording."
10. "After all this work, both pieces of evidence are still unchanged."
11. "The next part must run on the computer that we examine, so I send the tool to my Linux test machine."
12. "This machine is still switched on, so we list what would be lost when it is switched off; the tool only reads, and it says what it touched."
13. "The collection has its own custody log, on the machine where it was made."
14. "Every step of our case is in the custody log, and nobody has changed it."
15. "And this is the report, with what we found and what we did not check."

**Say (limits):**

- "The tool lists names and connections. It does not say who sent the plan, or why."
- "Not found does not mean that it is not there: packed and encrypted files are not searched."
- "The copier was tested only with image files like this one, never with a real disk."
- "The live list shows one moment. Programs and connections come and go, so two lists seldom agree fully. It is not a copy of the memory."

**About steps 11 to 13:** the collector runs only in the Ubuntu VM, never on this PC. `sed` replaces the name of the VM's user and of the VM on the
screen. The full list stays in the VM (`~/par2/show8/cases/...`); do not open it in front of people, it holds real names.

**Likely questions:**

- *Why does the search show seven hits?* "Four are in the evidence: three on the stick, one in the recording. Three are in copies that the analysis saved, and the line says 'extracted copy'."
- *Is the deleted file proved to be the one that was sent?* "No. The same words are in both. That is a strong hint to look further, not more."
- *Why is the token hidden?* "A report travels. The secret stays only in the evidence."

**If this fails:** steps 11 to 13 fail when the VM is off: say so, and go on with step 14. "Already exists" means that the case name was used before.
Another SHA-256 in step 2 or 6 means another file: compare with `lab/demo8/files.sha256`.

## The same in the GUI

`py -3.14 run.py serve --gui`, then create the case on the home page. The new pages are in the left menu:

| Page | What to do | What you see |
|---|---|---|
| **Copy evidence** | full path of `lab\demo8\stick.E01`, name `stick-copy.E01`, **Copy and check** | "Second read: source and copy are equal"; back on the page: both fingerprints and the button **Add as evidence** |
| **Analyze** | Evidence E001, **Analyze** | the add-on Disk images is chosen by content |
| **Network recordings** | first add `traffic.pcap` on the Evidence page; then choose **E002** and press **Read the recording** | connections; choose the list HTTP requests or DNS |
| **Search** | text `LANTERN-7`, **Search** | every place with the word marked, and below it what was not searched |

The live collector has no page: it would list this PC.
