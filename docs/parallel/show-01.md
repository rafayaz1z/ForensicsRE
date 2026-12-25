# show-01: the new parts in the demo (2026-12-22, on win-01)

## What is new
- **Demo scenario 8** "New evidence types": `docs/DEMO_RUNBOOK_8.md` (15 steps: command, expected text, one sentence to say). `lab/demo_run.py 8` and `gui-8`.
- **Its files**, made by `lab/demo8/build.py` in the Ubuntu VM: `stick.E01` (24 MiB, FAT16 and NTFS) and `traffic.pcap` (our own servers in a network namespace).
- **The live collector runs only in the VM.** `lab/demo8/to_vm.py` sends the tool there. The VM is named after its owner, so `sed` hides that name on the screen.
- **GUI:** the pages Copy evidence, Search and Network recordings (`forensicsre/web/gui_evidence.py`). Same rules as the other pages: no scripts, token on every action, every button builds one run.py command.

## The tenth row (Windows collector oracle)
In run 2 one of four runs showed 10 differing rows instead of 9, and the row was not saved.
- Repeated 22 times with the rows saved: 12 on a quiet PC, 10 while short programs came and went. Always the same 9 rows.
- Then something was started and stopped exactly between the two lists of the tool: a program gives 1 row more (10), a UDP socket 1 (10), a TCP connection 3 (12). Without it: 9.
- So a program or socket that lives only between the two reads is enough for a tenth row, and the collector is right to list it. No bug was found. **The row of run 2 itself is lost, so this is the likely cause, not a shown one.**
- `lab/oracle_live.py` now lists a second time at the end, counts such rows as "gone again", and keeps the rows with `--save FILE` (personal data: only in a folder that git ignores).
- The collector says this limit in its finding now: the parts are read one after another, and two lists seldom agree fully.

## Limits
- The steps in the VM need the running VM. They are no GUI steps; the collector has no page because it would list the PC of the presenter.
- The full list of the collector stays in the VM and holds real names.
- The GUI copies files only, and only into the work folder of the case. Devices are refused. Other places: `run.py copy`.
- The search page runs in the background job like all others; Cancel works only at the next printed line, so a long search ends by its time limit.
- The network page shows the lists of the work file (at most 50,000 rows each).
- `docs/gui/` has no pictures of the new pages yet.
- The older runbook does not mention scenario 8 (the order said not to edit it).

## Tests
`tests/test_gui_08.py` 7, `tests/test_demo_8.py` 7. Full suites, 0 failed, 3 workers: Windows 11 2,692 run, 9 skipped (533 s, two parts); Ubuntu 26.04.1 2,692 run, 3 skipped (251 s).

| Demo (Windows 11) | Result | Time |
|---|---|---|
| 1, 2, 3 | PASS | 36, 37, 43 s |
| 4, 4b, 5, 6 | PASS | 4, 2, 18, 15 s |
| 7-offline | PASS | 13 s |
| **8** | PASS, 3 times | **5 s** |
| gui-1, gui-2, gui-3 | PASS | 75, 72, 87 s |
| gui-4, gui-5, gui-6, gui-7 | PASS | 6, 26, 24, 26 s |
| **gui-8** | PASS, 3 times | 5 s |

Scenarios 1 to 6 ran at the same time as the GUI runs, so alone they are a little faster. First tries that failed: 8 and gui-8 (a mistyped fingerprint in the new runbook); 7-offline and gui-7 (the
offline CVE list, which git ignores, was not in this folder). Not run: scenario 7 against the practice VM, gui-7live and the tour (not asked).
