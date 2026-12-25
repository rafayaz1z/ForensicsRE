# ForensicsRE quick start

Digital forensics and reverse engineering on your own computer. Evidence is only read, never changed.

## 1. Install

**Unpack the zip first** (right-click, "Extract All"); the tool does not work from inside the zip. You need Python 3.12 or newer and
nothing else: no packages. Open PowerShell in the unpacked folder, the one that holds `run.py`, and check:

```
py -3.14 run.py --version
```

You should see `ForensicsRE 1.2.0`. With another Python, write its number (`py -3.12`). On Windows do not type `python` (it can open the
Microsoft Store). On Linux write `python3` instead of `py -3.14`.

## 2. Your first case

Look only at files you have permission to examine. `--authorized` writes that into the custody log (the diary of the case).
Type one line at a time. A case name can be used once: for a second try, use another name.

```
py -3.14 run.py init --case-id QS-TEST-1 --examiner "Your name" --title "Quick start" --authorized
py -3.14 run.py evidence add C:\Windows\System32\notepad.exe --case QS-TEST-1
py -3.14 run.py analyze --case QS-TEST-1 --evidence E001
py -3.14 run.py finding list --case QS-TEST-1
py -3.14 run.py finding show --case QS-TEST-1 F0001
py -3.14 run.py ask --case QS-TEST-1 "what should I do next?"
```

You should see `E001 added` with a SHA-256 fingerprint, a plain summary with an attention level, and a list of findings
(F0001, F0002, ...). `analyze` picks the right add-on from the content of the file: program, picture, disk image or network recording.
Windows traces, browser files, .NET code and Nmap results need `--addon`, for example `--addon windows_activity`.

## 3. The same in the browser

```
py -3.14 run.py serve --gui
```

It prints an address for your browser, on this computer only. Open it and click **Open the new workbench (GUI v2)**. Then: **New Case**,
**Add Data Source**, **Choose analyses** (the fitting ones are ticked), **Start**. Findings and files are in the tree on the left. Ctrl+C in PowerShell stops the
server. Click by click: `docs/GUI2_WALKTHROUGH.md`.

## 4. With a disk image or a network recording

The case QS-TEST-2 looks at a small disk (E01) and a network recording that come with the tool; we made both ourselves.

```
py -3.14 run.py init --case-id QS-TEST-2 --examiner "Your name" --authorized
py -3.14 run.py evidence add lab\demo8\stick.E01 --case QS-TEST-2
py -3.14 run.py evidence add lab\demo8\traffic.pcap --case QS-TEST-2
py -3.14 run.py analyze --case QS-TEST-2 --evidence E001
py -3.14 run.py analyze --case QS-TEST-2 --evidence E002
py -3.14 run.py search --case QS-TEST-2 --text LANTERN-7
py -3.14 run.py timeline --case QS-TEST-2
py -3.14 run.py recover --case QS-TEST-2 --evidence E001 --all
py -3.14 run.py export --case QS-TEST-2 --all
```

| Command | What it does |
|---|---|
| `search` | looks for a text, a pattern or known hashes in all evidence, free space too |
| `timeline` | puts all times of the case into one sorted list (a CSV file) |
| `recover` | copies deleted files whose space is still free: "recovered, possibly overwritten" |
| `extract` | saves a live file that the analysis listed but did not save (large disks only) |
| `export` | copies saved files into `cases\QS-TEST-2\exports\`, with a list of their fingerprints |

## 5. Check and report

```
py -3.14 run.py evidence verify --case QS-TEST-1
py -3.14 run.py custody verify --case QS-TEST-1
py -3.14 run.py report --case QS-TEST-1 --share
py -3.14 run.py board
```

You should see `fingerprints match`, `OK: chain intact`, and `Report R0001 saved` (HTML and PDF in
`cases\QS-TEST-1\reports\R0001`). `--share` leaves the folder names of your computer out. `board` lists what is built and what is not.

## 6. Honesty rules

- Findings are **indicators, not proof**. Innocent programs show many of them too.
- "None found" or "not found" **does not mean** that a file is harmless.
- Read **Not checked** in every finding and report: it says what the tool did not look at.
- The optional AI answer (`ask --ai-chat`, experimental) can have a wrong meaning: check it against the findings.
- Never run an unknown file on this computer. ForensicsRE only reads files.

More: `docs/USER_GUIDE.md` (every command and page), `docs/COVERAGE_BOARD.md` (status), `docs/GAPS.md` (known limits).
