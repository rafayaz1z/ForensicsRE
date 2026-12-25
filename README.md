# ForensicsRE 1.2

One tool for **digital forensics, reverse engineering and vulnerability checks**. It runs on your own computer, explains
what it finds in plain words, and says what it did not check.

It looks at disk images (raw and E01), pictures, programs, documents and archives, Windows traces (registry, event logs,
Prefetch, shortcuts, jump lists), browser history and network recordings. It can recover deleted files, search, build a
timeline, check your own computers for known weaknesses, and write a report. Everything works from the command line and in
the browser, without internet and without AI.

## The honesty rules

1. **Evidence is never changed.** Files are opened read-only, and every step is written to a custody log that shows later edits.
2. **Findings are indicators, not proof.** Each one has a source, a confidence and a list of what was **not checked**.
3. **"Not found" never means "safe".**
4. **Damaged or unknown data is said to be unreadable.** The tool does not guess.
5. **Only with permission.** A case starts only after you confirm that you may examine the evidence.

Known limits are written down one by one in [docs/GAPS.md](docs/GAPS.md). Most parts have the status "Partial"; see the
[Coverage Board](docs/COVERAGE_BOARD.md).

## Install

You need **Python 3.12 or newer** and nothing else: no packages, no build step. Unpack the zip (or clone the repository), open a terminal in that folder and check:

```
py -3 run.py --version          Windows
python3 run.py --version        Linux
```

Expected: `ForensicsRE 1.2.0`. If `py -3` starts an older Python, name the newer one, for example `py -3.14`. On Windows, plain
`python` may open the Microsoft Store. Tested on Windows 11 and Ubuntu 26.04; other systems were not tested.

## Quick start

```
py -3 run.py init --case-id CASE-1 --examiner "Your name" --authorized
py -3 run.py evidence add C:\Windows\System32\notepad.exe --case CASE-1
py -3 run.py analyze --case CASE-1 --evidence E001
py -3 run.py finding list --case CASE-1
py -3 run.py report --case CASE-1
```

`--authorized` means: I am allowed to examine this evidence. The program is only read, never run. More steps:
[QUICKSTART.md](QUICKSTART.md).

## In the browser

```
py -3 run.py serve --gui
```

Open the address it prints. It works on this computer only and needs the key in the address.

- **The workbench** (add `v2/` to the address, or click "Open the new workbench"): three panes with a tree, a table and details, a
  wizard for new cases, live jobs, recovery and export, the report and an assistant.
- **The classic GUI** (the address itself): one page for every feature, without scripts.

Every button runs the same code as `run.py`.

![The workbench](docs/gui2/06-workbench-findings.png)

## Documents

| File | What is in it |
|---|---|
| [QUICKSTART.md](QUICKSTART.md) | the first case, step by step |
| [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | every command, every page, how to build the CVE list |
| [docs/GUI2_WALKTHROUGH.md](docs/GUI2_WALKTHROUGH.md) | the workbench, click by click, with pictures |
| [docs/COVERAGE_BOARD.md](docs/COVERAGE_BOARD.md) | what is built and what is not |
| [docs/GAPS.md](docs/GAPS.md) | the known limits |
| [docs/ORACLE_CHECKS.md](docs/ORACLE_CHECKS.md) | how results were compared with other tools |
| [docs/LIVEUSB_SOURCES.md](docs/LIVEUSB_SOURCES.md) | the Debian packages in the live ISO, their sources and the source offer |
| [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) | how to help, how to report a security problem |

`lab/` holds scripts for checking the tool against others. They are not part of the product. `docs/HISTORY.md` and the run logs are
work records of the project, kept as they were written.

## What it does not do

No scan proves that a file is harmless. The tool does not run programs, does not analyse memory yet, does not ask online threat
databases, and was not tested with real malware or on a real disk (only disk images). It never attacks anything: vulnerability results are version matches and safe
questions, so they say "possible".

## Author

Abdul Rafay Aziz

## Licence

Apache License 2.0, see [LICENSE](LICENSE). Parts from other projects are listed in [NOTICE](NOTICE) and
[docs/THIRD_PARTY.md](docs/THIRD_PARTY.md).
