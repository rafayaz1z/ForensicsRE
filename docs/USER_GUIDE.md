# ForensicsRE user guide (version 1.2)

Every `run.py` command, every page in the browser, and how to build the offline lists. New here? Do [QUICKSTART.md](../QUICKSTART.md) first.

- Windows: `py -3.14 run.py COMMAND` (or your Python from 3.12 on). Linux: `python3 run.py COMMAND`. Below only `run.py` is written.
- `run.py --help`, `run.py COMMAND --help` and `run.py --version` always work.
- `--root FOLDER`, before the command, names the project folder (default: where `run.py` lies). Cases are in its folder `cases`.
- Case names use letters, digits, `-` and `_`. A name can be used once.
- Every command that works on a case needs `--case NAME`. Evidence is called E001, E002, ...; findings F0001, F0002, ...

**Read this once.** Findings are indicators, not proof. "Not found" never means safe. Every finding says what was not checked.
Examine only what you are allowed to examine.

## 1. How a case goes

1. `init` makes the case; you confirm your authorization.
2. `evidence add` registers a file and takes its fingerprint. The file stays where it is and is only read.
3. `analyze` looks at one evidence item with one add-on and writes findings.
4. `finding list`, `ask`, `search`, `timeline`: look around.
5. `evidence verify`, `custody verify`: nothing was changed.
6. `report` writes everything down.

## 2. Commands

### Cases and evidence

#### `init`
Makes a new case. `--case-id` and `--examiner` are needed; `--title` and `--description` are optional. The tool asks you to type YES to confirm your
authorization. `--authorized` confirms it in the command, for example in a script, where nobody can type.

#### `cases`
Lists the cases.

#### `evidence add`
`run.py evidence add FILE --case NAME [--note TEXT]`: registers a file with SHA-256 and MD5. For an E01 set, name the first file (`.E01`).

#### `evidence list`
Lists the evidence of a case (`--case`).

#### `evidence verify`
Takes all fingerprints again and compares them (`--case`). Expected: `fingerprints match`.

#### `copy`
Copies a file bit by bit and reads it a second time: `--case`, `--source FILE`, `--dest NEW-FILE`. An existing file is never replaced. `--device`: the source
is a disk (Linux only, and only when the system has marked it read-only). **`--device` was never tried on a real disk.**

### Analysis

#### `analyze`
`run.py analyze --case NAME --evidence E001`. Without `--addon` the content decides: pictures, disk images, network recordings, otherwise programs.

| `--addon` | For |
|---|---|
| `programs_malware` | programs (Windows, Linux, macOS, Android), documents with macros, PDF, scripts, archives, installers |
| `code_viewer` | readable code: .NET, Java, Android, Python, machine code with simple pseudo-C |
| `disk` | disk images, raw or E01: partitions, FAT, NTFS, ext2/3/4, deleted entries |
| `pictures` | structure, metadata, signs of editing, estimate of AI origin |
| `windows_activity` | registry files, event logs, Prefetch, shortcuts, jump lists, Recycle Bin files |
| `web_activity` | the History file of Chrome or Edge |
| `network` | recordings: pcap, pcapng |
| `anti_cover_up` | signs of changed times, cleared logs and hidden data in a disk image, event log, registry or Prefetch file |
| `vulnerability_check` | an Nmap XML file |

| Option | Add-on | What it does |
|---|---|---|
| `--carve` | disk | also searches unused space for JPEG, PNG, GIF, PDF and ZIP files |
| `--max-read-mib N`, `--max-seconds N` | disk | limits for reading; raise them for large images (for example 8192 and 1800) |
| `--ntfs-records N` | disk | how many NTFS file records are read (default 200; for a whole disk for example 100000) |
| `--all-traces` | windows_activity | also findings on services, settings, recorded program runs, logons and more |
| `--extract-resources` | programs_malware | saves the resources of a Windows program |
| `--extract-unpacked` | programs_malware | saves the unpacked program of a UPX-packed file |
| `--password-file FILE` | programs_malware | known passwords of an archive, one on each line, at most 5; never written to the case |

When a limit was reached, the result says "incomplete". Run it again with a higher limit.

#### `revocation`
Were the certificates of a signed program taken back? `--case`, `--evidence`, then `--crl FILE` (a downloaded revocation list, more than once possible) or
`--online SERVER`. Without them it shows the server names that stand in the certificates; nothing is contacted.

#### `collect`
Lists what runs on **this** computer now: programs, connections, services, logons, drives, autostart (`--case`). It reads and lists only and takes no memory copy. It asks for YES; `--yes`
skips the question. The lists can hold personal data.

#### `score`
Compares a disk analysis with a list of planted files, for tests and demos: `--case`, `--evidence`, `--truth FILE`, `--compare NAME=FILE` (the list of another tool).

### Looking around

#### `search`
Searches all evidence, free space of disk images too. `--case`, then at least one of `--text TEXT` (as ASCII, UTF-8 and UTF-16), `--pattern PATTERN` (such as `\d{3}-\d{4}`) and
`--hash-list FILE` (MD5, SHA-1 or SHA-256, one on each line). `--ignore-case`, `--evidence E001` (only this item), `--no-extracted` (not the saved copies),
`--max-seconds N` (default 900). Packed or encrypted content is not searched.

#### `timeline`
Puts the times of disk, picture and Windows analyses into one sorted CSV file (`--case`). Some times are stored without a time zone;
`--local-offset +05:00` sorts them as if they were at this offset.

#### `ask`
`run.py ask --case NAME "what should I do next?"`: answers from rules and guides, with finding ids. It runs nothing. `--ai` and `--ai-chat` (experimental)
also ask a local AI program such as LM Studio on this computer; they are off until you copy `ai_config.example.json` to `ai_config.json` and fill it in. An AI answer
can have a wrong meaning: check it.

### Deleted and saved files

#### `recover`
Copies deleted files out of an analysed disk image, only where their space is free now: `--case`, `--evidence`, then `--path PATH` (as listed) or `--all`; `--listing FILE` for one volume
only. The result is "recovered, possibly overwritten", never proof of the original.

#### `extract`
Saves live files that the disk analysis listed but did not save because of its limits: `--case`, `--evidence`, `--listing FILE` (for example `E001-disk-001-fat-V1.json`), `--path PATH`.

#### `export`
Copies saved files (live, recovered, carved) into `cases/NAME/exports/TIME/` with `manifest.csv`: `--case`, then `--all` or `--path PATH`; `--evidence E001` and `--kind live`, `recovered` or
`carved` narrow it.

### Findings, custody log, report

#### `finding list`
Lists findings (`--case`); filters: `--severity`, `--min-severity`, `--tag`, `--evidence`, `--source`. Severities: info, low, medium, high, critical.

#### `finding show`
`run.py finding show --case NAME F0001`: one finding in full, with its "not checked" list.

#### `finding add`
Your own finding: `--case`, `--title`; optional `--detail`, `--severity`, `--source`, `--evidence`, `--location`, `--confidence`, `--not-checked`, `--tags`,
`--event-time` (such as `2026-12-01T10:00:00+00:00`) and `--corrects F0001` (corrects an earlier finding; the old one stays).

#### `finding export`
Saves the findings as CSV (`--case`), with the same filters `--severity`, `--min-severity`, `--tag`, `--evidence`, `--source`. `--share` keeps only the file name of paths.

#### `custody show`
Shows the custody log, the diary of the case (`--case`).

#### `custody verify`
Checks the chain of the log (`--case`). Expected: `OK: chain intact`. Write the final fingerprint down outside this computer: the log shows edits, but
somebody who rewrites all of it can only be caught with that value.

#### `report`
Writes `cases/NAME/reports/R0001/` (`--case`); `--format html`, `pdf` or `both`. `--share` leaves the folder names of your computer out (your name and the case title stay). `--no-recheck`
does not take the fingerprints again; the report then says so. A saved report is never changed; the next one is R0002.

### Browser, board, add-ons, packs

#### `serve`
`run.py serve --gui` starts the pages of section 3. `--case NAME` opens this case first; `--port N` gives a fixed port. Without `--gui`: a small page for one case, only for reading and for
questions. Ctrl+C stops it.

#### `board`
The Coverage Board: what is built and what is not. `--markdown FILE` saves it.

#### `addons`
Lists the add-ons with their status.

#### `packs list`
Lists the installed packs (rules, guides, names), each with its number.

#### `packs install`
`run.py packs install FOLDER`: installs a pack; only a newer version replaces an older one.

### Vulnerability check

**Only for computers that you own or may test.** Commands that connect need `--authorized` and work only with this computer and private addresses.
Nothing is attacked. A CVE id means "possible, by version": distributions repair programs without changing the version number.
`--case` is needed everywhere except for `vuln checks` and `vuln data`; `--timeout` is the wait per step in seconds.

#### `vuln run`
The whole check: `--case`, `--target ADDRESS` (or a private network; more than once possible), `--authorized`. `--profile quick`, `normal` or `full` (all ports). `--data FILE` (your CVE list, section 4) and
`--list FILE` (Ubuntu's list) add known weaknesses. `--ssh NAME` also looks from the inside, `--sudo` with root rights, `--level 2` with more settings. `--name` is the name clients use, for
certificates. `--rate` limits new connections per second; `--timeout`.

#### `vuln scan`
Open ports and safe checks: `--case`, `--target`, `--ports 22,80` or `all`, `--udp`, `--name`, `--rate`, `--timeout`, `--authorized`. `--default-logins` also tries the few logins that stand in manuals; use it only for services you
set up yourself or may test this way.

#### `vuln services`
Only reads greetings: `--case`, `--target`, `--ports`, `--udp`, `--timeout`, `--authorized`.

#### `vuln ssh`
Which ciphers and keys an SSH server offers, no login: `--case`, `--target`, `--port`, `--timeout`, `--authorized`.

#### `vuln web`
Reads one web site with GET only: `--case`, `--target`, `--port`, `--tls`, `--start PATH`, `--rate`, `--pages`, `--minutes`, `--timeout`, `--data`, `--authorized`. `--probe` also puts a harmless made-up word into the values of a page.

#### `vuln snmp`
Reads the system page of an SNMP service: `--case`, `--target`, `--port`, `--community NAME` (versions 1 and 2c) or `--user NAME` (version 3) with `--auth`, `--password-env VARIABLE`, `--privacy`, `--privacy-env VARIABLE`;
`--timeout`, `--authorized`. Passwords come from environment variables and are never written to the case.

#### `vuln os`
Guesses the operating system, several candidates with points: `--case`, `--target`, `--ports`, `--timeout`, `--authorized`; `--raw` (Linux, root) looks closer.

#### `vuln login`
Logs in to a Linux computer over SSH with a key you already have, and only reads: `--case`, `--ssh NAME`, `--authorized`; `--sudo`, `--list`, `--data`, `--level`. It starts the SSH program of
this computer; the custody log says so.

#### `vuln packages`
Installed packages against offline lists: `--case`, `--system FOLDER` (default `/`; or a mounted copy), `--list FILE` (Ubuntu) and `--data FILE` (Debian, RPM, Python, npm, Ruby, Go, Rust).

#### `vuln settings`
Settings of a Linux system with their CIS numbers: `--case`, `--system`, `--level 2`, `--every-file`, `--sshd-t FILE` (saved output of `sudo sshd -T`), `--auditctl FILE` (saved output of `sudo auditctl -l`).

#### `vuln match`
Versions against your CVE list: `--case`, `--data FILE`, then `--services` (the last service check), `--evidence E001` (an Nmap XML file) or `--cpe NAME`.

#### `vuln import`
Reads a Nessus or OpenVAS/Greenbone report: `--case`, `--evidence`.

#### `vuln compare`
Compares our results with such a report: `--case`, `--evidence`, `--ours WORK-FILE`, `--host ADDRESS`.

#### `vuln checks`
Lists the safe checks; `--family NAME` shows one group.

#### `vuln data`
Makes the offline list, see section 4: `--out`, `--nvd`, `--debian`, `--rpm`, `--osv`, `--exploits`.

## 3. The pages in the browser

`run.py serve --gui` prints `http://127.0.0.1:PORT/KEY/`. It works on this computer only. Do not give the address to others: the key in it opens
your cases. Every button runs the same code as `run.py`, and the job page shows the command.

### The workbench (`.../v2/`)

Click **Open the new workbench (GUI v2)** on the first page. Every screen with a picture: [GUI2_WALKTHROUGH.md](GUI2_WALKTHROUGH.md).

| Page | What you do there |
|---|---|
| **Start** | recent cases, open a case, filter; demo and test cases are hidden until you tick the box |
| **New Case** | a wizard in three steps: name, people, authorization |
| **Case home** | overview: findings by severity, evidence, what to do next |
| **Add Data Source** | disk image, folder, file or network recording; shows the kind and takes the fingerprint |
| **Choose analyses** | the fitting add-ons are ticked, found by content: also **Windows Activity** for jump lists and Recycle Bin `$I` files |
| **Jobs** | running and finished work, live, with Cancel; gone when the server stops, the results stay in the case |
| **Workbench** | tree on the left (data, results, case), table in the middle, details below (hex, text, strings, metadata, preview, code, finding, custody); search at the top; buttons for Recover, Extract, Export, Download, Analyze this file, timeline and report. **Recover** and **Recover all** run as jobs with a count; **Stop** ends them at the next file |
| **Tools** | verify hashes and custody, score against a truth file, copy evidence, search inside files (filter the hits by term and encoding), match the CVE list to a saved scan |
| **Vulnerability workspace** | first set the scope (which addresses may be checked), then run; results by host, service and CVE |
| **Assistant** | a side panel: the same answers as `run.py ask`; it runs nothing |
| **Reports** | open a report or print it to PDF. **Make report** saves the HTML and `report.pdf`, the same report on A4 pages with page numbers and links in its contents |

Keys: `?` shows them all; `n` new case, `o` open, `a` add, `s` start, `j` jobs, `h` home, `w` workbench, `/` search, `c` assistant.

### The classic GUI

The address without `v2/`. It uses no scripts. Its first page lists the cases and makes new ones; the menu on top also has the Coverage Board and the jobs. The pages of a case:

| Page | What it is for |
|---|---|
| **Overview** | the case at a glance |
| **Evidence** | add files, also files that an analysis saved; verify fingerprints |
| **Copy evidence** | like `run.py copy`, for files |
| **Analyze** | choose evidence, add-on and options; passwords for archives; scoring. Jump lists and Recycle Bin `$I` files are listed with **Windows Activity** already ticked, with one button to run them |
| **Findings** | list, filter, details, CSV |
| **Search** | text, pattern, hash list |
| **Timeline** | make it, filter it, download it |
| **Disk explorer** | files, deleted entries, carving |
| **Pictures** | metadata and signs of editing |
| **Windows traces** | registry, event logs, Prefetch, shortcuts and more |
| **Browser history** | visits, downloads, searches |
| **Network recordings** | connections, names, what was asked |
| **Programs** | every section of a program analysis |
| **Code Viewer** | two texts side by side, with search |
| **Vulnerability Assessment** | scope lock, all `vuln` checks, results |
| **Reports** | make, open, download |
| **Custody log** | show and verify the chain |
| **Ask** | the chat helper |

## 4. Build the offline CVE list

The tool brings no CVE list: it would be old soon. You download public files once and make one file from them. After that everything works
offline. Repeat it when you want newer data; the list only knows what was published before the download. The complete list is about 530 MB, the NVD files
about 250 MB.

**Step 1: download.** Windows PowerShell, in the project folder:

```powershell
New-Item -ItemType Directory -Force lab\out\va-data
foreach ($y in 2002..2026) { curl.exe -L -o "lab\out\va-data\nvdcve-2.0-$y.json.gz" "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-$y.json.gz" }
curl.exe -L -o lab\out\va-data\debian-tracker.json https://security-tracker.debian.org/tracker/data/json
curl.exe -L -o lab\out\va-data\osv-pypi-all.zip https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip
```

Linux:

```bash
mkdir -p lab/out/va-data
for y in $(seq 2002 2026); do curl -L -o lab/out/va-data/nvdcve-2.0-$y.json.gz https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-$y.json.gz; done
curl -L -o lab/out/va-data/debian-tracker.json https://security-tracker.debian.org/tracker/data/json
curl -L -o lab/out/va-data/osv-pypi-all.zip https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip
```

Only the NVD files are needed for services and Nmap results. The Debian file is for Debian packages, the OSV file for Python packages.

**Step 2: make the list** (one line):

```
run.py vuln data --nvd lab/out/va-data --debian lab/out/va-data/debian-tracker.json --osv lab/out/va-data/osv-pypi-all.zip --out lab/out/cve-index.sqlite
```

**Step 3: use it.** `run.py vuln match --case NAME --data lab/out/cve-index.sqlite --evidence E001`, or `--data` with `vuln run`, `vuln web`, `vuln login` and
`vuln packages`. In the browser, type the path of the file into the field for the CVE list.

More lists, all optional:

- **Other languages and RPM systems:** `all.zip` files of [OSV](https://osv.dev) (npm, RubyGems, Go, crates.io with `--osv`; Rocky Linux, AlmaLinux, Red Hat with `--rpm`).
- **Names of public exploits** (only names, nothing is tried): `files_exploits.csv` of the [Exploit Database](https://gitlab.com/exploit-database/exploitdb), with `--exploits`.
- **Ubuntu packages** need Ubuntu's own list and no index: `com.ubuntu.CODENAME.usn.oval.xml.bz2` from `https://security-metadata.canonical.com/oval/`, used directly with `--list`. CODENAME is for example `noble`.

This product uses data from the NVD API but is not endorsed or certified by the NVD. Read the terms of each source before you pass its data on.

## 5. Weak Debian keys of 2008 (optional)

In 2008 Debian's OpenSSL made keys that can be guessed. The lists of these keys are under the GPL, so they do not come with this tool. Without them the check says
**"not checked, the list is not installed"**. That does not mean the keys are good. To install the lists for yourself:

1. Get these old packages from a Debian or Ubuntu package archive: `openssh-blacklist` and `openssh-blacklist-extra` (0.4.1+nmu1), `openssl-blacklist` and `openssl-blacklist-extra` (0.5-3), `openvpn-blacklist` (0.5).
2. On Linux, unpack each one into one folder: `dpkg -x PACKAGE.deb lists` (nothing is installed).
3. Run `lab/make_weak_keys.py lists/usr/share/ssh` (SSH keys) and `lab/make_weak_tls.py lists` (certificates and OpenVPN keys) with your Python.

They write `forensicsre/data/debian_weak_keys.bin` and `forensicsre/data/debian_weak_tls.bin`. Keep these two files to yourself, or follow the GPL when you pass them on.

## 6. Files and folders

| Place | What is there |
|---|---|
| `cases/NAME/case.json`, `custody.jsonl` | the case and its custody log |
| `cases/NAME/work/` | full results as JSON, saved and recovered files. **Saved files can be harmful: never open or run them** |
| `cases/NAME/exports/`, `reports/` | your exports and reports |
| `addons/`, `packs/` | add-ons and packs |

Do not edit files inside a case. To keep a case, copy its whole folder.

## 7. When something goes wrong

| Message | What to do |
|---|---|
| `no keyboard input ...` | the command runs in a script: add `--authorized` (or `--yes` for `collect`) |
| `authorization was not confirmed` | type YES, in capital or small letters |
| case already exists | choose another case name |
| `incomplete` | a time or size limit was reached: raise the limits of `analyze` |
| `could not parse` | the file is damaged or a kind the tool does not know; nothing was guessed |
| fingerprints do not match | the evidence file changed after it was added: stop and find out why |
| Python too old | install Python 3.12 or newer and name it, for example `py -3.14` |

Known limits: [GAPS.md](GAPS.md). Something wrong with the tool itself: [CONTRIBUTING.md](../CONTRIBUTING.md); security problems: [SECURITY.md](../SECURITY.md).
