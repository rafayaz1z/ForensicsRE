# GUI v2 walkthrough: the workbench, click by click

GUI v2 is a three-pane forensic workbench, served by the same command as the classic GUI. It runs under `/v2/` and the
classic GUI keeps working at the old address. Every button runs the same Python code as `run.py`, and the job page
shows the command line it ran. It uses the standard library only and works offline. It answers on 127.0.0.1 only and
needs a key in the address, a session cookie and a CSRF token.

It finds **indicators, not proof.** "Not found" never means safe. Evidence is opened read-only and every step is
written to the custody log. The banner under the top bar says this on every page.

Screenshots of every screen: `docs/gui2/`, made by `py -3.14 lab/gui2_screenshots.py` (headless Edge, 1440x900).
The script makes its four demo cases through GUI v2 only: our own harmless FAT16 demo disk as a raw image (`laptop.001`)
and as an E01 set (`laptop.E01`), a small Windows program we build ourselves, and an Nmap XML file with a vulners list.
HARBOUR-01 also recovers its deleted text file (Recover, `27`, `28`, `31`); HARBOUR-03 is the raw image analysed with
the disk add-on's file limit lowered to 1, so that one live file is listed but not saved (Extract, `32`).
TYPES-01 holds one file of each type the demo scenarios 4 to 7 use, built by our own test code (a registry hive, an
event log, a Prefetch file, a shortcut, a History database, an Nmap file, a .NET program and two plain programs);
nothing is analysed there, it shows what Choose analyses pre-ticks (`40`).
`tests/test_gui2_06.py` repeats the same clicks without a browser and compares the findings with run.py.

## 0. Start the GUI

PowerShell, in the project folder:

```powershell
py -3.14 run.py serve --gui
```

Expected: `GUI on this computer only. Open: http://127.0.0.1:PORT/KEY/`. Open that address, then add `v2/` at the end
(or click "Open the new workbench (GUI v2)" on the classic home page). Ctrl+C stops the server.

Keyboard: `?` shows the list of keys, `n` new case, `o` open a case, `/` search, `a` add a data source (in a case),
`j` jobs, `1` to `8` the detail tabs, `Esc` closes a dialog.

## 1. Start screen (`01-start.png`)

- **New Case** and **Open Case** at the top. Below them: recent cases, newest first, with a filter box.
- Demo and test cases (names that start with `DEMO-`, `TEST-`, `TOUR-`, `GUI-`, `SCEN-` and similar) are hidden. Tick
  **Show demo and test cases** to see them.

## 2. New Case wizard (`02-new-case.png`)

1. Click **New Case** (or press `n`).
2. **Step 1: the case.** Name (`Harbour office laptop`) and number (`HARBOUR-01`). The number becomes the case folder:
   letters, digits, `-` and `_`. Click **Next**.
3. **Step 2: people and description.** Examiner (`A. Examiner`) and an optional description. Click **Next**.
4. **Step 3: authorization.** Tick "I am authorized ...". Without the tick the case is refused and nothing is made.
   Click **Create case**.
5. Expected: the workbench of the new case opens, with the empty state "No data source yet: click Add Data Source".
   The custody log has the entries `case_created` and `authorization_confirmed`, the same as `run.py init`.

## 3. Add Data Source (`03-add-data-source.png`)

Raw image:

1. Click **Add Data Source** (status bar, or press `a`).
2. **Step 1: kind.** Choose **Disk image** (.dd, .img, .raw, .001, .E01). The other kinds are a folder, a file and a
   network recording (pcap).
3. **Step 2: where is it?** Type the full path, for example `D:\Evidence\laptop.001`, and click **Check**. Expected:
   the detected kind (for this demo disk: "volume image (a file system without a partition table)"; a disk with
   MBR or GPT reads "disk image (partition table: MBR or GPT)"). A warning shows when the content does not fit
   the chosen kind. The file is only read.
4. **Step 3: add and fingerprint.** Click **Add and hash**. The Jobs panel shows the hashing progress in percent,
   with **Cancel**. Expected: `E001 added` with SHA-256 and MD5, the same as `run.py evidence add`.

E01 set: the same steps. In step 2, give the path of the **first** segment (`laptop.E01`); the next segments
(`.E02` ...) are found next to it. The detected kind reads "E01 (EWF) disk image".

A program and an Nmap XML file are added the same way, with the kind **File** (`invoice_tool.exe`, `lab-scan.xml`).

## 4. Choose analyses (`04-choose-analyses.png`, `40`)

1. After the data source is added, the page **Choose analyses** opens (or click **Choose analyses** in the status bar).
2. Each data source has one checkbox per add-on, with one line on what it checks and one on what it does **not**
   check. Pre-ticked is what the rule table (the same as `run.py ask`) suggests for the **type** of each data source,
   found by its first bytes, never by its name (`40-choose-analyses-by-type.png`):
   - disk image: **Disk**; picture: **Pictures**; network recording: **Network**;
   - registry hive, event log, Prefetch file, shortcut, jump list, Recycle Bin record (`$I` file): **Windows Activity**;
   - Chrome or Edge History: **Web Activity**; Nmap XML file: **Vulnerability Check**;
   - .NET program: **Code Viewer**; any other program or file: **Programs and Malware**.

   The classic GUI's Analyze page lists jump lists and `$I` files with Windows Activity already ticked, too.

   The ticked add-on says "suggested: evidence type ...". When the table suggests another add-on than the one
   `run.py analyze` takes without `--addon`, that one says "default of run.py analyze" and is not ticked. These are
   the add-ons the demo guide uses in scenarios 4, 4b, 5, 6 and 7-offline. Tick more if you want, for example **Code
   Viewer** for a program and **Carve unused space too** (under Options) for the disk.
3. Click **Start** (or press `s`).
4. Expected: the Jobs page (`05-jobs.png`) shows one row per analysis, with its state, the last printed line, and
   **Cancel**. Cancel stops the running job at its next safe point and skips the rest. Each job runs
   `run.py analyze --case ... --evidence ... --addon ...`.

## 5. The workbench (`06` to `19`, `41`)

Three panes: the tree on the left, the table in the middle, the detail tabs below it. Drag the borders to resize
them; the sizes are remembered.

- **Tree, Data:** each data source, then its volumes, folders, files and **Deleted** entries (`07-folder-text.png`).
  The E01 case shows the same folders as the raw image (`17-e01-workbench.png`, `18-e01-folder.png`).
- **Tree, Results:** Findings (by severity), Programs, Pictures, Deleted and carved (`09`), Windows traces, Web
  history, Network, Archives and documents, Vulnerabilities (`14`). Each node shows its count. The count beside a
  volume or a folder is the number of rows its table shows (what is directly inside); hold the mouse over a volume
  for the number of entries in the whole volume.
- **Tree, Case:** Timeline (`10`), Reports (`16`), Custody log (`15`).
- **Table:** click a column to sort it; type in **Filter this table**; page with the arrows. Use the arrow keys to
  move between rows; the detail tabs follow. The chosen row is highlighted on every row, even and odd
  (`41-selected-even-row.png`), and add-on names wrap only after a "_", never inside a word.
- **Detail tabs:** Hex (`08`, paged), Text (`07`), Strings (`18`), Metadata (`17`), Preview (pictures by our own
  reader, PDF facts and readable text, plain text), Code (`12`), Finding (`06`: severity, confidence, **how it was
  found** and **not checked**), Custody. A file's content is read from the copies saved in the case work folder
  (extracted by the analysis, recovered, or extracted on request), never from the evidence.
- **Tabs by row type** (round 3): a finding row shows only Finding, Metadata and Custody, and opens on Finding. A file
  row with content shows Hex, Text, Strings, Metadata and Custody, plus Preview for pictures, PDF and text, and Code
  for programs. A row with no content (a listed-only deleted entry, `26`) shows Metadata and Custody with a message
  and a **Recover** button (or **Extract** for a live file that was not saved, `32`); never an empty tab. The last tab
  is remembered per row type (finding, file, listed, code, record), not across types.
- **Global search** (top bar, `/`): finds findings (title, detail, place, tags), file and folder names (deleted
  entries too) and timeline lines (`19-search.png`).
- **Status bar:** Add Data Source, Choose analyses, Vulnerability workspace, Make timeline, Make report. Timeline and
  report run as jobs (`run.py timeline`, `run.py report`); the new report shows under Reports.

## 6. Programs and Code Viewer (`11`, `12`)

- **Programs** in the tree lists each program analysis (sections: summary, capabilities, imports, strings, hidden
  texts ...) and each Code Viewer listing.
- Open a listing: the Code tab shows the machine-code listing first, then pseudo-C or rebuilt source as the
  analysis made them. Use **beside** to show a second text next to the first. **Search this text** marks the
  matches. **earlier lines** and **later lines** page through 400 lines at a time.
- The pseudo-C says on its first lines that it is not the original source.

## 7. Vulnerability workspace (`13`, `14`)

1. Click **Vulnerability workspace** (status bar).
2. **Scope lock:** type the addresses or networks you may check (for example `192.168.56.0/24`) and click **Set the
   scope**. The scope belongs to this case and this GUI session. With no scope nothing can be checked.
3. **Run a check:** targets inside the scope, a profile (Quick: 22 ports; Normal; Full: every TCP port), and the
   authorization tick. Click **Start (run.py vuln run)**.
4. A target outside the scope, a missing tick or a wrong value is refused before anything is contacted.
5. **Live progress:** the job card and the lines that `run.py vuln run` prints, while it runs.
6. **Results: host, then service, then CVE.** Data comes from `vuln run` (services and safe checks) and from imported
   scanner files (Nmap XML with the vulners script). Every CVE id is **possible**, not "vulnerable": it is a version
   match, and distributions back-port fixes without changing the version. A check that could not be done gives no
   CVE id. Exploit ids from the vulners script are listed, never tried.
7. The same rows are in the workbench under **Vulnerabilities** (`14`), with details in the Metadata tab.

## 8. Case overview (`20-case-overview.png`)

A case now opens on its **Case home** (`v2/c/<case>/home`). The top bar has **Case home** (key `h`) and **Workbench**
(key `w`). The page shows:

- the case name, number, examiner and description, and the custody log state ("intact", checked link by link);
- the buttons Open the workbench, Add Data Source, Choose analyses, Make timeline, Make report, Vulnerability workspace;
- findings by severity (click a tile to open the workbench on it), by add-on and by data source (with SHA-256 and the
  analyses run on each);
- **What to do next:** the same text as `run.py ask "What should I do next?"`, with the suggestions as buttons that
  open Choose analyses with that add-on ticked. Viewing it is not a question, so it is **not** written to the custody
  log (ask in the Assistant to log a question);
- "Make timeline now" when the timeline is missing or older than the last disk, pictures or Windows Activity analysis;
- the recent jobs and batches of the case.

## 9. Assistant (`21-assistant.png`)

1. Click **Assistant** in the top bar (key `c`). A side panel opens.
2. The quick questions: **What should I do next?**, **Explain this finding**, **What was not checked?**, **Which add-on
   fits this file?** You can also type a question.
3. The row you selected is the context: with F0002 selected, "Explain this finding" explains F0002; with a data source
   selected, "Which add-on fits this file?" answers for it.
4. Every answer shows the guide used, the findings used (click to open them) and suggestions. A suggestion is a link to
   Choose analyses with that add-on ticked: **asking never runs anything**.
5. Every question is written to the custody log exactly as `run.py ask` writes it (`ask_answered` with the answer's
   SHA-256); the panel shows the entry number and the same command line.
6. **Local AI (EXPERIMENTAL)**, off by default: LM Studio on this computer, the same as `run.py ask --ai-chat`. The
   warning stays on screen: the answer can have a wrong meaning; check it against the findings. It runs as a job with
   seconds and Cancel (a model can need two minutes). If LM Studio is not running, the panel says so and nothing is sent.

## 10. Finding details (`06`, `22`, `23`)

- Selecting a finding opens the **Finding** tab: title, severity, confidence, **how it was found** (the custody entry,
  add-on and version, the work files), the full description, the evidence with its hash, the "not checked" list, the
  guides that fit, and links to the files, folders and carved files it names (they open in the tree).
- **Details as a table** (round 3): when a finding's detail lists files or records (for example "Unusual time
  stamps: 42 entries", "times disagree: 21 records", or the recovery finding, `31`), the plain sentence stays on top
  and the items become a table: when, where, the item (a link that opens that file in the tree), the values compared,
  why it is listed, and the rest of the line. The stored text is still there under "The detail as stored". Every
  add-on whose details name items gets the table (`tests/test_gui2_16.py`, one test per add-on).
- The **Metadata** tab shows every stored field of the finding, and the raw record (`22`).
- **Categories:** each add-on's findings sit under their own category. Changed times and cleared logs from any add-on
  are also under **Cover-up signs** (`23`); deleted and carved files are also under **Deleted and carved**; findings
  no category fits are under **Other findings**.

## 11. Files and "Analyze this file" (`07`, `24`)

- In the Data sources tree, folders show the number of entries inside (tooltip: files, folders, deleted) and a
  "N deleted" mark; deleted folders are struck through. Files have icons by their name (picture, program, archive,
  document), and deleted rows are marked in red. The icon is a guess from the name; the add-ons type files by content.
- **Analyze this file:** the button in the detail pane, or right-click a file row (or Shift+F10). It adds the saved copy
  of the file (from the case's work folder) as a new data source (`run.py evidence add`, with the note "extracted
  from E001: <path>"), then opens Choose analyses with the rule table's suggestions. Nothing is analyzed until Start.
  Folders, deleted entries (their content was not saved) and files already registered (same SHA-256) are refused
  with the reason.

## 12. Timeline afterwards and live jobs (`05`, `25`)

- Choose analyses has **Make the timeline afterwards**, ticked by default. When a disk, pictures or Windows
  Activity analysis is ticked (the only ones `run.py timeline` reads), the batch ends with `run.py timeline`.
- The Jobs page and the batch card update themselves every second: new jobs appear, states, times and
  "N of M started" move, without reloading the page.

## 13. Recover deleted files (`26` to `29`, `31`)

- A deleted file entry shows: "This deleted entry is listed only ..." and **Recover** (`26`). Recover copies the bytes
  now in the space the entry last used into the case work folder (`work/E001-recover-NNN/`), **only if that space is
  free now**. The result is "recovered, possibly overwritten" with a confidence, never proof of the original.
- **Recover** (one entry) and **Recover all deleted files** run `run.py recover` as a job with a count and a **Stop**
  button, and leave the same record: work file, finding and custody entry.
- **Recover all deleted files** sits above the table of a volume's Deleted node, its root folder and Deleted and carved
  (`29`). It runs `run.py recover --all` as a job: the page shows how many files are done and a **Stop** button. Stop
  takes effect at the next file. The copies already made keep their work file, finding and custody entry, which say how
  many entries were not tried. Stopped before the first file, nothing is written.
- After recovery the row says "yes, recovered" with the copy's SHA-256 (`28`); Metadata shows the state, confidence,
  how it was read, the honesty note and the work file; Hex, Text, Strings and Preview show the recovered copy (`27`).
  A refused entry says why (for example "1 of the 1 clusters ... are in use by other data now; that space starts the
  live file /Falcon/backup_8.pdf now").
- One finding per run lists every entry tried (`31`), and the custody log has a `files_recovered` entry with every
  SHA-256. The evidence is only read. The same code runs from the command line:
  `py -3.14 run.py recover --case CASE --evidence E001 --all` (or `--path "/DOCS/gone plan.txt"`).
- What is recovered: FAT12/16/32 by the contiguous-cluster rule (as Sleuth Kit does) when every cluster is free; NTFS
  when the record and its data runs are intact (resident: confidence medium; non-resident: every cluster free in
  $Bitmap, confidence low); ext only when the inode still holds its size and block map (ext4 clears both: "not
  recoverable here"). Oracle: `docs/oracle/recover-2026-12-23/` (11 of 11 equal to Sleuth Kit's `icat -r`). Limits: G77.

## 14. Export, Download and Extract (`30`, `32`)

- **Export** and **Download** sit in the detail pane of every row with content: live files saved by the analysis,
  recovered files, carved files (`30`). A tick column in the table gives **Export selected**; **Export all in this
  view** takes every row of the view with content (all pages, as filtered).
- Exports go to `cases/<case>/exports/<UTC time>/` (a new folder each time, never next to the evidence) with
  `manifest.csv`: export name, source path, evidence id, kind (live, recovered, carved), size, SHA-256, recovered
  yes/no, confidence, saved copy and note. Each exported copy must have the SHA-256 of its saved copy; a saved copy that
  changed is left out and named. The custody log gets `files_exported` (Download: `file_downloaded`). The evidence
  itself is never exported or downloaded here.
- Command line: `py -3.14 run.py export --case CASE --all` (or `--path P`, `--kind live|recovered|carved`).
- **Extract** (`32`): the disk analysis saves at most 500 files and 64 MiB per volume (32 MiB per ext file). A live file
  beyond that is listed with the reason and an Extract button, which reads it from the evidence (FAT chain, NTFS $DATA,
  ext inode) into `work/E001-extract-NNN/` with its SHA-256 and a `file_extracted` custody entry. Then the tabs, Export
  and Download work on it. Command line: `py -3.14 run.py extract --case CASE --evidence E001 --listing
  E001-disk-001-fat-V1.json --path /DOCS/b.bin`.

## 15. The case report (`16`, `39`, `33` to `38`)

- **Make report** (status bar) runs `run.py report --format both`. It saves `cases/<case>/reports/R0001/report.html`
  and `report.pdf`, the same report on A4 pages (a link next to the report's row), with page numbers and clickable
  entries in its contents. The HTML is one file, with inline styles and charts only: no scripts, no pictures, no outside addresses. It opens offline in any browser.
- **Reports** in the tree (`16`), or a report row chosen (`39`), shows two buttons. **Open** opens the report in a new
  tab. **Print / save as PDF** opens the browser's print dialog; choose "Save as PDF" as the printer to get a PDF file.
  The GUI serves the report only when its SHA-256 equals the one in its `report_created` custody entry.
- The report has 14 numbered sections, as in a professional forensic report:
  1. Cover (`33`): case, report number, examiner, report time in UTC and local time, tool and packs, where the
     report's own SHA-256 is recorded, and the honesty line.
  2. Contents, with links.
  3. Executive summary (`34`): what was examined; 3 to 6 key points, which are finding titles; a severity bar chart;
     the evidence re-check; the custody state; the main limits.
  4. Scope and authorization.
  5. Evidence table.
  6. Method: each analysis, recovery, extraction, timeline and export, with version, time, the limits it used, the
     work files it wrote and an oracle note.
  7. Key findings (`35`): one card per finding of severity low or higher, plus the information findings that list the
     most items. The lines "why it can matter", "ordinary causes" and "what to do next" come only from the installed
     guide packs, and the card names the guide. A finding that no guide covers says so.
  8. Findings in detail (`36`): grouped like the tree. Item lists are tables; the first 25 rows are shown and the rest
     are in a folded list. Findings that list nearly the same items (for example the disk add-on's and the
     anti-cover-up check's 21 NTFS records) point to each other.
  9. Deleted, recovered and carved files: status, reason, confidence, SHA-256 and the saved copy.
     "Recovered" is always "recovered, possibly overwritten".
  10. Exports, with the manifest's SHA-256.
  11. Timeline excerpt: the first 40 times, with a note on local times.
  12. Limitations (`37`): one numbered list grouped by topic. Each text is listed once, with the findings it came
      from; under each finding it says "Not checked: see Limitations, items ...".
  13. Chain of custody (`38`): the check, the final fingerprint and every custody line in one table.
  14. Appendix: work files with fingerprints, a glossary, and the examiner sign-off block.
- **Print:** A4, each section on a new page, table headers repeated, rows never cut. The top of each page shows
  "Case ID - Report number" and the bottom shows "Page N of M" (checked with Edge; other browsers may leave these
  out). Folded rows are not printed; the report says how many there are.
- The report maker still analyzes nothing: every number comes from the case records. A test compares the new report
  with the earlier layout and finds every finding id and every number in it. `run.py report --format pdf`
  writes the same report as a PDF, typeset by our own writer (1.1, `docs/REPORT_FORMAT.md`).
- Screens `33` to `38` are of a lab case of our own (scenario 1 demo image), made by
  `py -3.14 lab/report_shots.py <report.html> docs/gui2`.

## 16. Keyboard

Click the keyboard icon (or press `?`) for the full list: `/` search, `n` new case, `o` open a case, `j` Jobs,
`h` Case home, `w` workbench, `a` Add Data Source, `c` Assistant, `s` Start, `1` to `8` detail tabs, arrow keys and
Enter in tables, Shift+F10 for the file menu, Esc to close.

## 17. What GUI v2 does not do yet

- There is no password field for encrypted archives in Choose analyses; use the classic GUI's Analyze page.
- Jobs and batches are kept in memory. They are gone after the server stops, but their results stay in the case.
- The progress percentage is shown while hashing only. Analyses show their last printed line.
- Packages, settings and SSH login checks (`vuln run --ssh`), SNMP and other scanners' reports are not on the v2
  workspace yet; they are on the classic GUI's Vulnerability page.
- The Preview tab shows pictures, PDF facts with readable text, and plain text. Other files are shown as text,
  strings or hex.
- Recovery does not rebuild fragmented FAT files, does not follow NTFS attribute lists of deleted files, and recovers
  no ext4 file whose inode was cleared (G77). "Recovered" means "copied from space that is free now", not "the
  original".
- The Assistant's AI answers are checked for words, not meaning (G60); only one model was tried.
- "Analyze this file" needs a saved copy: recover a deleted entry or extract a live file first; entries that cannot
  be recovered stay listed only.
- File icons come from the name only.
- The print dialog itself is not tested automatically (headless Edge cannot press Print). The printed layout was
  checked by printing the report to PDF with Edge (A4, header and "Page N of M").

## Tools: verify, score, copy, search, CVE match (1.1, `42-tools.png`)

In a case, click **Tools** in the top bar. Each page runs the same `run.py` command as the classic GUI, shows the command,
shows its lines while it runs, and offers **Show the result** when it has finished. Pictures: `py -3.14 lab/gui2_tool_screenshots.py`.

1. **Verify hashes and custody** (`43-verify.png`). **Verify all fingerprints** hashes every evidence file again.
   Expected: `All fingerprints match.` A changed or missing file gives `NOT verified`. **Verify the custody chain** finds
   changed, removed or reordered lines of the log. Tamper-evident, not tamper-proof.
2. **Score against a truth file** (`44-score.png`). Choose the data source and give the full path of the ground truth
   (and, if you like, another tool's found list). Run the disk analysis first. The comparison sheet is shown and can be
   downloaded.
3. **Copy evidence** (`45-copy-evidence.png`). Full path of the source file and a new name. Expected: MD5, SHA-256,
   `equal` after the second read, and **Add as evidence**. Files only: devices are refused here, and the copier was never
   tried on a real disk.
4. **Search inside files** (`46-search-inside-files.png`). Texts, patterns or a hash list. The page lists the hits (200
   at a time; filter them by term and encoding), what was **not** searched, and the CSV file. Not found does not mean that it is not there.
5. **Match the CVE list to a saved scan** (`47-cve-match.png`). Full path of your CVE list (made with `run.py vuln data`)
   and the Nmap XML data source. A match means "possible", not "vulnerable". Nothing is sent to any computer.
