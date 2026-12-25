# Report format (Stage 3)

What a ForensicsRE report always contains, and the honesty rules it must pass before it is saved. Plain words; the
code is `forensicsre/report/` (model, document, honesty, case_report, case_pdf, pdf, save, share). Limits of all of this:
`docs/GAPS.md` (G26 to G29, G32, G35).

Analogy: a lab result slip. It lists what was measured, how sure the lab is, what was not measured and anything that
went wrong, and it is signed into the logbook. A slip that leaves out the "not measured" box is not handed out.

## 1. How a report is made

```
py -3.14 run.py report --case ID [--format html|pdf|both] [--no-recheck] [--share]
```

1. The report data is read from the case: `case.json`, `evidence.json`, `findings.jsonl`, `custody.jsonl`, the work
   files. The evidence is re-hashed (read only) unless `--no-recheck` is given; the report then says it was not
   re-checked. Nothing is analyzed again.
2. The report text is built as a list of pieces ("segments"). Each piece says whose words it is:
   - **tool**: the report maker's own wording;
   - **module**: written by an analysis module or a rule pack;
   - **examiner**: typed by the examiner (manual findings, case title, notes);
   - **evidence**: taken from the evidence or the case files (paths, locations, error messages, custody messages).
3. The honesty checks (section 4) read the data and the pieces. If any rule fails, **nothing is saved**, the reasons
   are printed, the exit code is 2, and a `report_refused` custody entry records the rule ids and counts (if that
   entry cannot be written, the screen says so and why; the reasons are still printed and the exit code stays 2).
4. The HTML prints the checked pieces together with the case records listed in section 2; the PDF is typeset from
   that HTML (1.1), so the two say the same. Headings (h1, h2, h3) never hold a line
   break, whatever their origin: a line break in a heading is shown as `[U+000A]` / `[U+000D]` (D-22). Module and
   examiner paragraphs keep their line breaks. The web pages and the terminal follow the same rule.
5. The files go into a new numbered folder `cases/<ID>/reports/R0001/` (then R0002, ...): `report.html`,
   `report.pdf`, `honesty-notes.json`. Each is written as `.partial`, flushed to disk and renamed.
6. Last, one `report_created` custody entry records the report number, time, formats, every file with its size and
   SHA-256, whether the evidence was re-checked, the number of honesty notes, whether the custody chain was intact,
   the custody fingerprint shown in the report, `fingerprint_mismatch`, and `share` (true or false). If the log
   changed in between, a `report_fingerprint_mismatch` entry follows.

Exit codes: 0 saved and logged (also when the custody chain is broken: the report says so loudly); 2 refused,
nothing saved; 3 files not saved completely, or saved but not logged; 1 bad command (for example a case id that is
not a plain id).

## 2. What a report always contains (in this order)

**Report round (2026-12-23, branch `gui2-24`):** `report.html` is now the *case report*
(`forensicsre/report/case_report.py`): a light, self-contained page laid out like a professional forensic report, for
screen and print. It holds everything listed in the table below, in 14 numbered sections: 1 Cover (title "Digital
Forensic Examination Report", case, report number, examiner, report time in UTC and local, tool and packs, where the
report's own SHA-256 is recorded, the honesty line), 2 Contents (links), 3 Executive summary (what was examined; 3 to
6 key points that are finding titles; a severity bar chart in inline SVG; evidence re-check; custody state; the main
limits), 4 Scope and authorization, 5 Evidence (one table), 6 Method (one row per analysis, recovery, extraction,
timeline and export: version, time, limits used, work files, oracle note), 7 Key findings (one card per finding of
severity low or higher and the information findings that list the most items; meaning, ordinary causes and next steps
come only from installed guide packs, named), 8 Findings in detail (grouped by category; item lists as tables, the
first 25 rows shown and the rest in a folded list; findings that list nearly the same items point to each other),
9 Deleted, recovered and carved files, 10 Exports, 11 Timeline excerpt (first 40 rows, note on local times),
12 Limitations (one numbered list grouped by topic, each text once with its finding ids; each finding says "Not
checked: see Limitations, items ..."; then the limits of this report and the warnings), 13 Chain of custody (check,
final fingerprint, every custody line shortened to one line), 14 Appendix (work files, glossary, examiner sign-off).
Print: A4, a page break before each section, table headers repeated, rows kept whole, "Case ID - Report number" at
the top and "Page N of M" at the bottom (CSS page margin boxes; checked with Edge, other browsers may leave them out).
The honesty checks run on the same segments as before, so a report is refused for the same reasons; the report maker's
own sentences are also checked for verdict words when the page is made. Sections 6, 9, 10, 11 and 13 read only work
files whose SHA-256 matches the custody log (`forensicsre/report/records.py`). `honesty-notes.json` is unchanged.

**The PDF (1.1; contents and fonts 1.2, `forensicsre/report/case_pdf.py`):** `report.pdf` is `report.html` typeset on A4
pages by our own PDF writer (standard library only): the same 14 sections, finding ids, numbers and sentences, "Case ID
- Report number" at the top and "Page N of M" at the bottom of every page. Each main section starts a new page. The
contents show each section's page number, and a click on an entry jumps there (a link inside the file; no link leads out
of it). The text is Helvetica and hash columns are Courier; both are built into PDF readers, so no font is embedded.
Differences from the screen: a long list is one table with every row (no folded rows, so the two "more rows" lines are
not there); other links are plain text; a character these fonts cannot draw is shown as its code.
`tests/test_v11_04.py` compares the two files, `tests/test_v12_05.py` checks the contents and fonts.

| Section | Contents |
|---|---|
| Header | Tool name and version, every installed pack with its version, the report time (UTC, `+00:00`), the report number (or "none (preview, not saved)") |
| Case | Case name, case id, examiner, created time, case folder (or "local path left out for sharing"), authorization and its statement |
| Summary | Counts of evidence, findings by severity and warnings; the custody result; per evidence item whether its fingerprint is unchanged, changed, unreadable or not re-checked; "Findings are indicators with a confidence level, not proof" |
| Evidence | Per item: path (or file name when shared), note, size, registered time, SHA-256, MD5, attention level in plain words |
| Vulnerability scan | Only in a case with a run of `run.py vuln run`: per run its title, every result with severity, confidence and how it was found (highest severity first), and what was not checked in this run. It repeats findings that stand in full below |
| Findings in detail | Every readable finding: title, id, severity, source, detail, evidence id, location, event time, recorded time, **confidence** ("not recorded" if none), **not checked** list ("not recorded" if empty), corrections both ways |
| Not checked | One case-wide list from all findings, each with the finding ids it came from |
| Limits of this report | The general limits (the report maker analyzes nothing itself; findings are indicators, not proof; missing "not checked" lists; no threat-intelligence lookup; the custody log is tamper-evident, not tamper-proof), the code legend, and for a shared report the three share-note sentences |
| Warnings | Every warning, one per line ("Warnings: none" when there are none) |
| Chain of custody | The verify result; the final fingerprint only for an intact chain, said to be from before this report was logged; damaged lines; the pack versions used, with "cannot be trusted" when the chain is broken |
| Work files | Each work file named in the custody log, with its recorded and current SHA-256 and status |

**Codes.** A character that is hidden or that controls the screen or the writing direction is shown as its code,
for example `[U+202E]`, never as itself. A literal `[U+` in text is shown as `[U+005B]U+`, so it cannot pass as a
real code. In the PDF, every character outside the Latin set is also a `[U+XXXX]` placeholder, and every page that
has one carries a note. Values from evidence inside tool sentences stand between double quotes; a double quote
inside such a value is shown as `[U+0022]`, so a value can never close the quotes.

## 3. A shared report (`--share`)

For handing a report to someone outside the case folder:

- the case folder line becomes "Case folder: local path left out for sharing";
- evidence paths show only the file name ("File name: notepad.exe");
- finding locations that are paths show only the file name (other locations, such as "offset 0x40", stay);
- work-file names that are paths show only the file name;
- the case folder, a full evidence path or a work-file path quoted in a warning is shortened in the same way;
- strict rule: after shortening, each of these fields is only a file name. It has no `/` or `\`, no drive letter
  such as `C:`, no `file:` link and no `~` (home folder or a short name such as `PROGRA~1`). If even the file name
  breaks this rule, the field shows "(file name left out for sharing)";
- three sentences among the limits say:
  - what was left out, and that the full paths stay in the case folder;
  - that text from evidence or modules elsewhere (finding titles and details, error messages, custody messages) may
    still contain paths;
  - that the examiner name, case title and authorization statement are kept. The screen also prints this list of
    kept identity fields;
- fingerprints, ids and findings are the same as in a normal report; `report_created` records `share: true`.

## 4. The honesty rules

Rule ids as the code reports them (`forensicsre/report/honesty.py`). The rule numbers of `docs/STAGE3_PLAN.md`
section 6 map as shown; plan rule 5 (no proof claims) is checked together with plan rule 4 under **R4**, and plan
rule 9 (the chat helper) is checked by the chat helper itself (`forensicsre/helper/chat.py`), not here.

| Rule | What is refused (plain words) |
|---|---|
| **D0** | The report text is not a proper list of pieces, or a piece has no section, no text or an unknown origin; a piece marked "exact" (printed without codes) that is not one of the fixed sentences in its own section |
| **R0** | The report data is not in the expected format |
| **R1** | A finding with a severity that is not allowed; a confidence that is not shown, invented, or different from the recorded one ("not recorded" when there is none) |
| **R2** | A finding whose "not checked" list is not shown, or is invented ("not recorded" when it is empty) |
| **R3** | A missing "Not checked", "Limits" or "Warnings" section (they appear even when empty); a "not checked" entry or a general limit not shown; the code legend missing |
| **R4** | A verdict or proof word in the tool's own wording ("safe", "clean", "malicious", "infected", "harmless", "benign", "proves", "proven", "proof", "definitely", "certainly", "guaranteed", "confirmed malware"; allowed: "does not mean the file is safe", "not proof", "not tamper-proof", and add-on names such as "Safe Run Box"); an attention level not shown; "NONE FOUND" without "does not mean the file is safe". The same words in module or examiner text are **notes** for review, not refusals (decision D1); evidence text is never judged |
| **R6** | Not repeatable: the tool name or version, the pack versions or the report time missing or not shown; a report time that is not UTC with `+00:00`; a wrong report number line; an intact chain without its final fingerprint, or a fingerprint line without "before this report was logged" |
| **R7** | Evidence that changed or could not be read without a warning about it |
| **R8** | A problem hidden: a warning not shown or malformed; a broken custody chain marked intact, given a final fingerprint, or without its warning and its "cannot be trusted" sentences; a "cannot be trusted" sentence on an intact chain; missing authorization without its warning; counts that do not match; the custody result not shown |
| **R10** | Sharing (`--share`): the case folder still in the data, or an evidence path, finding location or work-file name (in the data or on its printed line) that is not only a file name (a `/` or `\`, a drive-letter prefix, a `file:` link or a `~`); the left-out case folder line or the share note missing; or a share note in a report that is not shared. Paths in other text give **notes**, not refusals |

The honesty notes (module or examiner wording with a listed word, and paths left in other text of a shared report)
are printed on the screen and saved in `honesty-notes.json`; they are not printed in the report itself.

## 5. What a report does not do

It does not analyze, judge or prove anything; it repeats what the case records, with its limits. It does not change
the evidence or the case files; it adds only its own report folder and its custody entries. It cannot prevent
changes to the custody log; it can only show them. See `docs/GAPS.md` for the measured limits.
