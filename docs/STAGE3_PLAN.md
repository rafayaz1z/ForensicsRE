# Stage 3 plan: report maker, findings notebook, chat helper

Written 2026-12-12 on branch `stage3` (made from `main` at `b60fd67`, tag `stage1.5-done`).
**Planning only** when written. The owner answered the questions on 2026-12-12 (section 10, "Decisions").
Checkpoint 3a has started; 3b and later wait for the owner.

---

## 1. The goal in simple words

Stage 3 turns what the tool already finds into something a person can **read** and **ask about**.

* **Report maker:** one command makes a report of a case, as an **HTML page** and as a **PDF**.
  Analogy: the findings are loose notes in a notebook; the report is the clean, bound copy you hand in.
* **Findings notebook:** the notes themselves, in the standard format (`docs/FINDINGS_FORMAT.md`). It exists
  already; Stage 3 makes it safer to read, adds corrections, and makes it easy to filter.
* **Chat helper:** you ask "what should I do next?" and it answers from **guides** (playbooks) and a **rule table**,
  pointing to the findings it used. It can suggest an add-on, but it never runs anything unless you agree.
  An **optional AI** (for example LM Studio on your own PC) may improve the wording. It never decides.

**Done-check (from CLAUDE.md section 12):** the owner can ask what to do next and get a report.

**Status 2026-12-12 (session c, branch `stage3i`):** 3i (`run.py serve`, local web page on 127.0.0.1) and 3j (`run.py ask --ai`, optional AI connector, off by default) built and tested on Windows 11 and Ubuntu 26.04.1 with fake servers only (CLAUDE.md section 14). **Still to do by the owner for 3j: fill in the LM Studio model name** (copy `ai_config.example.json` to `ai_config.json`, set `enabled` to true and `model` to the model name LM Studio shows; the address stays `http://127.0.0.1:1234/v1` unless LM Studio uses another port). No real model has been tried yet. 3k (session c task 4): Coverage Board and manifests updated (Chat helper Partial with web page and optional AI; AI Connector add-on partial).

**Status 2026-12-12 (session b):** 3a to 3h and 3f2 built and tested on Windows 11 and Ubuntu 26.04.1 (CLAUDE.md section 14); 3i (web page) and 3j (optional AI) not started. The share honesty rule is **R10** in the code (rule 9 below is the chat helper rule); every code rule id is explained in `docs/REPORT_FORMAT.md`.
In practice: on a case with `notepad.exe` (Windows) and on one with `/bin/ls` (Ubuntu), `run.py report` makes an
HTML and a PDF report that pass the honesty checks (section 6), and `run.py ask` answers "what next?" with cited
findings and add-on suggestions. Everything works with **no AI and no internet**.

**Not in Stage 3:** threat-intelligence lookups and the `threat_intelligence` manifest (Stage 3b, decision Q6),
the university report style (decision Q2: the owner will say whether the course needs a template), timelines
(Stage 4), team features, signing reports with a key.

---

## 2. What already exists and can be reused

| Part | Where | What it gives us | What is missing for Stage 3 |
|---|---|---|---|
| Findings in the standard format | `forensicsre/core/findings.py`, `docs/FINDINGS_FORMAT.md` | `Finding` with severity, confidence, `not_checked`, tags; append-only `findings.jsonl` | Reading a damaged line crashes (`Finding(**json)` fails on a bad or unknown field: breaks "fail safely"). No way to mark a correction. No filter or "show one finding" command. The CLI cannot set tags or event time |
| Chain of custody | `forensicsre/core/custody.py` | Every step logged with tool and pack versions; `verify()` and the final fingerprint | Nothing; the report will **read** it and **add one entry** ("report_created") |
| Case and authorization | `forensicsre/core/case.py` | Case folder with an empty `reports/` folder already made; authorization statement and time in `case.json` | Nothing |
| Evidence register | `forensicsre/core/evidence.py` | Fingerprints and `verify()` (re-hash) | Nothing; the report re-checks the evidence before it is written |
| Plain summary with honesty rules | `forensicsre/engines/binary/summary.py` | Attention levels, the "not proof" disclaimer, the "does not mean the file is safe" wording | Only for programs. The same rules must hold for the whole report |
| Per-analysis JSON report | `addons/programs_malware/analyze.py` | `work/E001-programs_malware-001.json` with everything, plus strings and indicators; fingerprints in custody | Nothing; the report links to these files and repeats their fingerprints |
| Pack manager | `forensicsre/core/packs.py` | Guide packs are a known pack type; `starter-guides` 0.1.0 exists as an **empty placeholder** | The guides themselves, and a guide loader |
| Guide format | `docs/GUIDE_FORMAT.md` | The agreed fields: id, title, trigger, meaning, next steps, suggests, teaching, limits | A machine-readable version (JSON) and its rules |
| Add-on manifests | `addons/*/addon.json` (25) | `suggests_for` lists (for example `pe_program`, `elf_program`), status and stage | The `report_styles` and `ai_connector` manifests are "planned"; `threat_intelligence` (26th) is to be added (question Q6) |
| Coverage Board | `forensicsre/core/coverage.py` | Text and Markdown board | It will move "Report maker", "Chat helper", "AI Connector" from Planned to Partial |
| Test builders and the guard idea | `tests/builders.py`, `tests/test_detection_guard.py` | Hand-built samples; the "golden file" and "must not change" style of proof | Hand-built **cases** (section 7) |

Small mistakes found while reading: **fixed 2026-12-12** in a separate docs commit (decision Q8). The manifest note
now gives the rule count counted from the pack files (57 in rule pack 0.5.0), the Coverage Board was regenerated
(it also showed the pack as v0.1.0), and CLAUDE.md section 6 was updated.

---

## 3. Files and modules to add (proposal)

```
forensicsre/report/__init__.py
forensicsre/report/model.py        builds ONE report object from a case (pure data, no HTML)
forensicsre/report/honesty.py      the honesty checks of section 6 (used by tests AND before every report is saved)
forensicsre/report/html.py         HTML writer: one self-contained file, no scripts, everything escaped
forensicsre/report/pdf.py          our own small PDF writer (decision Q1), standard library only
forensicsre/helper/__init__.py
forensicsre/helper/guides.py       loads and checks guides from guide packs
forensicsre/helper/rules.py        the rule table: findings and evidence types -> guides and add-on suggestions
forensicsre/helper/chat.py         answers questions; every answer cites findings; logs to custody
forensicsre/helper/web.py          local web page (standard library http.server, 127.0.0.1 only)
forensicsre/helper/ai.py           optional AI connector (urllib only), wording only, off by default,
                                   local addresses only unless switched (decision Q5)
packs/guide_packs/starter-guides/  guides 0.2.0: the first playbooks (see 3f)
docs/REPORT_FORMAT.md              what a report always contains, and the honesty rules
docs/STAGE3_PLAN.md                this file
tests/test_stage3_*.py             tests per checkpoint
tests/cases.py                     builder for hand-built test cases (section 7)
```

Changes to existing files: `findings.py` (safe reading, corrections, filters), `cli.py` (new commands `report`,
`ask`, `serve`, `finding show`), `core_components.json` and manifests (status), `CLAUDE.md`, `docs/GAPS.md`.

New commands (proposal):

```
run.py report --case ID [--format html|pdf|both]     writes cases/ID/reports/report-001.html (and .pdf)
run.py finding show --case ID F0003
run.py finding list --case ID [--severity medium] [--tag capability] [--evidence E001]
run.py ask --case ID "what should I do next?"
run.py serve --case ID                                 local web page with chat, findings, report, board
```

---

## 4. Order of small checkpoints

Each checkpoint follows the working agreement: **tests first, shown failing on the old code**, then the change,
then a **proof**, then `GAPS.md` and `CLAUDE.md` section 14, then a commit. Each one is small enough to finish in
one sitting.

| # | Checkpoint | Tests first (examples) | Proof |
|---|---|---|---|
| 3a | **Findings notebook hardening.** A damaged or unknown line is reported as "could not read line N" and skipped, never a crash. Corrections: one optional field `corrects` (decision Q3, backward compatible). Filters and `finding show`. Tags and event time in the CLI | A `findings.jsonl` with a broken line, an extra field, a wrong severity; a correction that points to a missing finding | Every existing test still passes; old `findings.jsonl` files (from Stage 1 runs) read the same as before (golden copy) |
| 3b | **Report model.** One function turns a case into a report object: case and authorization, evidence with a fresh re-check, findings grouped by evidence and severity, every `not_checked` entry, custody check result and final fingerprint, tool and pack versions, "what this report does not cover" | Hand-built cases: empty case, one program, changed evidence, broken custody chain, a correction | Golden report object for each hand-built case (time fixed in tests). A broken chain or changed evidence **appears in the report** as a warning, it is not hidden |
| 3c | **Honesty checks.** Code that refuses to save a report that breaks the rules of section 6 (for example a finding without confidence shown, a missing "not checked" section, a forbidden word in the tool's own text) | Reports built to break each rule, one by one | Each broken report is refused with a clear reason; the good ones pass |
| 3d | **HTML report.** One file, no outside links, no scripts, readable when printed. Every text from evidence is escaped | Hostile text in findings: `<script>`, `"><img onerror=...>`, very long lines, right-to-left override characters, NUL bytes, Urdu and Chinese text | Golden HTML for the hand-built cases; a test that no hostile text survives unescaped; the report's fingerprint is in the custody log; evidence fingerprints unchanged afterwards |
| 3e | **PDF report** with our own small writer (decision Q1). Same content as the HTML. Latin text only: any character it cannot draw is replaced by a visible placeholder, and a note on the page says so | Same hand-built cases, plus non-Latin text (placeholder and note must appear) | Lab oracle: the PDF's text, extracted with a lab tool (for example `pdftotext` on Ubuntu or `pypdf` in `.venv-lab`), matches the HTML text apart from the placeholders; the file opens in two PDF readers. Browser "print to PDF" of the HTML is documented only as a fallback |
| 3f | **`run.py report` and the done-check report.** Custody entry "report_created" with the report's fingerprint | CLI tests in a throw-away folder | `notepad.exe` case on Windows and `/bin/ls` case on Ubuntu; custody chain intact; evidence unchanged |
| 3f (additions, 2026-12-12) | **(a) Code legend:** add to the report's "Limits of this report" the sentence: "Codes such as [U+202E] stand for a character shown as its code: one that is hidden or controls the text, one this report cannot show, or one coded on purpose (a double quote or a line break inside a quoted value). Text that itself contains "[U+" is shown as "[U+005B]U+"." **PDF note** (replaces `PLACEHOLDER_NOTE`, which today says only "a character this PDF cannot draw"): "Note: [U+XXXX] = a character shown as its code: one this PDF cannot draw, or one coded on purpose (see "Limits of this report"). The HTML report shows the real text of the characters this PDF cannot draw." Both are tool text and must pass the honesty word check. **(c) "[shortened]" marker:** error messages cut to 200 characters in `model.py` (lines with `str(exc)[:200]`) show a visible " [shortened]" at the cut, outside the quoted value (G26 point 6). **(d) Question for the owner:** add a `.gitattributes` with `*.pdf binary` and `tests/data/golden_* text eol=lf`, so golden files are not shown as changed after a regeneration on Windows (today they differ only in line endings; G29 point 4)? | Tests: the legend sentence is in every report and passes the word check; a page with only a `[U+0022]` code carries the new note; a 300-character error shows exactly 200 characters plus " [shortened]" | Same as 3f |
| 3f2 | **Sharing a report without the local case folder path** (`--share`, moved out of 3f by the owner, 2026-12-12). The case folder line and evidence paths are left out or shortened to the file name; the report says what was left out; the custody entry records it | Tests that a shared report has no case-folder or home path in the known fields; honesty rule for the "left out" line | A shared report of the `notepad.exe` case shows no `C:\Users\...` path |
| 3g | **Guides.** Guide pack `starter-guides` 0.2.0 with the first guides: malware triage, PE analysis, ELF analysis, ransomware, anti-forensics, log tampering, image tampering. Guide loader with checks | Like rules: **every guide has a known trigger example**; a guide without one fails the tests. Broken guide files are refused, not guessed | Loader test on the pack; pack version recorded in custody |
| 3h | **Chat helper without AI.** `run.py ask`. Answers "what next?", "why is this medium?", "what was not checked?". Suggestions show: the add-on, the reason (exact trigger and finding id), what it would do, any risk, and the choices Run it / Install it first / Not now | A table of hand-built cases with the expected guides and suggestions; a test that asking never runs an add-on | Table test; every answer lists the finding ids it used; every question is logged in custody with **only the question id, the finding ids used and a SHA-256 of the answer** (not the question or answer text: they can quote evidence and would grow the log; owner, 2026-12-12). **Add-on descriptions read from `addons/*/addon.json` get origin "module", not "tool"** (they are written by add-on authors; owner, 2026-12-12) |
| 3i | **Local web page** (stays last but one, decision Q4). `run.py serve`: findings, report, Coverage Board and chat in the browser. Listens **only on 127.0.0.1** (no setting to change that), uses a random access code per start, **and checks the Host header as well as the access code** (only `127.0.0.1:<port>` and `localhost:<port>` are accepted, against DNS rebinding; owner, 2026-12-12), read-only by default; "Run it" asks for confirmation | Tests with a local test client: wrong address refused, wrong or missing Host header refused, missing access code refused, hostile text escaped | Same answers as `run.py ask` for the same case (shared code); manual check in a browser on Windows and Ubuntu |
| 3j | **Optional AI connector.** Off by default. Talks to a local LM Studio server (OpenAI-style API) with `urllib`; the owner gives the model name at 3j. Only local addresses by default; a non-local address needs an explicit switch, and every send of case data to it is logged in custody (decision Q5). Only rewrites the wording of an answer the rules already made; labelled "wording by AI" | A fake local AI server in the tests; AI missing, slow, or returning nonsense | With AI on and off, the **same guides, suggestions and cited findings**; only the wording differs. Works fully with no AI |
| 3k | **Close Stage 3.** Coverage Board, manifests, `docs/REPORT_FORMAT.md`, GAPS review, all tests on Windows 11 and Ubuntu | | Owner runs the done-check on both systems |

If time is short, 3a to 3f (report) and 3g to 3h (chat on the command line) are the core. 3i and 3j can follow.

---

## 5. Who reads the report, and what it always contains (proposal)

A report has two parts:

1. **Plain part** (for a teacher, manager or court reader): what was examined, by whom, under which authorization;
   the attention level of each item in plain words; what was **not** checked; how sure we are.
2. **Technical part** (for another examiner): every finding in full, evidence fingerprints, re-check results,
   custody check result and final fingerprint, tool version, every pack version, links to the work files and their
   fingerprints.

Always present, even when empty: "Not checked", "Limits of this report", "Warnings" (for example "the custody
chain is broken at entry 7" or "evidence E002 has changed since it was registered").

---

## 6. Honesty rules every report must follow

These come from CLAUDE.md section 4 and the existing summary rules. They are checked **in code** (3c) before a
report is saved, not only promised.

1. **Every finding shows its confidence** (low, medium, high) next to its severity. If a finding has no
   confidence, the report says "confidence not recorded"; it never guesses one.
2. **Every finding shows its "not checked" list.** If it is empty, the report says "not recorded" (that is not the
   same as "everything was checked").
3. **The report has a "Not checked" section for the whole case**, built from all findings plus the general limits
   (for example "files were not run", "packed code was not unpacked", "no threat-intelligence lookup was made").
4. **Never "safe", "clean", "malicious", "infected" or "harmless" as a verdict.** The tool says attention levels
   (HIGH, MEDIUM, LOW, NONE FOUND). "NONE FOUND" always comes with "this does not mean the file is safe".
   The check looks at the tool's **own** text; words that come from evidence (for example a string inside a file)
   are shown quoted and marked as evidence content.
5. **No proof claims.** Words such as "proves", "confirmed malware", "definitely" are not used by the tool. The
   report states evidence, confidence and limits. A finding of severity "high" is "a strong indicator", not proof.
6. **Repeatable.** The report records the tool version, every pack version, the time, and the custody chain's
   final fingerprint, and it is itself fingerprinted and logged in the custody log.
7. **Evidence is never changed.** The report is written only into `cases/<ID>/reports/`. The evidence is
   re-checked (re-hashed) before the report is made, and the result is printed in the report.
8. **Problems are shown, not hidden.** A broken custody chain, a changed evidence file, a finding line that could
   not be read: all appear in the "Warnings" section.
9. **The chat helper follows the same rules,** cites the finding ids behind every answer, and labels any AI wording
   as such.

---

## 7. Test data we need

* **Hand-built cases** (new `tests/cases.py`, like `tests/builders.py` builds files): an empty case; a case with one
  analyzed hand-built program; a case with a corrected finding; a case whose evidence was changed after
  registration; a case whose custody log was edited (broken chain); a case with many findings (speed).
* **Hostile text** inside findings (only text, nothing that runs): HTML and script tags, very long lines,
  right-to-left override, NUL and control characters, emoji, Urdu, Chinese.
* **Real but harmless files** for the done-check: `C:\Windows\System32\notepad.exe` (Windows) and `/bin/ls`
  (Ubuntu), as in Stage 1. Maybe one large file (for example `EXCEL.EXE`) for a long report.
* **Manual findings** to trigger guides that no engine can trigger yet (log tampering, image tampering, ransomware),
  clearly marked `source: manual` in tests.
* **No real malware** is needed for Stage 3.
* **Lab oracles (never in the product):** a PDF text extractor (`pdftotext` on Ubuntu, or `pypdf` in `.venv-lab`),
  an HTML checker (Python's own `html.parser` in a test is enough), two PDF readers for a visual check.

---

## 8. Risks

| Risk | Why it matters | What we do |
|---|---|---|
| **Evidence text inside an HTML page** | A string from a suspicious file could contain `<script>`; opening the report could run it | Escape everything; no scripts at all in the report; a strict "no scripts" setting in the page header; hostile-text tests (3d) |
| **The report says more than the findings** | That would break "honest results" | The report is built only from the findings, evidence and custody files; the honesty checks (3c) run before saving |
| **PDF and non-English text** | Our own writer handles basic Latin letters only (decision Q1); evidence often has other scripts | Characters it cannot draw become a visible placeholder (for example `[U+0627]`) and the page carries a note; the HTML report shows the real text |
| **AI makes things up or is tricked** | Evidence strings can contain instructions aimed at an AI ("ignore your rules ...") | The AI only rewrites an answer the rules made; it cannot run add-ons or pick suggestions; its text is labelled; off by default; tests compare AI on and off |
| **AI sends case data away** | A non-local AI server would see case details | Default: only local addresses allowed; anything else needs an explicit switch, and every send is logged in custody (decision Q5) |
| **Local web page reached by others** | Another program or person on the PC or network could open it | Listen on 127.0.0.1 only; random access code; read-only by default; confirmation before any action |
| **Scope grows** | A web interface can eat the whole stage | Command line first (3f, 3h); web page and AI last (3i, 3j) |
| **Golden tests break because of time and dates** | Reports contain the current time | The time is passed in during tests |
| **Windows and Ubuntu differences** | Paths, line endings, opening a browser | `pathlib`, UTF-8, `newline="\n"`; tests on both systems at every checkpoint |
| **Format change to findings** | Old case folders must still read | A new optional field only; a golden test on old findings files (3a) |

---

## 9. What this plan does not change

No rule pack, parser or Stage 1 behaviour changes in Stage 3. The detection guard and the golden rule tests must
stay green at every checkpoint. I1 stays held; gaps G1 to G5, G8 and G13 stay open.

---

## 10. Questions for the owner

* **Q1. PDF: which way?**
  (a) our own small PDF writer (standard library only; simple layout; basic Latin text first, other characters shown
  as codes), (b) a general PDF library such as `fpdf2` (allowed by CLAUDE.md section 3; better fonts and Unicode;
  one extra dependency), or (c) only "print to PDF" from the HTML in the browser (no automatic PDF).
  Suggestion: (a) first, because it keeps the tool free of extra installs and fully testable; switch to (b) if
  non-Latin text in PDFs becomes important.
* **Q2.** Should the **university report format** (Report Styles add-on) be part of Stage 3? If yes, please share the
  template or rules.
* **Q3. Corrections:** may we add one **optional** field to the findings format, for example `corrects: "F0003"`,
  so a correction is a new finding that points to the old one (as `FINDINGS_FORMAT.md` already promises)?
* **Q4.** Web page in Stage 3 (checkpoint 3i), or command-line chat only in Stage 3 and the web page later?
* **Q5. AI:** which LM Studio model and address will you use? Is it fine that only `localhost` addresses are allowed
  by default?
* **Q6.** CLAUDE.md section 7 says to add the `threat_intelligence` manifest (26th add-on) "when Stage 3 starts".
  Add it now as "planned", or wait for Stage 3b?
* **Q7. Order:** CLAUDE.md section 12 lists Stage 1b (Code Viewer) and Stage 2 (Pictures) before Stage 3, and the
  last "Next" line suggested closing gaps G1 to G8 first. Please confirm: Stage 3 now, the others later.
* **Q8.** May we fix the two small mistakes found while reading (the "46 capability rules" note and the outdated
  sentence in CLAUDE.md section 6) in the first Stage 3 commit?

### Decisions (owner, 2026-12-12)

| Question | Decision |
|---|---|
| Q1 PDF | Our own small PDF writer first, Latin text only, with a visible placeholder note for text it cannot draw. The PDF text is checked against a lab tool. Browser print-to-PDF only as a fallback |
| Q2 University format | Not in Stage 3. The owner will say whether the course needs a template |
| Q3 Corrections | Yes: one optional field, backward compatible, with a test that old findings files still read |
| Q4 Web page | Keep 3i last (before the AI connector); it must listen on 127.0.0.1 only |
| Q5 AI | Local addresses only by default. Sending case data to a non-local address needs an explicit switch and a custody log entry. The owner gives the model name at 3j |
| Q6 Threat-intelligence manifest | Later (Stage 3b) |
| Q7 Order | Stage 3 now; Stage 1b, Stage 2 and gaps G1 to G8 later |
| Q8 Small fixes | Yes, as a separate small docs commit, with the rule count taken from the pack. Done 2026-12-12 |

### Decisions for checkpoint 3f (owner, 2026-12-12)

From the owner's answers to the 3f plan questions. 3f is **not started**; this table is what it will follow.

| Topic | Decision |
|---|---|
| Refused report | Nothing is saved, no report folder is made, the reasons are printed, exit code 2. A custody entry `report_refused` is logged with **rule ids and counts only** (no problem texts: they can quote evidence) |
| Where reports go | **One folder per report**: `cases/<ID>/reports/R0001/` with `report.html`, `report.pdf`, `honesty-notes.json`. Never overwritten; only inside `reports/` |
| Report number | The next number is read **tentatively**, then the report is built and honesty-checked **with that number**, then the folder is made with `mkdir` (fails if it exists). If the number was taken in between, the number is recomputed and the report is **built and checked again**. The report prints its own number (for example "Report R0001") |
| Broken custody chain | The report **is saved**, exit code 0, with a **loud warning** on screen; the report carries the "NOT intact" result and the "cannot be trusted" sentences; the `report_created` entry records **`custody_intact: false`** |
| Honesty notes (D2) | Printed on screen after saving. Saved as `honesty-notes.json` in the report folder; its **SHA-256 goes into the `report_created` entry** with the other files (the entry keeps the count, not the texts) |
| Default format | `--format both` (HTML and PDF); `html` or `pdf` make only that file |
| `--share` | **Moved to 3f2** (see the checkpoint table). 3f still prints the local case folder path (G26 point) |
| Terminal output | **Every string the report command prints to the terminal passes through `visible()`** (codes for control characters, line breaks inside values and a literal `[U+`), so a value from evidence cannot move the cursor, clear the screen or fake a line |
| Other commands (G31) | **First** check whether `finding show`, `finding list`, `custody show` and `evidence list` print text from evidence raw, and report it. Record it as **new gap G31 in the 3f commit**; **no fix in 3f** |
| Custody format unchanged | A **test first** that `CustodyLog.record()` accepts the actions `report_created` and `report_refused` with **no change to `custody.py`**, and that the chain still verifies |
| Third custody action (added in 3f, listed 3f3) | `report_fingerprint_mismatch`: added only when another program wrote to the custody log between the last check and the `report_created` append; it records the report id, the fingerprint shown and the entry's `prev_hash` (an entry is never changed after it is written). 3f3: `custody.py` now locks around the append (owner decision c); the entry format is unchanged |
| Case id | A **test first** that `--case ../x` and an absolute path as the case id are **refused** (no folder made, nothing written outside `cases/`) |
| Done-check | As planned on `notepad.exe` (Windows) and `/bin/ls` (Ubuntu), **plus**: copy the case to a throw-away folder, tamper one custody line in the copy, and show that the report **still saves**, says **NOT intact**, carries the **"cannot be trusted"** sentences and records **`custody_intact: false`** in its `report_created` entry. `py -3.14 run.py ...` asks the owner for permission (the permission file allows only `py -3.14 lab/*`) |
| 3h (noted now) | Add-on descriptions from the manifests get origin **"module"**, not "tool" (also in the 3h row above) |

Still to settle when 3f starts (from the 3f plan, not yet decided): the exact fingerprint wording ("... before this report was logged ..."), exit code 3 when the files are saved but the custody entry cannot be written, and the honesty rule that the report time is timezone-aware UTC.
