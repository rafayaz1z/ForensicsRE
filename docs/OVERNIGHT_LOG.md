# Overnight log, branch `overnight-3c` (2026-12-12 to 2026-12-13)

Started from `baf51f9` (Stage 3b). Owner asleep; checkpoints 3c, 3d, 3e of `docs/STAGE3_PLAN.md`, one at a time,
then stop. Rules followed: no questions (decisions are written here with a default and a reason), no change to rule
packs, parsers, findings format or custody format, the report only reads, Python scripts only read and write inside
`D:\ForensicsRE`, no network, no deleting, no Ubuntu run, commit message files kept in `lab/out/`, each `git commit`
as its own command.

`git status` at the start: `On branch overnight-3c`, working tree clean.

---

## 3c: honesty checks in code (plan, written before any code)

**What I will build.** A new module `forensicsre/report/honesty.py`. It looks at two things before any report may be
saved:

1. **The report data** (from 3b), for example:
   * every finding carries correct "confidence recorded" and "not checked recorded" marks;
   * a custody chain that is not intact has no final fingerprint and has a warning;
   * changed or unreadable evidence has a warning;
   * the tool version, pack versions and general limits are present;
   * the counts match the lists.
2. **The report text**, as a list of pieces. Each piece says which **section** it belongs to, where the words come
   from (its **origin**: `tool` = the report maker's own wording, `module` = written by an analysis module such as a
   rule title, `examiner` = typed by the examiner, `evidence` = content taken from an evidence file) and optionally
   its **role** (for example "confidence" or "final_fingerprint"). Checks:
   * every finding shows its confidence and its "not checked" list, and "not recorded" where nothing was recorded;
   * the sections "Not checked", "Limits" and "Warnings" exist and contain every entry from the data;
   * every warning is shown (never hidden);
   * the final custody fingerprint is shown only when the chain is intact;
   * the tool version and pack versions are shown;
   * "NONE FOUND" is always followed by "this does not mean the file is safe";
   * the report maker's **own** text never uses verdict or proof words ("safe", "clean", "malicious", "infected",
     "harmless", "benign", "proves", "proven", "proof", "definitely", "certainly", "guaranteed", "confirmed malware")
     except inside a short list of approved honest phrases ("does not mean the file is safe", "not proof",
     "not tamper-proof").

The HTML and PDF writers (3d, 3e) will build these text pieces, and will have to pass the check before they return a
report.

**What it must never do:**
* change the report data or any file (it only reads its inputs);
* "fix" a problem silently. It lists every problem, and the caller must refuse the report;
* judge the evidence itself;
* treat evidence content or module text as the report maker's own claim.

**Decision for the owner (D1), default chosen:** the word check applies to the report maker's own text only. Module
text (finding titles and details written by analysis modules and rule packs) and examiner text are **not refused** for
words, only listed as **notes** for review. Evidence content is quoted and not checked for words.
*Reason:* the rule packs legitimately say things like "0 of 4,233 harmless Ubuntu files" (they describe the test set,
not the evidence), and tonight's rules forbid changing the rule packs. Refusing every report because of those
sentences would block all reports; ignoring them silently would hide them. Notes show them without blocking.

### 3c result: done

* **Code:** `forensicsre/report/honesty.py` (`check`, `enforce`, `HonestyError`, `verdict_words`).
* **Tests first:** `tests/test_stage3c_honesty.py`, 41 tests. On the old code every one failed (the module did not
  exist; `docs/oracle/stage3c-tests-first-2026-12-12.txt`; the 413 old tests passed in the same run). That file shows
  **56 errors for 41 tests** because some tests check several cases as sub-tests and each failing sub-test counts as
  one error (18 of the 56 are sub-test errors); all 56 are `ModuleNotFoundError`. (Corrected 2026-12-12 after the
  owner's read-only review; the first version of this line did not explain the 56.)
  After the code: **454 tests OK** on the first try.
* **Proof:** `lab/stage3_proof_3c.py`, output in `docs/oracle/stage3c-proof-2026-12-12.txt`:
  * the honest reference documents pass;
  * a document saying "The file is safe." or "This proves the attack." is refused, and so are a missing Limits
    section, a missing confidence line, a hidden warning and a made-up final fingerprint on a broken chain;
  * the data is unchanged by the checks;
  * 3 rule descriptions would appear as notes (all "harmless", describing the test set).
* **Not used:** notepad.exe. Tonight's rule "only read inside D:\ForensicsRE" forbids reading
  `C:\Windows\System32`, so the proof uses hand-built cases only. Its working folders are in `lab/out/overnight/`
  (git-ignored) and are left in place (no deleting).
* **New gap G27** (honesty check limits).
* **Command note:** the first proof run used `py -3.14 D:/ForensicsRE/lab/stage3_proof_3c.py` and took about 9 minutes
  before it returned. That form probably does not match the allow rule `py -3.14 lab/*` and waited for approval.
  From now on I use only the exact allowed form `py -3.14 lab/...`.
* **Test suite note:** the existing tests (which the owner asked me to run) make temporary folders in the system temp
  folder and remove them afterwards. That is how the test suite always works. My own proof scripts do not do this.
* **Committed:** `8038c49` (Stage 3c).

---

## Amendment from the owner (received during 3d)

Proof scripts run only as `py -3.14 lab/<name>.py`: relative path, no output redirect, no absolute path. Each script
writes its own output file with `open()` inside `docs/oracle/`. Tests run only as `py -3.14 -m unittest ...`. Nothing
else that is not on the allow list. If a prompt would still appear, log it and move on.

What changes for me:
* The 3d tests-first file (`docs/oracle/stage3d-tests-first-2026-12-12.txt`) had already been made with
  `py -3.14 -m unittest discover -s tests > file` before the amendment arrived. I keep it.
* From now on, test output files for `docs/oracle/` are written by a small lab script, `lab/run_tests_to_file.py`. It runs
  the same unittest discovery in-process and writes the result with `open()`. Plain test runs use
  `py -3.14 -m unittest discover -s tests` with no redirect.

## 3d: HTML report (plan, written before any code)

**What I will build.**

1. `forensicsre/report/document.py` turns the report data into the **text segments** (the report maker's wording)
   that 3c checks:
   * a header with the tool version, pack versions and report time;
   * the case and its authorization;
   * a **plain part** per evidence item (attention level in plain words, fingerprint re-check);
   * the **technical part** per finding (title, detail, severity, confidence, not checked, location, corrections);
   * "Not checked" for the whole case, "Limits", "Warnings", custody and work files.
2. `forensicsre/report/html.py` turns those segments into **one self-contained HTML page**. It first runs
   `honesty.enforce()`, so a dishonest report raises an error instead of being produced. It then prints **only** the
   checked segments, one element each.
   * Every piece of text is escaped, so `<script>` from evidence becomes visible text, never code.
   * The page has no scripts, no outside links, no images and a strict Content-Security-Policy.
   * Control characters and right-to-left override characters are shown as visible codes such as `[U+202E]`.
   * The page prints cleanly on paper.

It returns the HTML text. It does **not** save a file: saving and the "report_created" custody entry are 3f.

**What it must never do:**
* write any file or custody entry;
* print text that was not checked by the honesty checks;
* put case or evidence text into an HTML tag or attribute;
* load anything from outside (fonts, scripts, pictures);
* drop or shorten evidence text silently;
* call anything "safe" or "malicious".

**Decisions for the owner, defaults chosen:**
* **D2:** the honesty **notes** (for example "a rule description uses the word harmless") are **not printed inside the
  report**; they are returned to the caller, and 3f will show them on screen and in the custody entry.
  *Reason:* a note must quote the word, and the report maker's own text may not contain it.
* **D3:** control and text-direction characters (NUL, U+202E right-to-left override, and similar) are shown as
  `[U+XXXX]` codes, never removed silently and never printed raw.
  *Reason:* a right-to-left override can make `txt.exe` look like `exe.txt`; a hidden character must stay visible.
  Joiners used by Urdu, Arabic and emoji (U+200C, U+200D) stay as they are.
* **D4:** the golden file for 3d (closing G26 point 5) pins the HTML of a **synthetic** report (fixed data, no
  temporary paths, no clock). It catches unplanned changes; it does not prove the wording is right.

### 3d result: done

* **Code:**
  * `forensicsre/report/document.py` (`build_segments`): the report text, with a plain part (summary, evidence) and a
    technical part (every finding).
  * `forensicsre/report/html.py` (`render_html`, `visible`).
* **Tests first:** `tests/test_stage3d_html.py`, 21 tests. On the old code all 21 failed with ModuleNotFoundError,
  and the 454 old tests passed (`docs/oracle/stage3d-tests-first-2026-12-12.txt`).
  After the code: **475 tests OK** on the first run, and again after one small fix. The fix: a case-wide "not checked"
  entry typed only by the examiner is now marked origin "examiner", not "module".
* **Golden file:** `tests/data/golden_report_3d.html`, written by `py -3.14 lab/write_golden_3d.py` and reviewed by eye.
* **Proof:** `py -3.14 lab/stage3_proof_3d.py` writes `docs/oracle/stage3d-proof-2026-12-12.txt`.
  * In every page, the text elements are exactly the checked segments, in order. There is no loose text, no comment,
    no script, image or link tag.
  * In the broken case every warning is shown, "NOT intact" is shown, and there is no final fingerprint.
  * An added dishonest sentence is refused.
  * Hostile text stays visible text. The 20,000-character line is whole. Urdu, Chinese and emoji are kept. RLO, NUL
    and the lone surrogate are shown as codes, and none of them is left raw in the page.
  * Building the report and rendering it left the case folder unchanged.
  * The sample pages are in `lab/out/overnight/3d-*/` for the owner to open in a browser.
* **Found by the proof:** my proof folder was called `clean`, so the case-folder line produced a note. That line has
  origin "examiner", so it only gives a note. But a warning that quotes such a path is the tool's own text and would
  refuse the whole report. Recorded as **G28 point 1**, to be fixed before 3f.
* **Not done:** the pages were not opened in a real browser, and not printed (G28 point 2).
* **New gap G28.** Done for the HTML: G26 point 5 and G27 points 3 and 4.
* **Committed:** `818b091` (Stage 3d).

---

## 3e: own small PDF writer (plan, written before any code)

**What I will build.** `forensicsre/report/pdf.py` with `render_pdf(data)`, which returns the PDF bytes, the honesty
result and a small info dictionary (pages, placeholders). Standard library only.

* It uses the **same honesty-checked segments** as the HTML (`document.build_segments` + `honesty.enforce`), so the
  content is the same.
* **Latin text only.** A character the PDF cannot draw becomes a visible placeholder such as `[U+0627]`. Hidden
  characters (NUL, RLO) become the same codes as in the HTML. Every page that has a placeholder carries a note at the
  bottom, saying the HTML report shows the real text.
* Every text goes into the PDF as a **hex string** (`<48656C6C6F>`). Text from evidence therefore can never close a
  string and add PDF commands. There are no links, no actions, no JavaScript, no attachments and no forms.
* The same data always gives the same bytes. There is no clock: the date is the report time from the data.
* It writes nothing (saving is 3f).

**What it must never do:**
* drop or shorten text silently;
* print text that was not honesty-checked (the only extra text is fixed page furniture: the page number line and the
  placeholder note, which are tested against the word list);
* put any action, link, script or embedded file into the PDF;
* write a file.

**Decisions for the owner, defaults chosen:**
* **D5: no outside lab tool tonight.** The plan asks for the PDF text to be checked with a lab tool (`pdftotext` on
  Ubuntu or `pypdf` in `.venv-lab`). `.venv-lab` has only pefile, `pip install` and downloads are forbidden tonight,
  and there is no Ubuntu run tonight.
  * *Default:* tonight the text is checked by a separate lab script, `lab/pdf_text_check.py`. It is a small,
    general PDF reader written from scratch: it follows the xref table, page tree and content streams, and does not
    import `pdf.py`. It compares the PDF text with the text of the HTML report.
  * *Limit, said plainly:* the same author (me) wrote both sides, so this is **not an independent oracle**. The real
    check with `pdftotext`, and opening the files in two PDF readers, is left for the morning. The commands are below
    under "3e result".
* **D6: Courier only** (the built-in PDF fonts Courier and Courier-Bold, WinAnsi encoding).
  *Reason:* every Courier letter has the same width, so line wrapping is exact without width tables. The page looks
  like a typewriter report. Better fonts can come later.
* **D7: no golden PDF file.** Git on this PC turns LF into CRLF in text-looking files, and a PDF without NUL bytes
  looks like text to Git, so the byte offsets would break on checkout. The tests check structure, determinism and
  text instead. A golden PDF needs a `.gitattributes` entry `*.pdf binary`, which is the owner's call.

### 3e result: done on Windows; the outside lab-tool check is still open

* **Code:** `forensicsre/report/pdf.py` (`render_pdf`, `pdf_text`, `footer`, `is_furniture`).
* **Tests first:** `tests/test_stage3e_pdf.py`, 16 tests, with their own small PDF reader. On the old code all 16
  failed with ModuleNotFoundError, and the 475 old tests passed. The file
  `docs/oracle/stage3e-tests-first-2026-12-12.txt` was written by `py -3.14 lab/run_tests_to_file.py`, following the
  amendment (no redirect). After the code: **491 tests OK** on the first full run.
* **Proof:** `py -3.14 lab/stage3_proof_3e.py` writes `docs/oracle/stage3e-proof-2026-12-12.txt`.
  * The separate reader `lab/pdf_text_check.py` passes its self-check on hand-written PDFs that use features our
    writer never uses.
  * It reads the PDFs back. In all 4 cases (synthetic, clean, broken, hostile) the PDF text equals the HTML text apart
    from the placeholders.
  * In the hostile case: 23 pages and 112 placeholders. The note is on exactly the 6 pages that have placeholders.
  * No forbidden PDF key appears (JavaScript, OpenAction, URI, Launch, EmbeddedFile, AcroForm, Annots, FontFile).
    There is exactly one `%%EOF`, even though the evidence text contains `%%EOF`, `) Tj ET` and `/OpenAction`.
  * The same data gives the same bytes. The case folder is unchanged.
  * The PDF and HTML files are in `lab/out/overnight/3e-*/`.
* **Morning check, for the owner (not run tonight):**
  1. Copy one `lab/out/overnight/3e-*` folder to the Ubuntu VM.
  2. Run `pdftotext -layout hostile-case.pdf - | less`, and the same for the other three files. The text must match
     the HTML apart from the `[U+XXXX]` placeholders.
  3. If `qpdf` is installed, run `qpdf --check <file>.pdf`.
  4. Open each PDF in two readers (for example Edge and Firefox on Windows, or Evince on Ubuntu).
  5. Record the result in `docs/oracle/`.
* **New gap G29.**

---

## Final summary (overnight run, 2026-12-12)

**Done.** Three checkpoints, each with tests first, a proof, GAPS.md, CLAUDE.md section 14 and its own commit on
branch `overnight-3c`. `main`, `hardening` and `stage3` were not touched (`stage3` stays at `baf51f9`).

| Checkpoint | Commit | What it gives |
|---|---|---|
| 3c honesty checks | `8038c49` | `forensicsre/report/honesty.py`: a report that breaks the honesty rules is refused with every reason |
| 3d HTML report | `818b091` | `document.py` (report text as checked segments) and `html.py` (one self-contained page, everything escaped, no scripts) |
| 3e own PDF writer | the commit after this log entry | `pdf.py` (Latin text, `[U+XXXX]` placeholders and a page note, hex strings only, no actions) |

**Windows test count:** 491 tests OK (Windows 11, Python 3.14.6, `py -3.14 -m unittest discover -s tests`):
413 at the start, +41 (3c), +21 (3d), +16 (3e). Every new test file failed on the old code first. Those outputs are
in `docs/oracle/stage3c-`, `stage3d-` and `stage3e-tests-first-2026-12-12.txt`. No test failed after a change, so the
"fails twice, undo" rule was never needed.

**Decisions I made for you (each is a default you can change):**
* **D1 (3c):** verdict words in module or examiner text give notes, not refusals. Three rule descriptions in
  `linux.json` say "harmless" about their test set, and rule packs could not change tonight.
* **D2 (3d):** honesty notes are returned to the caller, not printed in the report (a note must quote the word).
* **D3 (3d):** control and direction characters (NUL, RLO, ...) are shown as `[U+XXXX]`. Urdu, Arabic and emoji
  joiners are kept.
* **D4 (3d):** the golden HTML file is built from fixed synthetic data.
* **D5 (3e):** no outside PDF lab tool tonight. The text was checked with my own separate reader, which is not an
  independent oracle; `pdftotext` and two readers are left for the morning.
* **D6 (3e):** Courier only, because exact line wrapping needs no width tables.
* **D7 (3e):** no golden PDF, because Git's LF-to-CRLF conversion would break it (it needs `.gitattributes`).

**Gaps found tonight:**
* **G27:** honesty check limits (English word list; D1; substring matching; checks see only the reported segments).
* **G28:** HTML limits. **Point 1 matters before 3f:** a warning that quotes a path or error message containing a
  listed word (for example a folder `clean`) makes the whole report be refused. The pages were not opened in a real
  browser.
* **G29:** PDF limits (not checked with an outside tool or opened in a reader yet; Latin only; Courier; no golden PDF).
* **Done along the way:** G26 point 5 (golden file), and G27 points 3 and 4 for the HTML.

**Not finished, or not done tonight:**
* No Ubuntu run (as instructed). The 454, 475 and 491 test counts are Windows only.
* The PDF is not checked with `pdftotext` or `pypdf`, and not opened in any PDF reader (G29 point 1).
* The HTML is not opened in a browser and not printed (G28 point 2).
* The proofs use hand-built cases only. The notepad.exe case was not used, because tonight's rule allowed reading
  only inside the project.
* 3f (`run.py report`, saving, the `report_created` custody entry) was not started, as instructed.

**Command notes:**
* The first 3c proof run (`py -3.14 D:/ForensicsRE/lab/...` with a redirect) took about 9 minutes before it
  returned, probably because it waited for approval.
* After your amendment I ran proof scripts only as `py -3.14 lab/<name>.py`. Each wrote its own output file. Tests ran
  as `py -3.14 -m unittest ...`, plus `py -3.14 lab/run_tests_to_file.py` for the saved tests-first file.
* One test command form, `py -3.14 -m unittest test_stage3e_pdf`, could not find the module from the project root. I
  used `py -3.14 -m unittest discover -s tests -p "test_stage3e_pdf.py"` instead.
* No command was blocked by the permission rules after the amendment.
* Leftover working folders are in `lab/out/overnight/` (git-ignored, nothing deleted): 3c, 3d and 3e cases and sample
  pages.

## After the overnight run (2026-12-12, owner awake)

* **Read-only review** (nothing changed): branch, HEAD and the untouched core files confirmed; the 4 report files
  reviewed; sample checks passed; Ubuntu 26.04.1 ran the 491 tests OK; `pdftotext` text equals the HTML apart from
  placeholders; `pdfinfo`, `pdffonts` and 9 `pdftoppm` page images showed no problem. Found: headings without a wrap
  rule, `/Producer` built from unchecked data, and the unexplained 56 errors (corrected in the 3c entry above).
* **Checkpoint 3e2** (owner's instructions, owner awake): fixes for those findings plus G28 point 1, the add-on name
  list, the broken-chain sentences and doc additions. See CLAUDE.md section 14 and `docs/oracle/stage3e2-*.txt`.
