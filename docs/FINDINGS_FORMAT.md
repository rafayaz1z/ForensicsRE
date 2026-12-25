# Findings format (shared document 1 of 4)

Every module, now and later, reports discoveries in this one shape. The report maker,
the chat helper and the Coverage Board only ever read this format.

One finding is one line of JSON in `cases/<CASE>/findings.jsonl`.

| Field | Meaning |
|---|---|
| id | F0001, F0002 ... assigned automatically |
| title | One short sentence |
| detail | The explanation in plain words |
| severity | info, low, medium, high, critical |
| source | The module that produced it, or `manual` |
| created | When it was recorded (UTC) |
| evidence_id | Which evidence item (E001 ...) it came from |
| location | Path or offset inside the evidence |
| event_time | When it happened, if known (ISO 8601) |
| confidence | low, medium or high. Never used for proof |
| tags | Free labels such as `ransomware` |
| not_checked | List of things this module could NOT check. Shown in the report |
| corrects | **Optional** (Stage 3a, 2026-12-12). The id of an earlier finding that this finding corrects. Left out of the line when not used, so older files and ordinary findings look exactly as before |

Rules: a finding never claims proof. It states evidence, confidence and limits.
Findings are append-only. A correction is a new finding that refers to the old one with `corrects`;
the old finding is never changed or deleted. It must point to a finding that exists.

Reading (Stage 3a): a line that is not valid UTF-8 or JSON, is not an object, misses a required field
(id, title, detail, severity, source, created), has an unknown field, a wrong type or a value outside the
allowed lists is **skipped and reported** as "could not read line N: <reason>". The tool never crashes on
it and never guesses. The file is not changed. New ids never reuse a number seen on any line, damaged
lines included, and a new finding after a half line (power cut) starts on a fresh line.

Commands: `run.py finding add` (`--tags`, `--event-time`, `--corrects`, `--not-checked`),
`run.py finding list` (`--severity`, `--min-severity`, `--tag`, `--evidence`, `--source`),
`run.py finding show F0003`.
