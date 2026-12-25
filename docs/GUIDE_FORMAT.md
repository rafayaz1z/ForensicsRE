# Guide (playbook) format (shared document 4 of 4)

A guide tells the chat helper what a finding means and what to do next.
Guides live in guide packs. Stage 3 fills them in; this is the agreed shape.

```
id:          log-clearing
title:       Event logs were cleared
trigger:     finding tag "cleared_logs" or event id 1102
meaning:     Someone removed the record of what happened on this computer.
next_steps:  1. Check for other signs of cleanup  2. Compare file dates  3. Look for deleted logs
suggests:    anti_cover_up
teaching:    Why attackers clear logs and where copies may still exist.
limits:      Clearing logs is also done by normal maintenance.
```

Every suggestion the helper makes must show: the add-on, the reason (the exact trigger),
what it will do, any risk, and the buttons Run it / Install it first / Not now.

## Machine-readable form (checkpoint 3g, 2026-12-12)

Guide packs store their guides in `guides.json` next to `pack.json`, format `forensicsre-guides/1`:

```json
{"format": "forensicsre-guides/1",
 "guides": [{
   "id": "log-tampering",
   "title": "Event logs were cleared or changed",
   "trigger": {"finding_tags": ["cleared_logs", "event:1102"], "title_words": ["log cleared"]},
   "meaning": "...",
   "next_steps": ["...", "..."],
   "suggests": ["anti_cover_up"],
   "teaching": [{"term": "event 1102", "meaning": "..."}],
   "limits": ["Clearing logs is also done by normal maintenance."],
   "example": {"finding": {"tags": ["cleared_logs"], "title": "Security log cleared", "severity": "high"}}
 }]}
```

- `trigger` conditions: `finding_tags` (exact tag), `finding_tag_prefixes`, `title_words` (whole words or phrases in a
  finding title, any case), `evidence_types` (the evidence register's `type`). Any one condition is enough.
- Optional `requires_tags` (guide pack 0.3.1, format unchanged): a list of tags of which a finding must carry at
  least one before any finding condition can match ("and" filter). It applies to findings only, needs at least one
  finding condition (`finding_tags`, `finding_tag_prefixes` or `title_words`) and is never a condition on its own.
  Example: malware-triage fires on `attention:high`/`attention:medium` only for findings tagged `pe` or `elf`.
- `example` is the **known trigger example**: a hand-built finding (`tags`, `title`, `severity`, optional `source`)
  or `{"evidence_type": "..."}`. It must match the guide's own trigger. A guide without one is refused.
- Optional `replaces` (2026-12-18): ids of more general guides that are not shown when this guide matches a finding of the
  case. Example: `event-log-cleared` replaces `log-tampering`.
- Several guide packs can be installed (2026-12-18): `starter-guides` is read first, then the others by name. A broken
  pack, or one that repeats a guide id, is left out with a note in the answer.
- `suggests` must name add-ons that exist in `addons/<id>/addon.json`.
- Every text passes the report's verdict-word check (`forensicsre/report/honesty.verdict_words`), has no control or
  hidden characters and is at most 1,000 characters; lists hold at most 30 items; the file is at most 1 MiB.
- Any problem refuses the **whole file** with the reasons (`forensicsre/helper/guides.py`, `GuideError`). Nothing is
  guessed or repaired. The pack's version is its `pack.json` version, recorded in every custody entry and report.

