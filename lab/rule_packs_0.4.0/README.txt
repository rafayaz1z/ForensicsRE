LAB ONLY. Frozen copy of rule pack capabilities-core 0.4.0, kept for comparison (G6, checkpoint 6e-5).

The product never loads this folder: it loads packs/rule_packs/ only.
Copied unchanged on 2026-12-12, just before the 0.5.0 changes (Linux decisions L1b with 2 hook functions plus
the combined preload rule, and N1; owner decision 2026-12-12; see docs/FALSE_ALARMS_linux-2026-12-12.md,
section "6e-4"). Same SHA-256 as the pack it was copied from.
The older copies are in lab/rule_packs_0.1.0, lab/rule_packs_0.2.0 and lab/rule_packs_0.3.0.

tests/test_g6_rules_0_5_0.py loads this copy: its results are pinned in tests/data/golden_rules_6e5.json
(written before 0.5.0), and the installed 0.5.0 must give the same results as this copy for every
Windows and any-file rule, and differ for Linux files only in the four approved (new) rules.
