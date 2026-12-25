LAB ONLY. Frozen copy of rule pack capabilities-core 0.3.0, kept for comparison (G6, checkpoint 6e-3).

The product never loads this folder: it loads packs/rule_packs/ only.
Copied unchanged on 2026-12-12, just before the 0.4.0 changes (Linux proposals S1, S2, S3 and L1a, owner
decision 2026-12-12; see docs/FALSE_ALARMS_linux-2026-12-12.md). Same SHA-256 as the pack it was copied from.
The older copies are in lab/rule_packs_0.1.0 and lab/rule_packs_0.2.0.

tests/test_g6_rules_0_4_0.py loads this copy: its results are pinned in tests/data/golden_rules_6e3.json
(written before 0.4.0), and the installed 0.4.0 must give the same results as this copy for every
Windows and any-file rule, and differ for Linux files only in the four approved rules.
