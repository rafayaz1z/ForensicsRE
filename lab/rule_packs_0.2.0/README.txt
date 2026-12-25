LAB ONLY. Frozen copy of rule pack capabilities-core 0.2.0, kept for comparison (G6, checkpoint 6d-2).

The product never loads this folder: it loads packs/rule_packs/ only.
Copied unchanged on 2026-12-11, just before the 0.3.0 changes (Q1 cryptominer, Q2 ransomware onion
address, the any.net.tor onion-address fix). The older 0.1.0 is in lab/rule_packs_0.1.0.

tests/test_g6d2_engine.py loads both frozen copies to prove that the engine changes of 6d-2 (fullword,
required-text window search, wide regex) give identical results for every existing rule.
