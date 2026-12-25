LAB ONLY. Frozen copy of rule pack capabilities-core 0.1.0, kept for comparison (G6, checkpoint 6c Group 2).

The product never loads this folder: it loads packs/rule_packs/ only. The live pack is 0.2.0.
Copied unchanged on 2026-12-11, just before the 0.2.0 changes (P2, P6 Windows part, LSASS split).

Use it in lab scripts, for example:
    from forensicsre.engines.rules import load_rule_packs   # loads <root>/packs/rule_packs
    # or compile the JSON files in this folder directly with compile_rules()
