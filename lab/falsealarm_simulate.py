"""LAB ONLY: predict the effect of G6 proposals on saved scan results (checkpoint 6b).

Nothing in the product is changed and no system file is opened. Inputs:
  lab/out/falsealarm-windows.jsonl   raw results of lab/falsealarm_scan.py
  lab/out/oddnames.json              odd section names per file (re-read for 6b)

    py -3.14 lab\\falsealarm_simulate.py

Self-check first: today's attention rule is re-implemented here and must
reproduce the recorded attention level of every file, otherwise the
simulation stops.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
OUT = ROOT / "lab" / "out"
LEVELS = ["high", "medium", "low", "none found"]

# --- Proposal 5: attention calibration -------------------------------------------------
# A "corroborating sign" is a sign of hiding or packing, not another ability.
CORROBORATING_ANOMALIES = {"packer_section_name", "writable_executable_section",
                           "entry_outside_sections", "tiny_import_table"}
CORROBORATING_RULES = {"win.evasion.packed", "elf.evasion.packed", "win.anti.vm",
                       "win.evasion.dynamic_api", "win.evasion.self_delete", "any.net.tor"}

# --- Proposal 3: odd section names that normal build tools produce ------------------------
WHITELIST_KNOWN = {
    # Microsoft compiler/linker output
    "gfids", "_rdata", "_wpp_sf", ".no_bbt",
    # Windows kernel and driver conventions (pageable / non-pageable / init code)
    "nonpage", "nonpaged", "initcons", "initdata", "almostro",
}
WHITELIST_PREFIXES = ("page",)            # PAGE, PAGEDATA, PAGELK, PAGEcjaw ... (kernel pageable code)
WHITELIST_VENDOR = {                       # seen only in signed vendor files; origin not documented by us
    ".guids", ".nep", "rt_code", "rt_data", "rt_bss", "rt_const", "malloc_h", "cpadinfo",
    ".sdbid", "ippcode", "ippdata", ".tpolicy",
}
# Broad list of packer / protector section names (lower case). Must never be whitelisted.
PACKER_NAMES = {
    "upx0", "upx1", "upx2", "upx3", ".upx", "upx!", ".aspack", ".adata", ".asdata", ".petite",
    ".themida", "themida", ".taz", ".winlice", ".vmp0", ".vmp1", ".vmp2", "vmprotect", ".mpress1",
    ".mpress2", ".nsp0", ".nsp1", ".nsp2", "nsp0", "nsp1", "nsp2", "pec1", "pec2", "pecompact",
    "pec2to", "pec2mo", ".enigma1", ".enigma2", ".packed", ".perplex", ".yp", ".y0da", "mew",
    ".spack", ".svkp", "fsg!", "kkrunchy", ".rlpack", ".ccg", ".boom", "procrypt", "bitarts",
    "pepack!!", "pelocknt", ".pelock", ".neolite", ".upack", ".bydwing", ".mackt", ".maskpe",
    "pebundle", ".rpcrypt", ".seau", ".sforce3", ".shrink1", ".shrink2", ".shrink3", ".tsuarch",
    ".tsustub", ".wwpack", ".wwp32", "_winzip_", "peshield", "vprotect", "!epack", ".charmve",
    ".gentee", "dastub", ".ecode", ".edata2", "lz32", "obsidium", ".obsidium", ".packer",
}


def whitelisted(name: str, vendor: bool) -> bool:
    low = name.lower()
    if low in PACKER_NAMES:
        return False
    if low in WHITELIST_KNOWN or low.startswith(WHITELIST_PREFIXES):
        return True
    return vendor and low in WHITELIST_VENDOR


def attention_today(caps, anomalies):
    """Copy of forensicsre/engines/binary/summary.py::_attention for the self-check."""
    sev = {c["severity"] for c in caps}
    anomaly_sev = [a["severity"] for a in anomalies]
    if sev & {"high", "critical"}:
        return "high"
    if "medium" in sev or anomaly_sev.count("medium") + anomaly_sev.count("high") >= 1:
        return "medium"
    if "low" in sev or anomaly_sev:
        return "low"
    return "none found"


def attention_proposed(caps, anomalies):
    sev = {c["severity"] for c in caps}
    if "critical" in sev:
        return "high"
    highs = [c for c in caps if c["severity"] == "high"]
    if highs:
        families = {c["id"].split(".")[1] for c in highs}
        corroborated = ({a["id"] for a in anomalies} & CORROBORATING_ANOMALIES
                        or {c["id"] for c in caps} & CORROBORATING_RULES)
        if len(families) >= 2 or corroborated:
            return "high"
        return "medium"      # one high ability alone: shown as medium, the ability stays listed as high
    return attention_today(caps, anomalies)


def drop_whitelisted_odd(rec, odd_per_file, vendor):
    names = odd_per_file.get(rec["path"])
    if names is None or not all(whitelisted(n, vendor) for n in names):
        return rec["anomalies"]
    return [a for a in rec["anomalies"] if a["id"] != "odd_section_name"]


def counts(levels):
    c = Counter(levels)
    return [c[k] for k in LEVELS]


def main():
    recs = [json.loads(line) for line in open(OUT / "falsealarm-windows.jsonl", encoding="utf-8")]
    recs = [r for r in recs if r.get("status") == "analyzed"]
    odd = json.load(open(OUT / "oddnames.json", encoding="utf-8"))
    odd_per_file = odd["per_file"]

    # Self-check.
    wrong = [r["path"] for r in recs if attention_today(r["capabilities"], r["anomalies"]) != r["attention"]]
    if wrong:
        sys.exit(f"self-check FAILED on {len(wrong)} files, e.g. {wrong[:3]}")
    print(f"self-check: today's attention reproduced for all {len(recs)} files")

    # Packer names among the odd names (must be zero for the whitelist to be safe).
    all_odd = {n for names in odd_per_file.values() for n in names}
    print("odd names that are packer names:", sorted(n for n in all_odd if n.lower() in PACKER_NAMES) or "none")
    print("whitelist entries that are packer names:",
          sorted((WHITELIST_KNOWN | WHITELIST_VENDOR) & PACKER_NAMES) or "none")

    scen = {
        "A today": [r["attention"] for r in recs],
        "B calibration only": [attention_proposed(r["capabilities"], r["anomalies"]) for r in recs],
        "C whitelist (known) only": [attention_today(r["capabilities"], drop_whitelisted_odd(r, odd_per_file, False))
                                     for r in recs],
        "D calibration + whitelist (known)": [attention_proposed(r["capabilities"],
                                                                 drop_whitelisted_odd(r, odd_per_file, False))
                                              for r in recs],
        "E calibration + whitelist (known + vendor)": [attention_proposed(r["capabilities"],
                                                                          drop_whitelisted_odd(r, odd_per_file, True))
                                                       for r in recs],
    }
    n = len(recs)
    print(f"\n| Scenario | HIGH | MEDIUM | LOW | NONE FOUND |\n|---|---|---|---|---|")
    for name, levels in scen.items():
        print(f"| {name} | " + " | ".join(f"{c} ({100 * c / n:.1f}%)" for c in counts(levels)) + " |")

    still_odd = {False: 0, True: 0}
    for vendor in (False, True):
        still_odd[vendor] = sum(1 for p, names in odd_per_file.items()
                                if not all(whitelisted(x, vendor) for x in names))
    print(f"\nfiles with odd_section_name: today {len(odd_per_file)}, after known whitelist {still_odd[False]}, "
          f"after known + vendor {still_odd[True]}")

    print("\nFiles that stay HIGH under the calibration (B), and why:")
    for r, lvl in zip(recs, scen["B calibration only"]):
        if lvl == "high":
            highs = sorted(c["id"] for c in r["capabilities"] if c["severity"] == "high")
            corr = sorted(({a["id"] for a in r["anomalies"]} & CORROBORATING_ANOMALIES)
                          | ({c["id"] for c in r["capabilities"]} & CORROBORATING_RULES))
            print(f"   {r['path']}: {', '.join(highs)}; corroborating: {', '.join(corr) or '-'}")

    # The two existing tests that expect HIGH: do they still get HIGH?
    from tests.builders import build_pe
    from forensicsre.engines.binary import capabilities, pe, strings
    from forensicsre.engines.rules import load_rule_packs
    rules = load_rule_packs(ROOT)
    payload = "vssadmin delete shadows /all /quiet".encode("utf-16-le")
    for name, extra in (("test_injecting_pe", b""), ("test_pe_end_to_end", b"\x00http://198.51.100.7/x\x00")):
        data = build_pe(sections=[{"name": ".text", "data": b"\xc3" * 64, "chars": 0x60000020},
                                  {"name": ".data", "data": payload + extra, "chars": 0xC0000040}],
                        imports=[("KERNEL32.dll", ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                                                   "OpenProcess", "CloseHandle"])])
        parsed = pe.parse(data)
        caps = capabilities.analyze(data, parsed, strings.extract(data), ruleset=rules)["capabilities"]
        print(f"{name}: today {attention_today(caps, parsed['anomalies'])}, "
              f"proposed {attention_proposed(caps, parsed['anomalies'])} "
              f"(high rules: {sorted(c['id'] for c in caps if c['severity'] == 'high')})")


if __name__ == "__main__":
    main()
