"""LAB ONLY: compare the false-alarm results of two DIFFERENT file sets (G6/G15, checkpoint 6d-1).

Not part of the product. `lab/falsealarm_compare.py` compares the same files before and after a rule
change (matched by path). This script compares two sets of different files with the same rules, for
example System32 against Program Files, so it compares counts and rates, never single files.

Reads two raw result files written by `lab/falsealarm_scan.py scan` (read-only) and prints Markdown:

  * files, statuses, unique contents (SHA-256), attention levels in both sets;
  * attention per top folder of the new set;
  * hits per rule in both sets, and every medium/high rule above a threshold (default 2%) in the new set;
  * structure notes in both sets;
  * every HIGH file of the new set with its reason, rules, "why" lines and structure notes;
  * files over 256 MiB, could not open, crashes, rule matching cut short.

Usage (from the project folder):
    py -3.14 lab\\falsealarm_sets.py --base lab\\out\\falsealarm-windows-0.2.0.jsonl ^
        --new lab\\out\\falsealarm-programfiles-0.2.0.jsonl > lab\\out\\sets-programfiles.md
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from forensicsre.engines.rules import load_rule_packs  # noqa: E402

ORDER = ["high", "medium", "low", "none found"]
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
MAX_SCAN = 64 * 1024 * 1024


def load(path):
    meta, end, recs = {}, {}, []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            obj = json.loads(line)
            if "_meta" in obj:
                meta = obj["_meta"]
            elif "_end" in obj:
                end = obj["_end"]
            elif "path" in obj:
                recs.append(obj)
    return meta, end, recs


def pct(n, d):
    return f"{100.0 * n / d:.1f}%" if d else "-"


def top_folder(path: str, folders) -> str:
    p = os.path.normcase(path)
    best = ""
    for f in folders:
        if p.startswith(os.path.normcase(f).rstrip("\\") + "\\") and len(f) > len(best):
            best = f
    return best or "?"


def per_file_anomalies(rec):
    out = {}
    for a in rec.get("anomalies", []):
        out.setdefault(a["id"], set()).add(a["severity"])
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", required=True, help="reference scan (for example System32)")
    ap.add_argument("--new", required=True, help="the new file set")
    ap.add_argument("--threshold", type=float, default=2.0, help="percent for the medium/high rule list")
    args = ap.parse_args()

    bmeta, bend, brecs = load(args.base)
    nmeta, nend, nrecs = load(args.new)
    ba = [r for r in brecs if r.get("status") == "analyzed"]
    na = [r for r in nrecs if r.get("status") == "analyzed"]
    rule_meta = {r.meta["id"]: r.meta for r in load_rule_packs(ROOT).rules}
    out = []
    w = out.append

    # --- files ---
    w("## Files\n")
    w("| | Base set | New set |\n|---|---|---|")
    for label, key in (("Candidate files", None), ("Could not be opened", "could_not_open"),
                       ("Too large (over 256 MiB)", "too_large"), ("Crashed (should be 0)", "crashed"),
                       ("Skipped links", "skipped_link")):
        if key is None:
            w(f"| {label} | {len(brecs)} | {len(nrecs)} |")
        else:
            w(f"| {label} | {sum(r.get('status') == key for r in brecs)} | {sum(r.get('status') == key for r in nrecs)} |")
    w(f"| **Analyzed** | **{len(ba)}** | **{len(na)}** |")
    w(f"| of these: unique contents (SHA-256) | {len({r['sha256'] for r in ba})} | {len({r['sha256'] for r in na})} |")
    w(f"| of these: not parsed as a program | {sum(not r['parsed_ok'] for r in ba)} | {sum(not r['parsed_ok'] for r in na)} |")
    w(f"| of these: rule matching cut short | {sum(bool(r['rules_truncated']) for r in ba)} | "
      f"{sum(bool(r['rules_truncated']) for r in na)} |")
    w(f"| Folders that could not be listed | {len(bmeta.get('denied_dirs', []))} | {len(nmeta.get('denied_dirs', []))} |")
    w(f"| Scan time (6 workers) | {bend.get('seconds', 0) / 60:.1f} min | {nend.get('seconds', 0) / 60:.1f} min |")
    w("")
    w("File types (new set): " + ", ".join(f"{k} {v}" for k, v in Counter(r["kind"] for r in na).most_common()) + ".\n")

    # --- attention ---
    battn, nattn = Counter(r["attention"] for r in ba), Counter(r["attention"] for r in na)
    w("## Attention levels\n")
    w("| Attention | Base files | Base % | New files | New % |\n|---|---|---|---|---|")
    for lvl in ORDER:
        w(f"| {lvl.upper()} | {battn[lvl]} | {pct(battn[lvl], len(ba))} | {nattn[lvl]} | {pct(nattn[lvl], len(na))} |")
    w("")
    folders = nmeta.get("folders", [])
    w("Attention in the new set, per top folder:\n")
    w("| Folder | Analyzed | HIGH | MEDIUM | LOW | NONE FOUND |\n|---|---|---|---|---|---|")
    groups = defaultdict(list)
    for r in na:
        groups[top_folder(r["path"], folders)].append(r)
    for f in folders:
        g = groups.get(f, [])
        c = Counter(r["attention"] for r in g)
        w(f"| `{f}` | {len(g)} | " + " | ".join(f"{c[l]} ({pct(c[l], len(g))})" for l in ORDER) + " |")
    w("")

    # --- rules ---
    bh, nh = defaultdict(list), defaultdict(list)
    for recs, hits in ((ba, bh), (na, nh)):
        for r in recs:
            for rid in {c["id"] for c in r["capabilities"]}:
                hits[rid].append(r)
    w("## Rules\n")
    w("Sorted by files hit in the new set. Percent of analyzed files.\n")
    w("| Rule | Severity | Base files | Base % | New files | New % |\n|---|---|---|---|---|---|")
    for rid in sorted(rule_meta, key=lambda k: (-len(nh.get(k, [])), SEV_ORDER.get(rule_meta[k]["severity"], 9), k)):
        b, n = len(bh.get(rid, [])), len(nh.get(rid, []))
        if b or n:
            w(f"| `{rid}` | {rule_meta[rid]['severity']} | {b} | {pct(b, len(ba))} | {n} | {pct(n, len(na))} |")
    silent = sorted(k for k in rule_meta if not bh.get(k) and not nh.get(k))
    w("\nRules that fire in neither set: " + (", ".join(f"`{k}`" for k in silent) or "none") + ".\n")

    w(f"### Medium, high or critical rules above {args.threshold:g}% of the new set\n")
    over = [k for k in rule_meta if rule_meta[k]["severity"] in ("medium", "high", "critical")
            and len(nh.get(k, [])) * 100.0 / max(len(na), 1) > args.threshold]
    if not over:
        w("None.\n")
    for rid in sorted(over, key=lambda k: -len(nh[k])):
        hits = nh[rid]
        by_folder = Counter(top_folder(r["path"], folders) for r in hits)
        by_product = Counter(Path(r["path"]).parts[2] if len(Path(r["path"]).parts) > 2 else "?" for r in hits)
        w(f"* `{rid}` ({rule_meta[rid]['severity']}): {len(hits)} files = {pct(len(hits), len(na))} "
          f"(base {pct(len(bh.get(rid, [])), len(ba))}). Unique contents: {len({r['sha256'] for r in hits})}.")
        w("  Per top folder: " + ", ".join(f"{Path(k).name or k} {v}" for k, v in by_folder.most_common()) + ".")
        w("  Most hits under: " + ", ".join(f"{k} {v}" for k, v in by_product.most_common(6)) + ".")
        whys = Counter(tuple(c["why"][:3]) for r in hits for c in r["capabilities"] if c["id"] == rid)
        for why, cnt in whys.most_common(3):
            w(f"  - {cnt} files: " + "; ".join(why))
    w("")

    # --- anomalies ---
    banom, nanom, sev = Counter(), Counter(), defaultdict(set)
    for recs, cnt in ((ba, banom), (na, nanom)):
        for r in recs:
            for aid, s in per_file_anomalies(r).items():
                cnt[aid] += 1
                sev[aid] |= s
    w("## Structure notes (counted once per file)\n")
    w("| Note | Severity | Base files | Base % | New files | New % |\n|---|---|---|---|---|---|")
    for aid in sorted(set(banom) | set(nanom), key=lambda a: -nanom[a]):
        w(f"| `{aid}` | {', '.join(sorted(sev[aid]))} | {banom[aid]} | {pct(banom[aid], len(ba))} | "
          f"{nanom[aid]} | {pct(nanom[aid], len(na))} |")
    w("")

    # --- HIGH files ---
    highs = sorted((r for r in na if r["attention"] == "high"), key=lambda r: r["path"].lower())
    w(f"## Every HIGH file in the new set ({len(highs)})\n")
    for r in highs:
        w(f"### `{r['path']}`\n")
        w(f"* {r['size'] / 2 ** 20:.2f} MiB, SHA-256 `{r['sha256']}`, {r['kind']}"
          f"{', DLL' if r.get('is_dll') else ''}, {r.get('bits')}-bit"
          f"{', rule matching cut short' if r['rules_truncated'] else ''}")
        w(f"* Reason: {r.get('attention_reason')}")
        for c in sorted(r["capabilities"], key=lambda c: SEV_ORDER.get(c["severity"], 9)):
            if c["severity"] in ("critical", "high", "medium"):
                w(f"* `{c['id']}` ({c['severity']}): " + "; ".join(c["why"]))
        an = [f"{a['id']} ({a['severity']})" for a in r.get("anomalies", [])]
        if an:
            w("* Structure notes: " + ", ".join(sorted(set(an))))
        w("")

    # --- other lists ---
    for title, key in (("Not analyzed: over 256 MiB", "too_large"), ("Could not be opened", "could_not_open"),
                       ("Crashed", "crashed")):
        items = [r for r in nrecs if r.get("status") == key]
        if items:
            w(f"## {title} ({len(items)})\n")
            w("\n".join(f"* `{r['path']}`" + (f": {r['error']}" if r.get("error") else "") for r in items[:30]))
            w("")
    cut = [r for r in na if r["rules_truncated"]]
    if cut:
        big = sum(r["size"] > MAX_SCAN for r in cut)
        w(f"## Rule matching cut short ({len(cut)}: {big} over 64 MiB, {len(cut) - big} by the time limit)\n")
        w("\n".join(f"* `{r['path']}` ({r['size'] / 2 ** 20:.1f} MiB, {r['seconds']} s)"
                    for r in sorted(cut, key=lambda r: -r["size"])))
        w("")
    if nmeta.get("denied_dirs"):
        w("## Folders that could not be listed\n")
        w("\n".join(f"* `{d}`" for d in nmeta["denied_dirs"]))
        w("")
    print("\n".join(out))


if __name__ == "__main__":
    main()
