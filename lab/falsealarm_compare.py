"""LAB ONLY: compare two false-alarm scans (gap G6): before and after a rule-pack change.

Not part of the product. Reads two raw result files written by `lab/falsealarm_scan.py scan`
(read-only) and prints Markdown tables to standard output:

  * attention levels before and after (all analyzed files, and the files identical in both scans);
  * hits per rule before and after (rules that were split or renamed are listed with their new parts);
  * files that changed level, and why (the rules and structure notes that appeared or went away);
  * the files that hit the time limit before: do they finish now?
  * rules that fired before and fire nowhere now;
  * every HIGH file now, with its reason.

Files are matched by path. Only files whose SHA-256 is the same in both scans are compared one by one,
so a Windows update between the scans cannot be mistaken for a rule change.

Usage (from the project folder):
    py -3.14 lab\\falsealarm_compare.py --before lab\\out\\falsealarm-windows.jsonl ^
                                         --after  lab\\out\\falsealarm-windows-0.2.0.jsonl > lab\\out\\compare.md

Options added for 6d-2 Part B: --splits 0.2.0-0.3.0 (the split table of that rule-pack step) and
--watch RULE_ID (repeatable: list every file that rule fires on, before and after, with the "why").
"""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict

ORDER = ["high", "medium", "low", "none found"]
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
MAX_SCAN = 64 * 1024 * 1024
# Old rule -> the new rules that took over part of it, per rule-pack step (--splits).
SPLIT_SETS = {
    "0.1.0-0.2.0": {     # G6 P2/P6
        "win.persist.service": ["win.persist.service", "win.persist.service_api"],
        "win.exec.powershell": ["win.exec.powershell", "win.exec.powershell_mention"],
        "win.evasion.clear_event_logs": ["win.evasion.clear_event_logs", "win.evasion.clear_event_logs_api"],
        "win.credentials.lsass_dump": ["win.credentials.lsass_dump", "win.credentials.dump_names_mention"],
        "any.net.sockets": ["any.net.sockets", "win.net.sockets"],
    },
    "0.2.0-0.3.0": {     # G6 6d-2 Q1
        "any.impact.cryptominer": ["any.impact.cryptominer", "any.impact.cryptominer_mention"],
    },
}
SPLITS = SPLIT_SETS["0.1.0-0.2.0"]


def load(path):
    meta, recs = {}, {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            obj = json.loads(line)
            if "_meta" in obj:
                meta = obj["_meta"]
            elif "_end" in obj:
                meta["_end"] = obj["_end"]
            else:
                recs[obj["path"]] = obj
    return meta, recs


def analyzed(recs):
    return {p: r for p, r in recs.items() if r.get("status") == "analyzed"}


def pct(n, d):
    return f"{100.0 * n / d:.1f}%" if d else "-"


def sev_map(recs):
    out = {}
    for r in recs.values():
        for c in r.get("capabilities", []):
            out[c["id"]] = c["severity"]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--before", required=True)
    ap.add_argument("--after", required=True)
    ap.add_argument("--splits", choices=sorted(SPLIT_SETS), default="0.1.0-0.2.0",
                    help="which rule-pack step's split table to use")
    ap.add_argument("--watch", action="append", default=[],
                    help="rule id: list every file it fires on, before and after (repeatable)")
    args = ap.parse_args()
    splits = SPLIT_SETS[args.splits]
    old_v, new_v = args.splits.split("-")
    mb, rb = load(args.before)
    ma, ra = load(args.after)
    ab, aa = analyzed(rb), analyzed(ra)
    same = [p for p in ab if p in aa and ab[p].get("sha256") == aa[p].get("sha256")]
    changed_bytes = [p for p in ab if p in aa and ab[p].get("sha256") != aa[p].get("sha256")]
    only_b = [p for p in ab if p not in aa]
    only_a = [p for p in aa if p not in ab]
    L = []
    w = L.append

    w(f"Before: packs {mb.get('packs')}, started {mb.get('started')}, "
      f"{mb.get('_end', {}).get('seconds', 0) / 60:.1f} min. "
      f"After: packs {ma.get('packs')}, started {ma.get('started')}, {ma.get('_end', {}).get('seconds', 0) / 60:.1f} min.")
    w("")
    w("| | Before | After |")
    w("|---|---|---|")
    st_b, st_a = Counter(r["status"] for r in rb.values()), Counter(r["status"] for r in ra.values())
    for s in sorted(set(st_b) | set(st_a)):
        w(f"| status `{s}` | {st_b[s]} | {st_a[s]} |")
    w(f"| analyzed in both, same SHA-256 (compared one by one) | {len(same)} | {len(same)} |")
    w(f"| analyzed in both, file changed between scans | {len(changed_bytes)} | {len(changed_bytes)} |")
    w(f"| analyzed only in this scan | {len(only_b)} | {len(only_a)} |")
    w("")

    # Attention
    w("### Attention level")
    w("")
    w("| Attention | Before (all analyzed) | After (all analyzed) | Before (same files) | After (same files) |")
    w("|---|---|---|---|---|")
    cb, ca = Counter(r["attention"] for r in ab.values()), Counter(r["attention"] for r in aa.values())
    sb, sa = Counter(ab[p]["attention"] for p in same), Counter(aa[p]["attention"] for p in same)
    for lvl in ORDER:
        w(f"| {lvl.upper()} | {cb[lvl]} ({pct(cb[lvl], len(ab))}) | {ca[lvl]} ({pct(ca[lvl], len(aa))}) | "
          f"{sb[lvl]} ({pct(sb[lvl], len(same))}) | {sa[lvl]} ({pct(sa[lvl], len(same))}) |")
    w("")

    # Per-rule hits (same files)
    sevb, seva = sev_map(ab), sev_map(aa)
    hb, ha = defaultdict(set), defaultdict(set)
    for p in same:
        for c in ab[p]["capabilities"]:
            hb[c["id"]].add(p)
        for c in aa[p]["capabilities"]:
            ha[c["id"]].add(p)
    w("### Hits per rule (files identical in both scans)")
    w("")
    w("| Rule | Severity before | Severity after | Files before | Files after | Change |")
    w("|---|---|---|---|---|---|")
    ids = sorted(set(hb) | set(ha), key=lambda i: (SEV_ORDER.get(seva.get(i, sevb.get(i)), 9), i))
    for i in ids:
        nb, na = len(hb.get(i, ())), len(ha.get(i, ()))
        w(f"| `{i}` | {sevb.get(i, '-')} | {seva.get(i, '-')} | {nb} | {na} | {na - nb:+d} |")
    w("")
    w("Rules that never fired in either scan are not listed.")
    w("")

    # Split rules: where did the old hits go?
    w(f"### Split or moved rules: where the {old_v} hits went")
    w("")
    w(f"| {old_v} rule | Files before | Now in each {new_v} part | Fire nothing from the group now |")
    w("|---|---|---|---|")
    for old, parts in splits.items():
        before = hb.get(old, set())
        now = {part: len(before & ha.get(part, set())) for part in parts}
        none = sum(1 for p in before if not any(p in ha.get(part, set()) for part in parts))
        w(f"| `{old}` | {len(before)} | " + ", ".join(f"`{k}` {v}" for k, v in now.items()) + f" | {none} |")
    w("")

    # Stopped firing everywhere
    stopped = [i for i in hb if hb[i] and not ha.get(i)]
    w("### Rules that fired before and fire on no file now")
    w("")
    w(", ".join(f"`{i}` ({len(hb[i])} files before)" for i in sorted(stopped)) or "None.")
    w("")

    # Level changes and why
    trans = Counter()
    why = defaultdict(Counter)
    examples = defaultdict(list)
    for p in same:
        lb, la = ab[p]["attention"], aa[p]["attention"]
        if lb == la:
            continue
        trans[(lb, la)] += 1
        rb_ids = {c["id"] for c in ab[p]["capabilities"]}
        ra_ids = {c["id"] for c in aa[p]["capabilities"]}
        an_b = {a["id"] for a in ab[p]["anomalies"]}
        an_a = {a["id"] for a in aa[p]["anomalies"]}
        asev_b = {a["id"]: a["severity"] for a in ab[p]["anomalies"]}
        asev_a = {a["id"]: a["severity"] for a in aa[p]["anomalies"]}
        parts = []
        if lb == "high" and (aa[p].get("attention_reason") or "").startswith("one kind"):
            parts.append("P5: one kind of high ability, no hiding sign")
        gone = sorted(rb_ids - ra_ids)
        new = sorted(ra_ids - rb_ids)
        if gone:
            parts.append("rules gone: " + ", ".join(gone))
        if new:
            parts.append("rules new: " + ", ".join(new))
        sev_changed = sorted(i for i in rb_ids & ra_ids if sevb.get(i) != seva.get(i))
        if sev_changed:
            parts.append("severity changed: " + ", ".join(sev_changed))
        if an_b - an_a:
            parts.append("structure notes gone: " + ", ".join(sorted(an_b - an_a)))
        if an_a - an_b:
            parts.append("structure notes new: " + ", ".join(sorted(an_a - an_b)))
        moved = sorted(f"{i} {asev_b[i]}->{asev_a[i]}" for i in an_a & an_b if asev_b[i] != asev_a[i])
        if moved:
            parts.append("structure note severity: " + ", ".join(moved))
        key = "; ".join(parts) or "(no rule or note difference)"
        why[(lb, la)][key] += 1
        if len(examples[(lb, la, key)]) < 2:
            examples[(lb, la, key)].append(p.replace("\\", "/").rsplit("/", 1)[-1])   # Windows or Linux path
    w("### Files that changed level (files identical in both scans)")
    w("")
    w(f"{sum(trans.values())} of {len(same)} files changed level.")
    w("")
    w("| From | To | Files |")
    w("|---|---|---|")
    for (lb, la), n in sorted(trans.items(), key=lambda kv: (ORDER.index(kv[0][0]), ORDER.index(kv[0][1]))):
        w(f"| {lb.upper()} | {la.upper()} | {n} |")
    w("")
    w("Why (most common differences per change; examples in brackets):")
    w("")
    for (lb, la), reasons in sorted(why.items(), key=lambda kv: (ORDER.index(kv[0][0]), ORDER.index(kv[0][1]))):
        w(f"* **{lb.upper()} to {la.upper()}**")
        for key, n in reasons.most_common(8):
            w(f"  * {n}: {key} [{', '.join(examples[(lb, la, key)])}]")
        rest = sum(reasons.values()) - sum(n for _, n in reasons.most_common(8))
        if rest:
            w(f"  * {rest}: other combinations")
    w("")

    # Slow files
    slow = [p for p in ab if ab[p].get("rules_truncated") and ab[p].get("size", 0) <= MAX_SCAN]
    big = [p for p in ab if ab[p].get("rules_truncated") and ab[p].get("size", 0) > MAX_SCAN]
    slow_now = [p for p in slow if p in aa and aa[p].get("rules_truncated")]
    slow_missing = [p for p in slow if p not in aa]
    w("### The files that hit the 10-second rule time limit before (G16)")
    w("")
    w(f"* Before: {len(slow)} files stopped by the time limit (plus {len(big)} over 64 MiB, only the start searched).")
    w(f"* After: **{len(slow) - len(slow_now) - len(slow_missing)} of {len(slow)} now finish inside the limit**; "
      f"{len(slow_now)} still stop early; {len(slow_missing)} not analyzed in the new scan.")
    for p in slow_now:
        w(f"  * still stops: `{p}` ({aa[p]['size'] / 2 ** 20:.1f} MiB, {aa[p]['seconds']} s)")
    trunc_after = [p for p in aa if aa[p].get("rules_truncated")]
    big_after = [p for p in trunc_after if aa[p].get("size", 0) > MAX_SCAN]
    w(f"* All files stopped early after: {len(trunc_after)} ({len(big_after)} of them over 64 MiB).")
    secs = sorted(aa[p]["seconds"] for p in slow if p in aa)
    if secs:
        w(f"* Seconds for all steps together on these files now: median {secs[len(secs) // 2]}, "
          f"slowest {secs[-1]} (6 files analyzed at once).")
    w("")

    # HIGH now
    high = sorted(p for p in aa if aa[p]["attention"] == "high")
    w(f"### HIGH files now: {len(high)}")
    w("")
    if high:
        w("| File | Reason | High rules |")
        w("|---|---|---|")
        for p in high:
            hr = [c["id"] for c in aa[p]["capabilities"] if c["severity"] in ("high", "critical")]
            w(f"| `{p}` | {aa[p].get('attention_reason')} | {', '.join(hr)} |")
    lsass = [p for p in high if any(c["id"] == "win.credentials.lsass_dump" for c in aa[p]["capabilities"])]
    w("")
    w(f"Harmless files at HIGH through the LSASS rule: **{len(lsass)}**"
      + (": " + ", ".join(f"`{p}`" for p in lsass) if lsass else "."))
    w("")
    names = sorted(p for p in aa if any(c["id"] == "win.credentials.dump_names_mention" for c in aa[p]["capabilities"]))
    w(f"Files that fire `win.credentials.dump_names_mention` (medium): {len(names)}"
      + (": " + ", ".join(f"`{p}`" for p in names) if names else "."))
    w("")

    # Watched rules: every file, before and after (all analyzed files, not only identical ones)
    for rid in args.watch:
        fb = sorted(p for p in ab if any(c["id"] == rid for c in ab[p]["capabilities"]))
        fa = sorted(p for p in aa if any(c["id"] == rid for c in aa[p]["capabilities"]))
        w(f"### Watched rule `{rid}`: {len(fb)} files before, {len(fa)} after")
        w("")
        for p in sorted(set(fb) | set(fa)):
            why_a = next((c.get("why") for c in aa.get(p, {}).get("capabilities", []) if c["id"] == rid), None)
            w(f"* `{p}`: before {'yes' if p in fb else 'no'}, after {'yes' if p in fa else 'no'}"
              + (f" (why: {'; '.join(why_a)[:300]})" if why_a else ""))
        w("")
    print("\n".join(L))


if __name__ == "__main__":
    main()
