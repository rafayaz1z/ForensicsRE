"""LAB ONLY (G17, 2026-12-11): re-run the analysis on the files that were slow or stopped early before.

Not a full re-scan. Two parts, both READ-ONLY (files are opened with "rb" and never run):

  rerun   For every candidate file (from the two saved scans in lab/out/): the same steps as
          lab/falsealarm_scan.py analyze_one(), one file at a time, plus the parser's warnings and
          unfinished steps. Compared with the file's record in the rule pack 0.2.0 scan.
          Candidates: entry_outside_sections in either scan, 10 s or more in either scan, or rule
          matching cut short in either scan.

  stress  For the files that had entry_outside_sections: the PE parser of git HEAD (before the G17
          fix) and the current one, side by side, with the same tight time limits. Shows what a
          time-out produced before and what it produces now.

    py -3.14 lab\\g17_rerun.py rerun  --out lab\\out\\g17-rerun.jsonl
    py -3.14 lab\\g17_rerun.py stress --limits 2,4,6 --base HEAD
    py -3.14 lab\\g17_rerun.py report --out lab\\out\\g17-rerun.jsonl
"""
import argparse
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "lab"))

import falsealarm_scan as scan  # noqa: E402
from forensicsre.engines.binary import pe  # noqa: E402

SCANS = {"0.1.0": ROOT / "lab/out/falsealarm-windows.jsonl", "0.2.0": ROOT / "lab/out/falsealarm-windows-0.2.0.jsonl"}
WATCH = ("entry_outside_sections", "entry_outside_code", "overlay", "tiny_import_table", "timestamp_future",
         "timestamp_old")


def load_scan(path: Path) -> dict:
    out = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            rec = json.loads(line)
            if "path" in rec:
                out[rec["path"]] = rec
    return out


def aids(rec: dict) -> set:
    return {a["id"] if isinstance(a, dict) else a for a in rec.get("anomalies") or []}


def candidates() -> dict:
    """path -> reasons, from both saved scans."""
    found = {}
    for tag, path in SCANS.items():
        for p, rec in load_scan(path).items():
            why = []
            if "entry_outside_sections" in aids(rec):
                why.append(f"entry_outside_sections@{tag}")
            if (rec.get("seconds") or 0) >= 10:
                why.append(f"{rec['seconds']:.0f}s@{tag}")
            if rec.get("rules_truncated"):
                why.append(f"rules_cut_short@{tag}")
            if why:
                found.setdefault(p, []).extend(why)
    return found


def parser_view(data: bytes, parse) -> dict:
    start = time.monotonic()
    parsed = parse(data)
    return {"parse_seconds": round(time.monotonic() - start, 3),
            "parser_warnings": parsed.get("warnings", []),
            "incomplete_steps": parsed.get("incomplete_steps"),
            "sections_read": len(parsed.get("sections", [])),
            "declared_sections": (parsed.get("coff") or {}).get("number_of_sections"),
            "anomaly_ids": sorted({a["id"] for a in parsed.get("anomalies", [])})}


def cmd_rerun(args):
    cands = candidates()
    scan._init_worker()
    old = load_scan(SCANS["0.2.0"])
    out = Path(args.out)
    print(f"{len(cands)} candidate files; writing {out}")
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps({"_meta": {"started": time.strftime("%Y-%m-%d %H:%M:%S"), "files": len(cands),
                                       "one_at_a_time": True, "parser_time_limit_s": pe.TIME_LIMIT}}) + "\n")
        for i, (path, why) in enumerate(sorted(cands.items()), 1):
            rec = scan.analyze_one(path)
            rec["why_candidate"] = why
            if rec.get("status") == "analyzed" and rec.get("kind") == "pe":
                with open(path, "rb") as handle:   # read-only, second read for the parser view
                    data = handle.read(scan.addon.MAX_FILE + 1)
                if hashlib.sha256(data).hexdigest() == rec["sha256"]:
                    rec.update(parser_view(data, pe.parse))
            before = old.get(path, {})
            rec["before"] = {"attention": before.get("attention"), "sha256": before.get("sha256"),
                             "anomalies": sorted(aids(before)), "rules_truncated": before.get("rules_truncated"),
                             "seconds": before.get("seconds")}
            fh.write(json.dumps(rec) + "\n")
            fh.flush()
            print(f"[{i}/{len(cands)}] {rec.get('seconds', '-'):>7}s {rec.get('attention', rec.get('status'))}"
                  f" <- {before.get('attention')}  {path}", flush=True)


def _load_parser(base: str):
    """The PE parser as it was at git revision `base`, loaded under a separate module name."""
    src = subprocess.run(["git", "show", f"{base}:forensicsre/engines/binary/pe.py"], cwd=ROOT,
                         capture_output=True, text=True, encoding="utf-8", check=True).stdout
    tmp = Path(tempfile.mkdtemp()) / "pe_base.py"
    tmp.write_text(src, encoding="utf-8")
    spec = importlib.util.spec_from_file_location("forensicsre.engines.binary.pe_base", tmp)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def cmd_stress(args):
    base = _load_parser(args.base)
    limits = [float(x) for x in args.limits.split(",")]
    files = [p for p, why in sorted(candidates().items()) if any(w.startswith("entry_outside") for w in why)]
    for path in files:
        with open(path, "rb") as handle:     # read-only
            data = handle.read()
        print(f"\n{path}  ({len(data) / 2**20:.1f} MiB, sha256 {hashlib.sha256(data).hexdigest()[:16]}...)")
        for limit in limits + [pe.TIME_LIMIT]:
            for label, mod in ((f"before ({args.base})", base), ("now", pe)):
                v = parser_view(data, lambda d, m=mod: m.parse(d, time_limit=limit))
                watched = [a for a in v["anomaly_ids"] if a in WATCH]
                notes = [w for w in v["parser_warnings"] if "not evaluated" in w]
                print(f"  limit {limit:>4}s {label:16} {v['parse_seconds']:6.2f}s  sections "
                      f"{v['sections_read']}/{v['declared_sections']}  watched: {', '.join(watched) or '-'}")
                for n in notes:
                    print(f"{'':28}note: {n}")


def cmd_report(args):
    rows = []
    with open(args.out, encoding="utf-8") as fh:
        next(fh)
        rows = [json.loads(line) for line in fh]
    changed, incomplete = [], []
    for r in rows:
        b = r["before"]
        now_ids = set(r.get("anomaly_ids") or [a["id"] for a in r.get("anomalies", [])])
        gone, new = sorted(set(b["anomalies"]) - now_ids), sorted(now_ids - set(b["anomalies"]))
        same_file = b["sha256"] == r.get("sha256")
        if r.get("incomplete_steps"):
            incomplete.append(r)
        if gone or new or b["attention"] != r.get("attention") or b["rules_truncated"] != r.get("rules_truncated"):
            changed.append((r, gone, new, same_file))
    print(f"{len(rows)} files re-run one at a time. Parser steps not finished now: {len(incomplete)}. "
          f"Changed vs the 0.2.0 scan: {len(changed)}.")
    print("Still cut short (rules):", sum(1 for r in rows if r.get("rules_truncated")))
    for r in incomplete:
        print(f"  parser incomplete: {r['path']} {r['incomplete_steps']}")
    for r, gone, new, same in changed:
        b = r["before"]
        print(f"- {r['path']}\n    attention {b['attention']} -> {r.get('attention')}; rules cut short "
              f"{b['rules_truncated']} -> {r.get('rules_truncated')}; seconds {b['seconds']} -> {r.get('seconds')}"
              f"; same file: {same}\n    anomalies gone: {gone or '-'}; new: {new or '-'}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("rerun")
    a.add_argument("--out", default=str(ROOT / "lab/out/g17-rerun.jsonl"))
    a.set_defaults(func=cmd_rerun)
    s = sub.add_parser("stress")
    s.add_argument("--limits", default="2,4,6")
    s.add_argument("--base", default="HEAD")
    s.set_defaults(func=cmd_stress)
    r = sub.add_parser("report")
    r.add_argument("--out", default=str(ROOT / "lab/out/g17-rerun.jsonl"))
    r.set_defaults(func=cmd_report)
    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
