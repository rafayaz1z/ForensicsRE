"""LAB ONLY: measure false alarms (gap G6) on harmless Windows files.

Not part of the product. It runs the same static analysis as
`run.py analyze` (Programs and Malware add-on: PE parser, strings,
capability rules, summary) over every .exe, .dll and .sys file under
C:\\Windows\\System32 and C:\\Windows\\SysWOW64, including subfolders.

Safety:
  * files are only OPENED FOR READING; nothing is run, copied or changed;
  * no administrator rights are needed: files we may not read are skipped
    and counted;
  * links and junctions are not followed (no loops, no leaving the folders);
  * the same limits as the analyzer: files over 256 MiB are not analyzed,
    strings and rules read the first 64 MiB, each step stops after 10 s.

Only small facts are kept per file (path, size, SHA-256, rule ids, the short
"why it fired" lines, attention level and reason, and since 2026-12-11 the
full import list). No file contents are saved.

Usage (from the project folder):
    py -3.14 lab\\falsealarm_scan.py count  [--folder DIR ...] [--exclude DIR ...]
    py -3.14 lab\\falsealarm_scan.py scan   [--folder DIR ...] [--exclude DIR ...] [--workers N] [--limit N] [--out FILE]

Since 2026-12-11 (G15, checkpoint 6d-1) other folders can be scanned with --folder (repeatable).
The project folder (D:\\ForensicsRE) is always skipped; --exclude skips more.
    py -3.14 lab\\falsealarm_scan.py report [--out FILE] [--md FILE]

Since 2026-12-12 (6e-1) Linux ELF files can be scanned with --format elf (run on Linux; see lab/LINUX_SCAN.md):
    python3 lab/falsealarm_scan.py count --format elf
    python3 lab/falsealarm_scan.py scan  --format elf --workers 2 --out lab/out/falsealarm-linux.jsonl
    python3 lab/falsealarm_scan.py report --out lab/out/falsealarm-linux.jsonl --md lab/out/FALSE_ALARMS_linux.md
  * default folders /usr/bin, /usr/sbin, /usr/lib (with subfolders; --folder replaces them);
  * a file is a candidate if its first 4 bytes are the ELF magic (\\x7fELF), whatever its name; a file we may
    not open stays a candidate and is recorded as could_not_open (as on Windows);
  * each real file is counted once (device + inode), so hard links are not counted twice;
  * symbolic links are looked at after all real files: a link to a file already counted, to a file outside
    the scanned folders, or to nothing is skipped (counted in the meta line); a link to an ELF file inside the
    folders that was not counted yet is counted once, under its real path. Linked folders are never entered;
  * the result records have the same fields as the Windows scan, so falsealarm_compare.py can compare them.
  * since 2026-12-12 (6e-3) ELF records also keep: machine, byte order, ELF type, linking and stripped ("elf");
    the parser's unfinished steps; all exported names (up to 50,000, plus the total); every section's name, size,
    flags and entropy; and the indicator counts per kind plus the first 20 URL, IP, domain and e-mail values
    (each cut to 200 characters). Windows records are unchanged. Still no file contents beyond these values.

Measuring false alarms on harmless files says nothing about whether the
rules catch real malware (that is gap G7).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from forensicsre import __version__  # noqa: E402
from forensicsre.core import packs  # noqa: E402
from forensicsre.engines.binary import capabilities, elf, pe, strings, summary  # noqa: E402
from forensicsre.engines.rules import load_rule_packs  # noqa: E402

# Same identification and size limit as the add-on (addons/programs_malware/analyze.py).
sys.path.insert(0, str(ROOT / "addons" / "programs_malware"))
import analyze as addon  # noqa: E402

FOLDERS = [Path(r"C:\Windows\System32"), Path(r"C:\Windows\SysWOW64")]
EXTENSIONS = {".exe", ".dll", ".sys"}
ELF_FOLDERS = [Path("/usr/bin"), Path("/usr/sbin"), Path("/usr/lib")]
ELF_MAGIC = b"\x7fELF"
OUT_DIR = ROOT / "lab" / "out"
DEFAULT_OUT = OUT_DIR / "falsealarm-windows.jsonl"
ATTENTION_ORDER = ["high", "medium", "low", "none found"]
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _norm(path) -> str:
    return os.path.normcase(os.path.abspath(str(path))).rstrip("\\/")


def _excluded(path: str, excludes) -> bool:
    p = _norm(path)
    return any(p == e or p.startswith(e + os.sep) for e in excludes)


def walk_files(folders=FOLDERS, excludes=()):
    """Yield candidate files; count folders we may not list. Links are not followed.

    excludes: folders that are skipped with everything under them (for example the project itself).
    A file reached through two of the given folders is listed once.
    """
    denied_dirs = []
    excludes = [_norm(e) for e in excludes]

    def onerror(err):
        denied_dirs.append(str(getattr(err, "filename", err)))

    files, seen = [], set()
    for top in folders:
        if _excluded(str(top), excludes):
            continue
        for dirpath, dirnames, filenames in os.walk(top, onerror=onerror, followlinks=False):
            # Do not descend into junctions, symbolic links or excluded folders.
            dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))
                           and not _is_junction(os.path.join(dirpath, d))
                           and not _excluded(os.path.join(dirpath, d), excludes)]
            for name in filenames:
                if Path(name).suffix.lower() in EXTENSIONS:
                    full = os.path.join(dirpath, name)
                    key = _norm(full)
                    if key not in seen and not _excluded(full, excludes):
                        seen.add(key)
                        files.append(full)
    return files, denied_dirs


def _elf_magic(path: str):
    """True or False from the first 4 bytes (read-only); None if the file cannot be opened."""
    try:
        with open(path, "rb") as handle:
            return handle.read(4) == ELF_MAGIC
    except OSError:
        return None


def walk_elf_files(folders=ELF_FOLDERS, excludes=()):
    """List ELF candidates (6e-1). Returns (files, denied_dirs, selection counts).

    Pass 1: regular files (not links), one per real file (device + inode). Pass 2: symbolic links to files;
    a link is followed only if its target is a regular ELF file inside the scanned folders that was not
    counted yet, and then the target's real path is listed. Linked folders are never entered.
    """
    denied_dirs, links = [], []
    excludes = [_norm(e) for e in excludes]
    tops = []          # real paths of the folders walked (a top that is a link, e.g. /usr/sbin -> bin, is resolved)
    stats = Counter()

    def onerror(err):
        denied_dirs.append(str(getattr(err, "filename", err)))

    files, seen = [], set()
    for top in folders:
        if _excluded(str(top), excludes):
            continue
        real_top = _norm(os.path.realpath(top))
        if any(_excluded(real_top, [t]) for t in tops):
            stats["top_folder_already_covered"] += 1     # same files as a folder already walked
            continue
        tops.append(real_top)
        for dirpath, dirnames, filenames in os.walk(top, onerror=onerror, followlinks=False):
            dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))
                           and not _excluded(os.path.join(dirpath, d), excludes)]
            for name in filenames:
                full = os.path.join(dirpath, name)
                if _excluded(full, excludes):
                    continue
                try:
                    st = os.lstat(full)
                except OSError:
                    stats["could_not_stat"] += 1
                    continue
                if stat.S_ISLNK(st.st_mode):
                    links.append(full)
                    continue
                if not stat.S_ISREG(st.st_mode):
                    stats["not_a_regular_file"] += 1
                    continue
                key = (st.st_dev, st.st_ino)
                if key in seen:
                    stats["hard_link_already_counted"] += 1
                    continue
                magic = _elf_magic(full)
                if magic is False:
                    stats["not_elf"] += 1
                    continue
                if magic is None:
                    stats["unreadable_kept_as_candidate"] += 1
                seen.add(key)
                files.append(full)
    for link in links:
        real = os.path.realpath(link)
        try:
            st = os.stat(real)
        except OSError:
            stats["link_broken"] += 1
            continue
        if not stat.S_ISREG(st.st_mode):
            stats["link_not_to_a_file"] += 1
        elif (st.st_dev, st.st_ino) in seen:
            stats["link_to_counted_file"] += 1
        elif not any(_excluded(real, [t]) for t in tops) or _excluded(real, excludes):
            stats["link_outside_folders"] += 1
        elif _elf_magic(real) is not True:
            stats["link_not_elf"] += 1
        else:
            stats["link_followed_once"] += 1
            seen.add((st.st_dev, st.st_ino))
            files.append(real)
    stats["links_seen"] = len(links)
    return files, denied_dirs, dict(stats)


def _walk(args, folders, excludes):
    """Files for the chosen format: (files, denied_dirs, selection details for the meta line)."""
    if getattr(args, "format", "pe") == "elf":
        return walk_elf_files(folders, excludes)
    files, denied = walk_files(folders, excludes)
    return files, denied, {}


def _folders(args):
    """Folders from --folder (repeatable), else the default of the format. The project is always excluded."""
    default = ELF_FOLDERS if getattr(args, "format", "pe") == "elf" else FOLDERS
    folders = [Path(f) for f in (getattr(args, "folder", None) or [])] or default
    excludes = [ROOT] + [Path(e) for e in (getattr(args, "exclude", None) or [])]
    unique = {_norm(e): e for e in reversed(excludes)}
    return folders, list(reversed(unique.values()))


def _is_junction(path: str) -> bool:
    try:
        return os.path.isjunction(path)
    except (AttributeError, OSError):
        return False


_RULESET = None


def _init_worker():
    global _RULESET
    _RULESET = load_rule_packs(ROOT)


def analyze_one(path: str) -> dict:
    """Same steps as addon.run() step 2, without a case. Never raises."""
    rec = {"path": path}
    start = time.monotonic()
    try:
        if os.path.islink(path):
            rec["status"] = "skipped_link"
            return rec
        with open(path, "rb") as handle:          # read-only
            data = handle.read(addon.MAX_FILE + 1)
    except OSError as err:
        rec["status"] = "could_not_open"
        rec["error"] = f"{type(err).__name__}: {err.strerror or err}"
        return rec
    rec["size"] = len(data)
    if len(data) > addon.MAX_FILE:
        rec["status"] = "too_large"
        return rec
    rec["sha256"] = hashlib.sha256(data).hexdigest()
    try:
        kind = addon._identify(data)
        parsed = pe.parse(data) if kind == "pe" else elf.parse(data) if kind == "elf" else \
            {"format": "file", "ok": False, "error": "could not parse: not a Windows (PE) or Linux (ELF) program",
             "warnings": [], "anomalies": []}
        found = strings.extract(data)
        caps = capabilities.analyze(data, parsed, found, ruleset=_RULESET)
        summ = summary.summarize(parsed, found, caps)
    except Exception as err:  # a crash here is itself a finding for G6/robustness
        rec["status"] = "crashed"
        rec["error"] = f"{type(err).__name__}: {err}"
        rec["seconds"] = round(time.monotonic() - start, 3)
        return rec
    rec.update({
        "status": "analyzed",
        "kind": kind,
        "parsed_ok": bool(parsed.get("ok")),
        "parse_error": parsed.get("error"),
        "is_dll": parsed.get("is_dll"),
        "bits": parsed.get("bits"),
        "attention": summ["attention"],
        "attention_reason": summ.get("attention_reason"),
        "rules_fired": sorted(c["id"] for c in caps["capabilities"]),
        "capabilities": [{"id": c["id"], "severity": c["severity"], "why": c["why"][:5]}
                         for c in caps["capabilities"]],
        # Full import lists (added 2026-12-11, G6 6c Group 2) so later what-if runs are exact.
        "imports": _import_list(parsed, "imports"),
        "delay_imports": _import_list(parsed, "delay_imports"),
        "anomalies": [{"id": a["id"], "severity": a["severity"]} for a in parsed.get("anomalies", [])],
        "rules_truncated": caps["truncated"],
        "strings_truncated": found["truncated"],
        "seconds": round(time.monotonic() - start, 3),
    })
    if kind == "elf" and parsed.get("ok"):
        rec.update(_elf_extra(parsed, found))
    return rec


# 6e-3 (owner request 2026-12-12): ELF records also keep what the Linux proposals L1b, N1 and I1 and the review of
# the structure notes need, and what G1 and G18 asked for. Windows (PE) records are unchanged.
MAX_EXPORTS = 50_000          # per file; libLLVM-sized libraries have tens of thousands
MAX_INDICATOR_VALUES = 20     # per kind
INDICATOR_KINDS = ("url", "ip", "domain", "email")


def _elf_extra(parsed: dict, found: dict) -> dict:
    header = parsed.get("header", {})
    exports = sorted({e["name"] for e in parsed.get("exports", []) if e.get("name")})
    values = strings.indicators(found.get("strings", []))
    return {
        "elf": {"machine": header.get("machine_name"), "endian": header.get("endian"),
                "type": header.get("type_name"), "linking": parsed.get("linking"),
                "stripped": (parsed.get("symbols") or {}).get("stripped")},
        "incomplete_steps": sorted(parsed.get("incomplete_steps") or {}),
        "exports": exports[:MAX_EXPORTS],
        "exports_total": len(exports),
        "sections": [{"name": s.get("name"), "size": s.get("size"), "flags": s.get("flags"),
                      "entropy": None if s.get("entropy") is None else round(s["entropy"], 3)}
                     for s in parsed.get("sections", [])],
        "indicators": {"counts": dict(found.get("counts", {})),
                       "values": {k: [v[:200] for v in values.get(k, [])[:MAX_INDICATOR_VALUES]]
                                  for k in INDICATOR_KINDS},
                       "values_total": {k: len(values.get(k, [])) for k in INDICATOR_KINDS}},
    }


def _import_list(parsed: dict, key: str) -> list:
    """Imports as "library!function" ("library!#12" for an import by number only). PE only; ELF gives names."""
    if parsed.get("format") == "elf":
        return [i.get("name") for i in parsed.get("imports", [])] if key == "imports" else []
    out = []
    for d in parsed.get(key, []) or []:
        for fn in d.get("functions", []):
            if fn.get("name"):
                out.append(f"{d['dll']}!{fn['name']}")
            elif fn.get("ordinal") is not None:
                out.append(f"{d['dll']}!#{fn['ordinal']}")
            else:
                out.append(f"{d['dll']}!?")
    return out


def cmd_count(args):
    folders, excludes = _folders(args)
    files, denied, selection = _walk(args, folders, excludes)
    sizes = []
    for f in files:
        try:
            sizes.append(os.path.getsize(f))
        except OSError:
            pass
    total = sum(sizes)
    by_ext = Counter(Path(f).suffix.lower() for f in files)
    print("Folders: " + "; ".join(str(f) for f in folders))
    print("Excluded: " + "; ".join(str(e) for e in excludes))
    if getattr(args, "format", "pe") == "elf":
        print(f"Candidate files: {len(files)}  (ELF magic, any name)")
    else:
        print(f"Candidate files: {len(files)}  ({', '.join(f'{k} {v}' for k, v in sorted(by_ext.items()))})")
    print(f"Total size: {total / 1024 ** 3:.2f} GiB")
    mib = 2 ** 20
    print(f"Size bands: under 1 MiB {sum(s < mib for s in sizes)}, 1-20 MiB {sum(mib <= s < 20 * mib for s in sizes)}, "
          f"20-64 MiB {sum(20 * mib <= s < 64 * mib for s in sizes)}, 64-256 MiB "
          f"{sum(64 * mib <= s <= 256 * mib for s in sizes)}, over 256 MiB {sum(s > 256 * mib for s in sizes)}")
    print(f"Folders that could not be listed: {len(denied)}")
    if selection:
        print("Selection: " + ", ".join(f"{k} {v}" for k, v in sorted(selection.items())))
    for top in folders:
        n = sum(1 for f in files if _excluded(f, [_norm(top)]))
        print(f"  {top}: {n} files")


def cmd_scan(args):
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    folders, excludes = _folders(args)
    files, denied, selection = _walk(args, folders, excludes)
    if args.limit:
        files = files[:args.limit]
    out = Path(args.out)
    started = time.time()
    print(f"Scanning {len(files)} files with {args.workers} workers -> {out}", flush=True)
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        meta = {"_meta": {"tool_version": __version__, "packs": packs.snapshot(ROOT),
                          "folders": [str(f) for f in folders], "excluded": [str(e) for e in excludes],
                          "format": args.format,
                          "extensions": sorted(EXTENSIONS) if args.format == "pe" else ["(ELF magic, any name)"],
                          "selection": selection, "platform": sys.platform, "workers": args.workers,
                          "python": sys.version.split()[0],
                          "candidates": len(files), "denied_dirs": denied,
                          "started": time.strftime("%Y-%m-%d %H:%M:%S"),
                          "limits": {"max_file": addon.MAX_FILE, "strings_max_scan": strings.DEFAULT_MAX_SCAN,
                                     "parser_time_limit_s": pe.TIME_LIMIT}}}
        fh.write(json.dumps(meta) + "\n")
        done = 0
        with ProcessPoolExecutor(max_workers=args.workers, initializer=_init_worker) as pool:
            for rec in pool.map(analyze_one, files, chunksize=8):
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                done += 1
                if done % 1000 == 0:
                    rate = done / max(time.time() - started, 1e-6)
                    left = (len(files) - done) / rate
                    print(f"  {done}/{len(files)} files, about {left / 60:.0f} min left", flush=True)
        fh.write(json.dumps({"_end": {"finished": time.strftime("%Y-%m-%d %H:%M:%S"),
                                      "seconds": round(time.time() - started, 1)}}) + "\n")
    print(f"Done in {(time.time() - started) / 60:.1f} min.")


def _pct(n, d):
    return f"{100.0 * n / d:.1f}%" if d else "-"


def cmd_report(args):
    meta, end, recs = {}, {}, []
    with open(args.out, encoding="utf-8") as fh:
        for line in fh:
            obj = json.loads(line)
            if "_meta" in obj:
                meta = obj["_meta"]
            elif "_end" in obj:
                end = obj["_end"]
            else:
                recs.append(obj)
    status = Counter(r["status"] for r in recs)
    analyzed = [r for r in recs if r["status"] == "analyzed"]
    n = len(analyzed)
    not_parsed = [r for r in analyzed if not r["parsed_ok"]]
    kinds = Counter(r["kind"] for r in analyzed)
    attention = Counter(r["attention"] for r in analyzed)
    truncated = sum(1 for r in analyzed if r["rules_truncated"])

    ruleset = load_rule_packs(ROOT)
    rule_meta = {r.meta["id"]: r.meta for r in ruleset.rules}
    hits, anom_hits, anom_sev = defaultdict(list), defaultdict(list), {}
    for r in analyzed:
        for c in r["capabilities"]:
            hits[c["id"]].append(r["path"])
        per_file = {}  # one count per file, even if several sections have the same anomaly
        for a in r["anomalies"]:
            per_file.setdefault(a["id"], set()).add(a["severity"])
        for aid, sevs in per_file.items():
            anom_hits[aid].append(r["path"])
            for s in sevs:
                anom_sev.setdefault(aid, Counter())[s] += 1

    def examples(paths):
        return "<br>".join(f"`{p}`" for p in paths[:3])

    linux = meta.get("format") == "elf"
    system = "Linux" if linux else "Windows"
    L = [f"# False-alarm measurement, {system}: {meta.get('started', '?')[:10]}", "",
         f"Gap **G6**, {'checkpoint 6e, Linux part' if linux else 'checkpoint 6a'}: **measure only, no rule "
         "changed.** Lab script: `lab/falsealarm_scan.py`.",
         "", f"All files here are harmless {system} system files, so every hit below is a false alarm "
         "or a true but harmless ability (for example a network library really can make network connections). "
         "**This measures noise only. It does not show that the rules catch real malware (that is G7).**", "",
         "## Setup", "",
         f"* Tool version {meta.get('tool_version')}; packs: "
         + ", ".join(f"{k} {v}" for k, v in sorted(meta.get("packs", {}).items())),
         f"* Folders (with subfolders, links and junctions not followed): "
         + ", ".join(f"`{f}`" for f in meta.get("folders", [])),
         f"* File kinds: {', '.join(meta.get('extensions', []))}",
         *([f"* Selection (links, hard links, non-ELF files): "
            + ", ".join(f"{k} {v}" for k, v in sorted(meta.get("selection", {}).items())),
            f"* Platform {meta.get('platform')}, Python {meta.get('python')}"] if linux else []),
         "* Same steps and limits as `run.py analyze`: read-only, files over 256 MiB not analyzed, "
         "strings and rules read the first 64 MiB, 10 s time limit per step. Run as a normal user (no administrator rights).",
         f"* Started {meta.get('started')}, took {end.get('seconds', 0) / 60:.1f} minutes.", "",
         "## Files", "",
         "| | Files |", "|---|---|",
         f"| Candidate files found | {len(recs)} |",
         f"| Could not be opened (no permission or in use) | {status['could_not_open']} |",
         f"| Too large (over 256 MiB, not analyzed) | {status['too_large']} |",
         f"| Crashed (should be 0) | {status['crashed']} |",
         f"| **Analyzed** | **{n}** |",
         f"| of these: could not be parsed as a program | {len(not_parsed)} |",
         f"| of these: rule matching stopped early (size or time limit) | {truncated} |",
         f"| Folders that could not be listed | {len(meta.get('denied_dirs', []))} |", "",
         "File types among the analyzed files: " + ", ".join(f"{k} {v}" for k, v in kinds.most_common()) + ".",
         "", "Percentages below are out of the analyzed files.", "",
         "## Attention level across all analyzed files", "",
         "| Attention | Files | Percent |", "|---|---|---|"]
    for level in ATTENTION_ORDER:
        L.append(f"| {level.upper()} | {attention[level]} | {_pct(attention[level], n)} |")
    low_files = [r for r in analyzed if r["attention"] == "low"]
    low_anom_only = sum(1 for r in low_files if not any(c["severity"] == "low" for c in r["capabilities"]))
    L += ["", "Attention comes from the highest capability severity and from structure anomalies "
          "(see `forensicsre/engines/binary/summary.py`): high or critical rule gives HIGH; a medium rule "
          "or a medium/high anomaly gives MEDIUM; a low rule or any other anomaly gives LOW.",
          f"Of the {len(low_files)} LOW files, {low_anom_only} are LOW only because of a structure anomaly "
          "(no low-severity rule fired).", "",
          "## Capability rules", "",
          "Sorted by severity, then by percent of files hit. Rules that never fired are listed too.", "",
          "| Rule | Title | Severity | Files hit | Percent | Examples |", "|---|---|---|---|---|---|"]
    rows = sorted(rule_meta.values(), key=lambda m: (SEVERITY_ORDER.get(m["severity"], 9),
                                                     -len(hits.get(m["id"], [])), m["id"]))
    for m in rows:
        h = hits.get(m["id"], [])
        L.append(f"| `{m['id']}` | {m['title']} | {m['severity']} | {len(h)} | {_pct(len(h), n)} | {examples(h)} |")
    L += ["", f"## Structure anomalies (from the {'ELF' if linux else 'PE'} parser)", "",
          "These are not rules, but they also raise the attention level. Counted once per file "
          "(a file with three odd sections counts once; the 2026-12-10 first version counted sections).", "",
          "| Anomaly | Severity | Files hit | Percent | Examples |", "|---|---|---|---|---|"]
    arows = sorted(anom_hits, key=lambda a: (min(SEVERITY_ORDER.get(s, 9) for s in anom_sev[a]),
                                             -len(anom_hits[a]), a))
    for a in arows:
        sev = ", ".join(s for s, _ in anom_sev[a].most_common())
        L.append(f"| `{a}` | {sev} | {len(anom_hits[a])} | {_pct(len(anom_hits[a]), n)} | {examples(anom_hits[a])} |")
    if not_parsed:
        reasons = Counter((r.get("parse_error") or "?")[:90] for r in not_parsed)
        L += ["", "## Could not parse: reasons", "", "| Reason | Files |", "|---|---|"]
        L += [f"| {k} | {v} |" for k, v in reasons.most_common(10)]
    too_large = [r for r in recs if r["status"] == "too_large"]
    if too_large:
        L += ["", "## Not analyzed: too large", ""]
        L += [f"* `{r['path']}` (over 256 MiB)" for r in too_large]
    trunc = [r for r in analyzed if r["rules_truncated"]]
    if trunc:
        big = sum(1 for r in trunc if r["size"] > strings.DEFAULT_MAX_SCAN)
        med_size = sorted(r["size"] for r in trunc)[len(trunc) // 2] / 2 ** 20
        L += ["", "## Rule matching stopped early", "",
              f"{len(trunc)} files: {big} because they are over 64 MiB (only the start is searched), "
              f"{len(trunc) - big} because the 10-second time limit ran out (typical size of these "
              f"files: {med_size:.1f} MiB; {meta.get('workers', 6)} files were analyzed at once, which slows each one). "
              "Their rule results are partial: some hits may be missing, so the counts above are a "
              "lower bound for these files. (Seconds below are for all steps together; each step has its "
              "own 10-second limit.)", ""]
        L += [f"* `{r['path']}` ({r['size'] / 2 ** 20:.1f} MiB, {r['seconds']} s)"
              for r in sorted(trunc, key=lambda r: -r["size"])[:5]]
    crashed = [r for r in recs if r["status"] == "crashed"]
    if crashed:
        L += ["", "## Crashes (robustness bugs to fix)", ""]
        L += [f"* `{r['path']}`: {r['error']}" for r in crashed[:20]]
    L += ["", "## Limits of this measurement", "",
          ("* One Linux VM, one day's system files. Other distributions (Debian, G13) and other Linux "
           "folders are not measured." if linux else
           "* One Windows 11 PC, one day's system files. Other Windows versions, third-party programs and "
           "Linux files (`/usr/bin`, `/usr/lib`) are not measured yet."),
          f"* {len(meta.get('denied_dirs', []))} folders could not be listed without administrator rights, "
          "so their files were not seen at all.",
          "* A hit is counted per file, not per finding; one file can hit many rules.",
          "* Hits are not reviewed one by one yet. Some may be true, harmless abilities rather than mistakes. "
          "Review and tuning are checkpoint 6b.",
          "* Harmless files only. Nothing here says how well the rules find malware (G7).", ""]
    # Keep the hand-written proposals section (checkpoint 6b) when the measurement is rebuilt.
    md = Path(args.md)
    marker = "## Proposals (not applied)"
    if md.exists() and marker in md.read_text(encoding="utf-8"):
        L.append(marker + md.read_text(encoding="utf-8").split(marker, 1)[1].rstrip("\n") + "\n")
    md.write_text("\n".join(L), encoding="utf-8", newline="\n")
    print(f"Wrote {args.md}")
    print(f"Analyzed {n} of {len(recs)}; could not open {status['could_not_open']}; too large {status['too_large']}; "
          f"crashed {status['crashed']}; not parsed {len(not_parsed)}")
    print("Attention: " + ", ".join(f"{k.upper()} {attention[k]} ({_pct(attention[k], n)})" for k in ATTENTION_ORDER))
    top = sorted(((len(v), k) for k, v in hits.items()), reverse=True)[:10]
    print("Most frequent rules: " + "; ".join(f"{k} ({rule_meta[k]['severity']}) {c} = {_pct(c, n)}" for c, k in top))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("count")
    s = sub.add_parser("scan")
    for p in (c, s):
        p.add_argument("--folder", action="append",
                       help="folder to scan, with subfolders (repeatable; default System32 and SysWOW64)")
        p.add_argument("--exclude", action="append",
                       help="folder to skip with everything under it (repeatable; the project folder is always skipped)")
        p.add_argument("--format", choices=("pe", "elf"), default="pe",
                       help="pe: .exe/.dll/.sys (Windows, default); elf: files with the ELF magic (Linux, "
                            "default folders /usr/bin, /usr/sbin, /usr/lib)")
    s.add_argument("--workers", type=int, default=6)
    s.add_argument("--limit", type=int, default=0)
    s.add_argument("--out", default=str(DEFAULT_OUT))
    r = sub.add_parser("report")
    r.add_argument("--out", default=str(DEFAULT_OUT))
    r.add_argument("--md", default=str(ROOT / "docs" / f"FALSE_ALARMS_windows-{time.strftime('%Y-%m-%d')}.md"))
    args = ap.parse_args()
    {"count": cmd_count, "scan": cmd_scan, "report": cmd_report}[args.cmd](args)


if __name__ == "__main__":
    main()
