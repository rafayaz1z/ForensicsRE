"""Case records for the case report (report round, gui2-24): what the custody log and the checked work files hold.

Analogy: a clerk who fetches folders from the archive for the report writer. The clerk reads, never writes, and
fetches a folder only when its seal (SHA-256 in the custody log) is unbroken: a work file whose fingerprint does not
match its custody entry is left out here, and the report's Warnings already name it (model.py).

collect(case, data) returns plain dictionaries:
  analyses    one row per analysis, recovery, extraction, timeline and export run (custody entries)
  files       deleted entries of every checked volume listing, with the recovery result when one was saved,
              plus the carved files of the checked disk analyses
  exports     one row per files_exported custody entry
  timeline    the first 40 rows of the newest checked timeline, with its source and zone counts
  custody     every custody line, its detail shortened to one line
Nothing is analyzed and nothing is guessed: a value the records do not hold is None. Standard library only."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re

from ..core.case import is_link
from .share import share_detail

TIMELINE_ROWS = 40
MAX_FILES = 2000
WORK_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,120}")
LISTING_KEYS = (("fat", "fat_volumes"), ("ntfs", "ntfs_volumes"), ("ext", "ext_volumes"))
FS_NAMES = {"fat": "FAT", "ntfs": "NTFS", "ext": "ext2/3/4"}
STEP_ACTIONS = {"analysis_finished": "analysis", "files_recovered": "recovery", "file_extracted": "extraction",
                "timeline_built": "timeline", "files_exported": "export"}


def _sha(p) -> str | None:
    try:
        return hashlib.sha256(p.read_bytes()).hexdigest()
    except OSError:
        return None


def _work_json(case, name, want_sha):
    """A work file as JSON, only when its SHA-256 equals the one its custody entry recorded."""
    if not isinstance(name, str) or not WORK_NAME.fullmatch(name) or not want_sha:
        return None
    p = case.dir / "work" / name
    if is_link(p) or not p.is_file() or p.stat().st_size > 256 * 1024 * 1024 or _sha(p) != want_sha:
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def entries(case) -> list:
    p = case.dir / "custody.jsonl"
    if is_link(p) or not p.is_file():
        return []
    out = []
    for n, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        try:
            e = json.loads(line)
        except ValueError:
            e = {"seq": None, "action": "(line could not be read)", "detail": {}}
        e["_line"] = n
        out.append(e if isinstance(e, dict) else {"seq": None, "action": "(not an entry)", "detail": {}, "_line": n})
    return out


def _d(e) -> dict:
    return e.get("detail") if isinstance(e.get("detail"), dict) else {}


def short(value, n=60) -> str:
    """One value as short text: long hashes cut to 16 characters, lists counted past 4 items."""
    if isinstance(value, str):
        if re.fullmatch(r"[0-9a-f]{40,128}", value):
            return value[:16] + "..."
        return value if len(value) <= n else value[:n - 3] + "..."
    if isinstance(value, bool) or value is None or isinstance(value, (int, float)):
        return json.dumps(value)
    if isinstance(value, list):
        shown = ", ".join(short(x, 24) for x in value[:4])
        return f"[{shown}{', ... ' + str(len(value) - 4) + ' more' if len(value) > 4 else ''}]"
    if isinstance(value, dict):
        if set(value) >= {"id", "version"} and len(value) <= 3:
            return f"{value['id']} {value['version']}"
        return f"{{{len(value)} fields}}"
    return short(str(value), n)


DETAIL_FIRST = ("evidence_id", "addon", "findings", "report_id", "files", "folder", "recovered", "tried", "events",
                "path", "sha256", "statement", "case_id")


def short_detail(detail) -> str:
    """The custody detail as one line: the main fields first, at most 8 fields, never more than 300 characters."""
    if not isinstance(detail, dict):
        return short(str(detail), 200)
    keys = [k for k in DETAIL_FIRST if k in detail] + sorted(k for k in detail if k not in DETAIL_FIRST)
    parts = [f"{k}: {short(detail[k])}" for k in keys[:8]]
    if len(keys) > 8:
        parts.append(f"... {len(keys) - 8} more fields")
    text = "; ".join(parts)
    return text if len(text) <= 300 else text[:297] + "..."


def analyses(log) -> list:
    """One row per run: what ran, which version, when, the limits used and changed, the work files it wrote."""
    started = {}
    out = []
    for e in log:
        d = _d(e)
        if e.get("action") == "analysis_started":
            started[(d.get("evidence_id"), json.dumps(d.get("addon"), sort_keys=True))] = e
            continue
        kind = STEP_ACTIONS.get(e.get("action"))
        if not kind:
            continue
        addon = d.get("addon") if isinstance(d.get("addon"), dict) else {}
        code = d.get("code") if isinstance(d.get("code"), dict) else {}
        s = started.pop((d.get("evidence_id"), json.dumps(d.get("addon"), sort_keys=True)), None) if addon else None
        sd = _d(s) if s else {}
        limits = []
        lim = sd.get("limits")
        if isinstance(lim, dict):
            limits.append("limits changed from the defaults" if lim.get("changed") else "default limits")
            for k, v in sorted((lim.get("values") or lim.get("used") or {}).items()):
                limits.append(f"{k} {short(v)}")
        for k in ("ntfs_records", "max_read_mib", "max_seconds"):
            v = sd.get(k)
            if isinstance(v, dict):
                limits.append(f"{k} {v.get('value')} (default {v.get('default')}"
                              f"{', changed' if v.get('changed') else ''})")
        for k in ("carve", "extract_resources", "extract_unpacked"):
            if sd.get(k) is True:
                limits.append(f"--{k.replace('_', '-')} on")
        if d.get("limits_changed") is True and not any("changed" in x for x in limits):
            limits.append("limits changed from the defaults")
        outs = d.get("outputs")
        files = sorted(outs) if isinstance(outs, dict) else []
        what = (addon.get("id") or code.get("id") or {"recovery": "recovery", "extraction": "extraction",
                "timeline": "timeline", "export": "export"}[kind])
        out.append({"kind": kind, "what": what, "version": addon.get("version") or code.get("version") or e.get("version"),
                    "evidence_id": d.get("evidence_id"), "started": s.get("time") if s else None,
                    "finished": e.get("time"), "seq": e.get("seq"), "mode": sd.get("mode") or d.get("mode"),
                    "limits": limits, "work_files": files, "findings": [x for x in d.get("findings") or []
                                                                       if isinstance(x, str)],
                    "chosen_by": sd.get("addon_chosen_by") or d.get("chosen_by")})
    return out


def _listings(case, data):
    """[(listing name, kind, volume label, evidence id, data)] of volume listings whose fingerprint matches custody."""
    ok = {w["name"]: w.get("sha256_recorded") for w in data.get("work_files") or [] if w.get("status") == "matches"}
    out = []
    for name, sha in sorted(ok.items()):
        if not re.fullmatch(r"E[0-9]{3,6}-disk-[0-9]{3}\.json", name):
            continue
        run = _work_json(case, name, sha)
        if not isinstance(run, dict):
            continue
        for kind, key in LISTING_KEYS:
            for v in run.get(key) or []:
                lf = v.get("listing_file") if isinstance(v, dict) else None
                if lf in ok:
                    ld = _work_json(case, lf, ok[lf])
                    if isinstance(ld, dict):
                        out.append((lf, kind, f"{v.get('where') or 'volume'} ({v.get('type') or FS_NAMES[kind]})",
                                    name.split("-", 1)[0], ld))
        for n, f in enumerate(((run.get("carving") or {}).get("files") or [])):
            if isinstance(f, dict):
                out.append((name, "carved", f"carved file {n + 1}", name.split("-", 1)[0], f))
    return out


def files(case, data) -> list:
    """Deleted entries with their recovery result, and carved files. Status words come from the records."""
    from ..core import recover as rec
    try:
        done = rec.recovered_index(case)
    except OSError:
        done = {}
    out = []
    for listing, kind, label, eid, d in _listings(case, data):
        if kind == "carved":
            out.append({"evidence_id": eid, "name": d.get("where") or f"offset {d.get('offset')}", "fs": "carved (no file system)",
                        "volume": label, "size": d.get("length"), "status": "carved", "why": d.get("how"),
                        "confidence": d.get("confidence"), "sha256": d.get("sha256"), "saved_as": d.get("stored_as"),
                        "type": d.get("type"), "listing": listing})
            continue
        for path, key, row in rec.deleted_entries(kind, d):
            r = done.get((listing, key))
            size = row.get("size") if isinstance(row.get("size"), int) else row.get("content_size")
            item = {"evidence_id": eid, "name": path, "fs": FS_NAMES[kind], "volume": label, "size": size,
                    "listing": listing, "status": "listed, not tried", "why": "no recovery was asked for this entry",
                    "confidence": None, "sha256": None, "saved_as": None}
            if r:
                item.update(status=r.get("state") or "not recorded", why=r.get("why"), confidence=r.get("confidence"),
                            sha256=r.get("sha256"), saved_as=r.get("stored_as"),
                            size=r.get("size") if isinstance(r.get("size"), int) else size)
            out.append(item)
            if len(out) >= MAX_FILES:
                return out
    return out


def exports(log) -> list:
    out = []
    for e in log:
        if e.get("action") == "files_exported":
            d = _d(e)
            man = d.get("manifest") if isinstance(d.get("manifest"), dict) else {}
            out.append({"time": e.get("time"), "seq": e.get("seq"), "folder": d.get("folder"), "files": d.get("files"),
                        "manifest": man.get("name"), "manifest_sha256": man.get("sha256"), "what": d.get("what"),
                        "left_out": len(d.get("left_out") or [])})
    return out


def timeline(case, log) -> dict | None:
    built = [e for e in log if e.get("action") == "timeline_built"]
    for e in reversed(built):
        d = _d(e)
        outs = d.get("outputs") if isinstance(d.get("outputs"), dict) else {}
        for name, info in outs.items():
            if not (isinstance(name, str) and name.endswith(".csv") and WORK_NAME.fullmatch(name)):
                continue
            p = case.dir / "work" / name
            sha = (info or {}).get("sha256") if isinstance(info, dict) else None
            if is_link(p) or not p.is_file() or p.stat().st_size > 64 * 1024 * 1024 or _sha(p) != sha:
                continue
            rows = list(csv.DictReader(io.StringIO(p.read_text(encoding="utf-8", errors="replace"))))
            return {"work_file": name, "seq": e.get("seq"), "events": d.get("events"), "total": len(rows),
                    "rows": rows[:TIMELINE_ROWS], "sources": d.get("sources") or {}, "zones": d.get("zones") or {},
                    "local_offset": d.get("local_offset")}
    return None


def collect(case, data) -> dict:
    log = entries(case)
    clean = share_detail if (data.get("share") or {}).get("enabled") else (lambda d: d)       # before the line is cut to its length
    return {"analyses": analyses(log), "files": files(case, data), "exports": exports(log),
            "timeline": timeline(case, log),
            "custody": [{"seq": e.get("seq"), "line": e["_line"], "time": e.get("time"), "actor": e.get("actor"),
                         "action": e.get("action"), "detail": short_detail(clean(e.get("detail")))} for e in log]}
