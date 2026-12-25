"""Timeline (demo build item 4, 2026-12-14): one sorted list of every time the disk, picture and Windows work files hold.

Analogy: each reader left a notebook page per volume or picture with the dates it saw; the timeline copies every date
onto one long strip in order, and writes next to each one which page and which kind of clock it came from. It never
goes back to the evidence and never fixes a date.

Sources (the latest analysis of each evidence item; every file is checked against the SHA-256 in its
analysis_finished custody entry, and a changed file stops the whole timeline):
  * disk add-on: FAT folder entries (created, modified, accessed; local time, no zone; accessed is a day only),
    NTFS $STANDARD_INFORMATION and $FILE_NAME (created, modified, mft_modified, accessed; UTC), ext inodes
    (modified, accessed, changed, created, deleted; UTC);
  * pictures add-on: EXIF DateTimeOriginal, DateTimeDigitized, DateTime (local, unless the matching EXIF OffsetTime*
    tag gives the offset) and PNG tIME (UTC by the PNG standard);
  * windows_activity add-on (2026-12-23, timeline_windows.py): registry, jump lists, Prefetch, shortcuts, event logs, Recycle Bin,
    each line with its kind of time ("last run", "first noted" ...); the column volume names the file.
Sorting: by UTC where the zone is known; local times without a zone by their stored value, or shifted by the
examiner's --local-offset (recorded). Every line names the findings whose text names its item.
The CSV has the same protection as the findings CSV: hidden characters as codes, and a leading ' before text that a
spreadsheet could run as a formula (counted as cells_as_text in the .json file).
Outputs: work/timeline-NNN.csv and .json, one info finding, custody timeline_built. Standard library only.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from datetime import datetime, timedelta

from forensicsre import TOOL_NAME, __version__
from forensicsre.core import timeline_windows
from forensicsre.core.codes import code_text, formula_safe
from forensicsre.core.timeline_windows import LOCAL
from forensicsre.engines.disk import notchecked

COLUMNS = ["sort_time", "time", "zone", "precision", "event", "item", "deleted", "source", "evidence", "volume",
           "findings", "work_file"]
TIME_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})(?: (\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?)?(?: UTC)?$")
EXIF_RE = re.compile(r"^(\d{4}):(\d{2}):(\d{2}) (\d{2}):(\d{2}):(\d{2})$")
OFFSET_RE = re.compile(r"^([+-])(\d{2}):(\d{2})$")
EXIF_TIMES = (("DateTimeOriginal", "EXIF", "OffsetTimeOriginal"), ("DateTimeDigitized", "EXIF", "OffsetTimeDigitized"),
              ("DateTime", "IFD0", "OffsetTime"))
SHOWN = 40


def not_checked(zones: dict, local_offset, ntfs: list, stopped: list, windows: bool = False) -> list:
    """The list for this timeline. zones: the zone counts; ntfs: [(evidence, volume, records read as text)]; stopped:
    volumes the disk analysis did not finish."""
    out = ["times were copied from the work files of the analyses named in custody; the evidence was not read again"]
    if any(z.startswith(LOCAL) for z in zones):
        out.append(f"local times without a zone (FAT, most EXIF) were sorted as {local_offset}, the examiner's choice; a "
                   "wrong offset moves them by that amount" if local_offset else
                   "local times without a zone (FAT, most EXIF) were not converted, because no offset was given")
    out += ["the computer clocks that wrote these times were not checked; a wrong clock or a program that sets times on "
            "purpose gives wrong times",
            "only the sources listed were used: no browser history, $LogFile or $UsnJrnl" if windows else
            "only the sources listed were used: no event logs, registry, browser history, $LogFile or $UsnJrnl"]
    out += timeline_windows.ESTIMATES if windows else ()
    out += [f"NTFS times ({ev}, {where}) come only from the MFT; {text} were read" for ev, where, text in ntfs]
    if stopped:
        out.append("the disk analysis did not finish these volumes, so times may be missing: " + "; ".join(stopped))
    return out


def parse_offset(text):
    """'+05:00' -> timedelta; raises ValueError."""
    m = OFFSET_RE.match(text or "")
    if not m or int(m.group(2)) > 14 or int(m.group(3)) > 59:
        raise ValueError(f"--local-offset must look like +05:00 or -03:30, at most 14 hours (got {text!r})")
    d = timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
    return d if m.group(1) == "+" else -d


def _clock(text):
    """('2024-01-02 03:04:05.123', datetime, precision) or None for 'not set' and other non-times."""
    m = TIME_RE.match(text.strip()) if isinstance(text, str) else None
    if not m:
        return None
    y, mo, d, h, mi, s, frac = m.groups()
    try:
        dt = datetime(int(y), int(mo), int(d), int(h or 0), int(mi or 0), int(s or 0),
                      int((frac or "0")[:6].ljust(6, "0")))
    except ValueError:
        return None
    shown = f"{y}-{mo}-{d}" + (f" {h}:{mi}:{s}" if h is not None else "") + (f".{frac}" if frac else "")
    return shown, dt, "day" if h is None else "second" if not frac else "sub-second"


def _sha(path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _runs(case):
    """{(evidence id, addon id): (main work file, {file: sha256}, finding ids)} of the latest analysis_finished."""
    out = {}
    for e in case.custody.entries():
        d = e.get("detail") or {}
        aid = (d.get("addon") or {}).get("id")
        if e.get("action") != "analysis_finished" or aid not in ("disk", "pictures", "windows_activity") or not d.get("outputs"):
            continue
        main = next((n for n in d["outputs"] if re.fullmatch(rf"{re.escape(d['evidence_id'])}-{aid}-\d{{3}}\.json", n)),
                    None)
        if main:
            out[(d["evidence_id"], aid)] = (main, {k: v.get("sha256") for k, v in d["outputs"].items()},
                                            d.get("findings") or [])
    return out


class Builder:
    def __init__(self, local_offset=None):
        self.events, self.sources = [], {}
        self.offset_text = local_offset
        self.offset = parse_offset(local_offset) if local_offset is not None else None

    def add(self, text, zone, event, item, deleted, source, evidence, volume, work_file):
        c = _clock(text)
        if c is None:
            return
        shown, dt, precision = c
        if zone == LOCAL and self.offset is not None:
            key, zone = dt - self.offset, f"{LOCAL} (sorted as {self.offset_text}, examiner)"
        elif zone not in ("UTC", LOCAL):
            key = dt - parse_offset(zone)
        else:
            key = dt
        self.sources[source] = self.sources.get(source, 0) + 1
        self.events.append({"_key": key, "sort_time": key.strftime("%Y-%m-%d %H:%M:%S")
                            + (f".{key.microsecond:06d}" if key.microsecond else ""),
                            "time": shown, "zone": zone, "precision": precision, "event": event, "item": item,
                            "deleted": "yes" if deleted else "no", "source": source, "evidence": evidence,
                            "volume": volume, "findings": "", "work_file": work_file})

    # ----- disk ------------------------------------------------------------------------------------------------
    def fat(self, data, ev, name):
        for e in data.get("entries", []):
            for k, t in (e.get("times") or {}).items():
                self.add(t, LOCAL, k, e.get("path"), e.get("deleted"), "FAT folder entry", ev, data.get("where"),
                         name)

    def ntfs(self, data, ev, name):
        for r in data.get("records", []):
            if not r.get("names") or r.get("base_record"):
                continue
            item = r.get("path") or r.get("path_partial") or f"<record {r['number']}>/{r['names'][0]}"
            deleted = not r.get("in_use")
            for k, t in (r.get("si_times") or {}).items():
                self.add(t, "UTC", k, item, deleted, "NTFS $STANDARD_INFORMATION", ev, data.get("where"), name)
            fns = r.get("fn") or []
            fn = next((f for f in fns if f.get("namespace") != 2), fns[0] if fns else None)
            for k, t in ((fn or {}).get("times") or {}).items():
                self.add(t, "UTC", k, item, deleted, "NTFS $FILE_NAME", ev, data.get("where"), name)

    def ext(self, data, ev, name):
        for e in data.get("entries", []):
            for k, t in (e.get("times") or {}).items():
                self.add(t, "UTC", k, e.get("path"), False, "ext inode", ev, data.get("where"), name)

    # ----- pictures --------------------------------------------------------------------------------------------
    def picture(self, report, ev, item, name):
        parsed = report.get("parsed") or {}
        for block in parsed.get("exif") or []:
            tags = {}
            for ifd, body in (block.get("ifds") or {}).items():
                for ent in body.get("entries") or []:
                    tags[(ifd, ent.get("tag"))] = ent.get("value")
            for tag, ifd, off_tag in EXIF_TIMES:
                v = tags.get((ifd, tag))
                m = EXIF_RE.match(v.strip()) if isinstance(v, str) else None
                if not m:
                    continue
                off = tags.get(("EXIF", off_tag))
                zone = off.strip() if isinstance(off, str) and OFFSET_RE.match(off.strip()) else LOCAL
                y, mo, d, h, mi, s = m.groups()
                self.add(f"{y}-{mo}-{d} {h}:{mi}:{s}", zone, f"EXIF {tag}", item, False, "EXIF tag", ev,
                         "picture", name)
        if isinstance(parsed.get("time"), str):
            self.add(parsed["time"].replace("T", " "), "UTC", "PNG tIME", item, False, "PNG tIME chunk", ev,
                     "picture", name)


def csv_text(events) -> tuple:
    """(the CSV text, how many cells got a leading ')."""
    buf, changed = io.StringIO(), 0
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(COLUMNS)
    for e in events:
        row = [code_text("" if e[k] is None else e[k]) for k in COLUMNS]
        cells = [formula_safe(v) for v in row]
        changed += sum(a != b for a, b in zip(row, cells))
        w.writerow(cells)
    return buf.getvalue(), changed


def build(case, local_offset=None) -> dict:
    """Build, save and log the timeline. Raises ValueError (after logging timeline_refused when a file changed)."""
    b = Builder(local_offset)
    runs = _runs(case)
    if not runs:
        raise ValueError("no disk, picture or Windows trace analysis in this case yet: run 'run.py analyze --addon disk', "
                         "'--addon pictures' or '--addon windows_activity' first")
    work = case.dir / "work"
    for (ev, aid), (main, outputs, _) in sorted(runs.items()):
        for fname, digest in outputs.items():
            p = work / fname
            if p.is_file() and _sha(p) != digest or not p.exists():
                reason = f"work file {fname} has changed since it was logged (or is missing); timeline refused"
                case.custody.record("timeline_refused", {"reason": reason, "local_offset": local_offset})
                raise ValueError(reason)
    inputs, items = {}, {}
    ntfs_read, stopped = [], []
    for (ev, aid), (main, outputs, _) in sorted(runs.items()):
        report = json.loads((work / main).read_text(encoding="utf-8"))
        inputs[main] = outputs[main]
        if aid == "pictures":
            name = re.split(r"[\\/]", (report.get("evidence") or {}).get("path") or ev)[-1]   # file name only
            b.picture(report, ev, name, main)
            continue
        if aid == "windows_activity":
            name = re.split(r"[\\/]", (report.get("evidence") or {}).get("path") or ev)[-1]
            for r in timeline_windows.rows(report):
                text = re.sub(r"^(\d{4}-\d\d-\d\d)T", r"\1 ", r["text"]).removesuffix("+00:00")
                b.add(text, r["zone"], r["event"], r["item"], False, r["source"], ev, name, main)
            continue
        for key, fn in (("fat_volumes", b.fat), ("ntfs_volumes", b.ntfs), ("ext_volumes", b.ext)):
            for v in report.get(key) or []:
                lf = v.get("listing_file")
                if v.get("incomplete_steps"):
                    stopped.append(f"{ev}, {v.get('where')}")
                if key == "ntfs_volumes" and notchecked.ntfs_read(v):
                    ntfs_read.append((ev, v.get("where"), notchecked.records_text(v)))
                if v.get("read", True) and lf and lf in outputs:
                    inputs[lf] = outputs[lf]
                    fn(json.loads((work / lf).read_text(encoding="utf-8")), ev, lf)
    findings = [f for f in case.findings.read()[0] if f.source != "timeline"]
    by_ev = {}
    for f in findings:
        by_ev.setdefault(f.evidence_id, []).append(f)
    cache = {}
    for e in b.events:                     # a finding counts only if it names the whole path, not a longer one
        key = (e["evidence"], e["item"])
        if key not in cache:
            pat = re.compile(r"(?:^|[\s(\['\"])" + re.escape(e["item"] or "") + r"(?:$|[\s:,;)\]'\"])", re.M)
            cache[key] = " ".join(f.id for f in by_ev.get(e["evidence"], [])
                                  if e["item"] and pat.search(f.detail or ""))
        e["findings"] = cache[key]
    b.events.sort(key=lambda e: (e["_key"], e["evidence"], e["item"] or "", e["source"], e["event"]))
    n = len(list(work.glob("timeline-[0-9][0-9][0-9].csv"))) + 1
    stem = f"timeline-{n:03d}"
    text, as_text = csv_text(b.events)
    outputs = {}

    def write(fname, data: bytes):
        with open(work / fname, "xb") as fh:
            fh.write(data)
        outputs[fname] = {"sha256": hashlib.sha256(data).hexdigest()}

    zones = {}
    for e in b.events:
        zones[e["zone"]] = zones.get(e["zone"], 0) + 1
    unchecked = not_checked(zones, local_offset, ntfs_read, stopped, any(aid == "windows_activity" for _, aid in runs))
    meta = {"tool": {"name": TOOL_NAME, "version": __version__}, "events": len(b.events), "sources": b.sources,
            "zones": zones, "local_offset": local_offset, "inputs": inputs, "csv": f"{stem}.csv",
            "cells_as_text": as_text,
            "first": b.events[0]["sort_time"] if b.events else None,
            "last": b.events[-1]["sort_time"] if b.events else None, "not_checked": unchecked}
    write(f"{stem}.csv", text.encode("utf-8"))
    write(f"{stem}.json", json.dumps(meta, indent=2, ensure_ascii=False).encode("utf-8"))
    shown = "\n".join(f"  {e['sort_time']}  {e['event']:<13} {e['item']}  [{e['source']}, {e['zone']}, "
                      f"{e['evidence']}]" for e in b.events[:SHOWN])
    detail = (f"{len(b.events)} times from {len(inputs)} work files, sorted; full list in work/{stem}.csv.\n"
              "Sources: " + "; ".join(f"{k} {v}" for k, v in sorted(b.sources.items())) + ".\n"
              "Zones: " + "; ".join(f"{k} {v}" for k, v in sorted(zones.items())) + ".\n"
              + (f"Local times without a zone were sorted as {local_offset} (examiner's choice).\n" if local_offset
                 else f"Times marked \"{LOCAL}\" are sorted by their stored value; they may be hours away from the "
                      "UTC times around them.\n")
              + (f"First {min(SHOWN, len(b.events))} lines:\n{shown}" if b.events else "No times were found."))
    f = case.findings.add(title=f"Timeline: {len(b.events)} times from {len(inputs)} work files", detail=detail,
                          severity="info", source="timeline", location=f"work/{stem}.csv", confidence="high",
                          tags=["timeline", "timestamps"], not_checked=unchecked)
    case.custody.record("timeline_built", {"events": len(b.events), "sources": b.sources, "zones": zones,
                                           "local_offset": local_offset, "inputs": inputs, "outputs": outputs,
                                           "findings": [f.id]})
    return {"csv": str(work / f"{stem}.csv"), "events": b.events, "finding": f.id, "summary": detail}
