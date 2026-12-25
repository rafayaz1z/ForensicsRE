"""Signs that somebody may have tidied up (branch win-01, add-on anti_cover_up): dates, logs, settings, hidden data.

Every sign here also has ordinary causes, and each finding names them. These functions return indicators; none says why.
"""
from __future__ import annotations

import re

from ..disk import places
from ..disk.reader import Damaged
from . import evtx, meaning, traces

CLEANERS = {
    "sdelete": "overwrites files (Microsoft Sysinternals)", "sdelete64": "overwrites files (Microsoft Sysinternals)",
    "ccleaner": "removes traces of use", "ccleaner64": "removes traces of use", "bleachbit": "removes traces of use, overwrites files",
    "eraser": "overwrites files", "privazer": "removes traces of use", "cipher": "part of Windows; can overwrite free space",
    "wevtutil": "part of Windows; reads, exports and clears event logs", "fsutil": "part of Windows; can delete the change journal",
    "vssadmin": "part of Windows; lists and deletes shadow copies", "timestomp": "changes file dates", "nircmd": "small tool collection; can change "
    "file dates", "bulkfilechanger": "changes file dates", "attributechanger": "changes file dates", "dban": "overwrites disks"}
MAGIC = [("JPEG picture", b"\xff\xd8\xff", "jpg jpeg jpe jfif"), ("PNG picture", b"\x89PNG\r\n\x1a\n", "png"),
         ("GIF picture", b"GIF8", "gif"), ("PDF document", b"%PDF-", "pdf ai"), ("Windows program", b"MZ", "exe dll sys scr ocx cpl com drv mui efi "
                                                                               "ax tlb acm msstyles pyd node winmd"),
         ("Linux program", b"\x7fELF", "so o ko elf bin"), ("RAR archive", b"Rar!\x1a\x07", "rar"), ("7z archive", b"7z\xbc\xaf\x27\x1c", "7z"),
         ("ZIP archive", b"PK\x03\x04", "zip docx xlsx pptx docm xlsm pptm dotx xltx potx odt ods odp jar apk epub xpi whl nupkg vsix msix appx kmz "
                                       "cbz ipa war thmx"), ("SQLite database", b"SQLite format 3\0", "db sqlite sqlite3 db3")]
KNOWN = {e for _, _, ends in MAGIC for e in ends.split()} | set("txt csv log ini xml html htm json md doc xls ppt rtf mp3 mp4 avi mov wav bmp tif tiff "
                                                               "ico svg css js py bat cmd ps1 eml".split())
QUIET_STREAMS = ("zone.identifier", "smartscreen", "$")
GAP_BYTES = 64 * 1024 * 1024
SHOWN = 30


def _found(title, severity, confidence, lines, tags, ordinary, **more):
    rest = [f"and {len(lines) - SHOWN:,} more (work file)"] if len(lines) > SHOWN else []
    return {"title": title, "severity": severity, "confidence": confidence, "tags": tags, "rows": lines,
            "detail": "\n".join([f"  {x}" for x in lines[:SHOWN] + rest] + [f"Ordinary causes: {ordinary}"]), **more}


def _n(count, one, many):
    return f"{count:,} {one if count == 1 else many}"


def tool_name(path: str) -> str | None:
    """The entry of CLEANERS for a program path or Prefetch name, or None."""
    name = re.split(r"[\\/]", path.strip().lower())[-1]
    name = re.sub(r"\.(exe|com)$", "", name)
    return name if name in CLEANERS else None


def tools(rows) -> list:
    """rows: (program, time or None, source text)."""
    hits = [f"{program}: {CLEANERS[tool_name(program)]}; {source}" + (f", {when}" if when else "") for program, when, source in rows if tool_name(program)]
    return [_found(f"Programs that can remove traces were run: {_n(len(hits), 'record', 'records')}", "low", "medium", hits, ["cleaning-tool"],
                   "administrators and users run these programs for normal reasons, and the name of a file can be changed.")] if hits else []


def log_checks(log) -> list:
    out = []
    gone = evtx.cleared(log)
    if gone:
        out.append(_found(f"Event log cleared: {_n(len(gone), 'event', 'events')}", "medium", "high", [
            f"{c['time']}: log {c['log']}, by {c['domain'] or ''}\\{c['user'] or 'not readable'}" for c in gone], ["log-cleared"],
            "clearing can be normal maintenance.", event_time=gone[0]["time"]))
    if log.missing:
        out.append(_found(f"Record numbers missing inside the log: {_n(len(log.missing), 'gap', 'gaps')}", "low", "medium", [
            str(a) if a == b else f"{a} to {b}" for a, b in log.missing], ["log-gap"], "a filtered export leaves out numbers as well."))
    back, before = [], None
    for e in log.events:
        if e.time and before and e.time < before.time and _seconds(before.time) - _seconds(e.time) >= meaning.CLOCK_SECONDS:
            back.append(f"record {e.record} ({e.time}) stands after record {before.record} ({before.time})")
        before = e if e.time else before
    if back:
        out.append(_found(f"Times in the log go back: {_n(len(back), 'place', 'places')}", "low", "medium", back, ["log-time-backwards"],
                          "a clock that a time server put right, or a virtual machine that was set back."))
    clock = next((g for g in meaning.explain(log) if g["id"] == "clock_changed"), None)
    if clock:
        out.append(_found(f"The clock was changed by a minute or more: {_n(clock['count'], 'time', 'times')}", "low", "high", clock["lines"],
                          ["clock-changed"], "time servers, virtual machines and a flat battery."))
    return out


def _seconds(text):
    from datetime import datetime
    return datetime.fromisoformat(text).timestamp()


def system_checks(root) -> list:
    s = traces.system(root)
    lines = []
    if s["settings"]["prefetch"] == 0:
        lines.append("Prefetch is switched off (EnablePrefetcher is 0): Windows keeps no list of started programs")
    if s["settings"]["event_log_service"] == "disabled":
        lines.append("the event log service is disabled: no events are written")
    if s["settings"]["sysmain_service"] == "disabled":
        lines.append("the SysMain service is disabled: no new Prefetch files are written")
    if s["settings"]["clear_page_file"] == 1:
        lines.append("the page file is emptied at every shutdown (ClearPageFileAtShutdown is 1)")
    out = [_found(f"Settings that keep fewer traces: {_n(len(lines), 'setting', 'settings')}", "low", "high", lines, ["fewer-traces"],
                  "servers, security guidelines and tuning programs change these settings too.")] if lines else []
    return out + tools([(r["program"], r["time"], f"background activity record, user {r['sid']}") for r in s["background_runs"]])


def user_checks(root) -> list:
    return tools([(p["program"], p["last"], f"{p['runs']} starts (UserAssist)") for p in traces.user(root)["programs"]])


def prefetch_checks(card) -> list:
    return tools([(card.name, card.last_run, f"{card.run_count} starts (Prefetch)")])


def _head_kind(head):
    return next(((name, ends.split()) for name, magic, ends in MAGIC if head.startswith(magic)), None)


def image_checks(reader) -> tuple:
    """(findings, notes, facts) for a disk or volume image."""
    volumes, notes = places.map_image(reader)
    out, dates, streams, wrong = [], [], [], []
    looked = 0
    for v in volumes:
        notes += [f"{v.where}: {p}" for p in v.problems]
        dates += [f"{v.where}: {t.get('path') or ', '.join(t['names']) or 'record ' + str(t['number'])}: {'; '.join(t['notes'])}" for t in v.time_notes]
        for f in v.files:
            name = re.split(r"/", f.path)[-1]
            if ":" in name and v.kind == "NTFS":
                file, stream = name.split(":", 1)
                if not file.startswith("$") and not stream.lower().startswith(QUIET_STREAMS):
                    streams.append(f"{v.where}: {f.path}, {f.size:,} bytes" + (" (deleted)" if f.deleted else ""))
                continue
            ending = name.rsplit(".", 1)[-1].lower() if "." in name else ""
            if f.deleted or not f.size or ending not in KNOWN:
                continue
            try:
                kind = _head_kind(f.read(reader, 0, 16))
            except Damaged:
                continue
            looked += 1
            if kind and ending not in kind[1]:
                wrong.append(f"{v.where}: {f.path} begins like a {kind[0]}")
    if dates:
        out.append(_found(f"NTFS dates that disagree: {_n(len(dates), 'record', 'records')}", "low", "low", dates, ["changed-dates", "timestamps"],
                          "copying, unpacking and installing files give such dates very often; so this is only a place to look."))
    if streams:
        out.append(_found(f"Files with a second, normally hidden content (alternate data stream): {len(streams):,}", "low", "high", streams, ["hidden-data"],
                          "some programs keep notes in such streams."))
    if wrong:
        out.append(_found(f"Files whose content does not fit their name: {len(wrong):,}", "low", "medium", wrong, ["hidden-data", "name-mismatch"],
                          "programs save files under wrong names too, for example pictures from the web."))
    used = _outside(reader, volumes)
    if used:
        out.append(_found(f"Data outside the partitions that were read: {_n(len(used), 'area', 'areas')}", "info", "medium", used, ["hidden-data"],
                          "boot programs, old partitions and tables of the disk stand there."))
    return out, notes, {"volumes": [f"{v.kind} in {v.where}" for v in volumes], "files_compared": looked}


def _outside(reader, volumes) -> list:
    """Areas between and after the volumes that hold anything but zeros, without the first sector and the GPT areas."""
    out, at, budget = [], 0, GAP_BYTES
    for start, end in sorted((v.base, v.end) for v in volumes) + [(reader.size, reader.size)]:
        first = max(at, 34 * 512 if _gpt(reader) else 512) if at == 0 else at
        stop = min(start, reader.size - 33 * 512) if start == reader.size and _gpt(reader) else start
        count, where, pos = 0, None, first
        while pos < stop and budget > 0:
            n = min(1 << 20, stop - pos, budget)
            try:
                data = reader.read(pos, n)
            except Damaged:
                data = b""
            if data.strip(b"\0"):
                where = pos + len(data) - len(data.lstrip(b"\0")) if where is None else where
                count += len(data) - data.count(0)
            pos, budget = pos + n, budget - n
        if count:
            out.append(f"bytes {first:,} to {stop - 1:,}: {count:,} bytes are not zero, the first at byte {where:,}")
        at = max(at, end)
    return out if volumes else []


def _gpt(reader):
    try:
        return reader.read(512, 8) == b"EFI PART"
    except Damaged:
        return False
