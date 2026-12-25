"""The times in one work file of the windows_activity add-on, as rows for the timeline (timeline.py). Reads no evidence.

Each row says what kind of time it is ("last run", "first noted", "folder entry last changed"), because these are very
different things: some are the moment of an act, some only the last change of a list, and some are dates of the target file.
"""
from __future__ import annotations

import re

LOCAL = "local, no zone stored"
ESTIMATES = ("\"last opened\" of shellbags, RecentDocs, the Run box and typed paths is an estimate: the last change of the list, given to its first entry",
             "\"first noted\" (AmCache) and \"last changed\" are the times when a registry entry was last written, which can have other reasons",
             "dates of target files (shortcuts, jump lists, ShimCache, shellbags) are what Windows noted then; they do not show when somebody used the file",
             "services and drivers inside the Windows folder, link dates of programs and installation dates without a time zone are left out; of event logs only the events with a known meaning are used")


def rows(report: dict):
    def row(text, event, item, source, zone="UTC"):
        if text and item:
            out.append({"text": text, "zone": zone, "event": event, "item": str(item), "source": source})

    def target(link, source):
        for field in ("created", "modified", "accessed"):
            row(link.get(field), f"target {field}", link.get("target"), source)

    out = []
    part = lambda name: report.get(name) or {}
    card = part("prefetch")
    for t in card.get("times") or []:
        row(t, "program run", card.get("program") or card.get("name"), "Prefetch")
    for v in card.get("volumes") or []:
        row(v.get("created"), "volume created", f"volume {v.get('serial')}", "Prefetch")
    target(part("shortcut"), "shortcut")
    for e in part("jump_list").get("entries") or []:
        row(e.get("time"), "last opened", e.get("path"), "jump list")
        target(e.get("link") or {}, "jump list")
    row(part("recycle_bin").get("deleted"), "put into Recycle Bin", part("recycle_bin").get("path"), "Recycle Bin")

    log = part("event_log")
    for c in log.get("cleared") or []:
        row(c.get("time"), "log cleared", c.get("log"), "event log")
    for g in report.get("event_meanings") or []:
        for line in g.get("lines") or []:
            if m := re.match(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)? UTC), (.+)", line, re.S):
                row(m[1], g.get("title"), m[2], "event log")
    for d in part("usb").get("devices") or []:
        for field in ("first_installed", "installed", "last_connected", "last_removed"):
            row(d.get(field), field.replace("_", " "), f"{d.get('name')}, {d.get('serial')}", "USB history")

    for f in part("amcache").get("files") or []:
        row(f.get("noted"), "first noted", f.get("path"), "AmCache")
    for p in part("amcache").get("programs") or []:
        row(p.get("noted"), "installed program noted", p.get("name"), "AmCache")
    for f in part("shellbags").get("folders") or []:
        row(f.get("last_opened"), "folder last opened (estimate)", f.get("path"), "shellbags")
        row(f.get("key_written"), "folder entry last changed", f.get("path"), "shellbags")
        for field in ("created", "modified", "accessed"):
            row(f.get(field), f"folder {field}", f.get("path"), "shellbags")

    reg = part("registry")
    shim = reg.get("shimcache") or {}
    for e in shim.get("entries") or []:
        row(e.get("file_modified"), "file last modified", e.get("path"), "ShimCache")
    row(shim.get("key_written"), "ShimCache saved", "ShimCache", "ShimCache")
    for r in reg.get("background_runs") or []:
        row(r.get("time"), "last run", r.get("program"), "background activity")
    row(reg.get("last_shutdown"), "last shutdown", reg.get("computer") or "this computer", "Windows settings")
    for s in reg.get("services") or []:
        if s.get("outside_windows"):
            row(s.get("key_written"), "service entry last changed", s.get("name"), "services")
    row(reg.get("installed_at"), "Windows installed or updated", reg.get("windows") or "Windows", "Windows settings")
    for n in reg.get("networks") or []:
        for field, event in (("first", "network first connected"), ("last", "network last connected")):
            row((n.get(field) or "").removesuffix(" (local time)"), event, n.get("name"), "network list", LOCAL)
    for a in reg.get("autostart") or []:
        row(a.get("key_written"), "autostart list last changed", a.get("command"), "autostart")
    for p in reg.get("installed") or []:
        row(p.get("key_written"), "program entry last changed", p.get("name"), "installed programs")
    started = "installed_at" not in reg                                        # "programs" of SOFTWARE are installed ones, of NTUSER.DAT started ones
    for p in reg.get("programs") or []:
        if started:
            row(p.get("last"), "last run", p.get("program"), "UserAssist")
        else:
            row(p.get("key_written"), "program entry last changed", p.get("name"), "installed programs")
    if reg.get("recent_files"):
        row(reg.get("recent_files_changed"), "last opened", reg["recent_files"][0], "RecentDocs")
    for t in reg.get("recent_by_type") or []:
        row(t.get("opened"), "last opened", t.get("newest"), "RecentDocs")
    for field, source in (("run_box", "RunMRU"), ("typed_paths", "TypedPaths")):
        if reg.get(field):
            row(reg.get(field + "_changed"), "typed (newest entry)", reg[field][0], source)
    for m in reg.get("mounted") or []:
        row(m.get("key_written"), "volume or share entry last changed", m.get("name"), "volumes and shares")
    return out
