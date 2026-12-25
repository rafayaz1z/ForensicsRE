"""Windows Activity add-on 0.9.1: registry files (SYSTEM, SOFTWARE, NTUSER.DAT, UsrClass.dat, Amcache.hve), event logs, Prefetch files, shortcuts, jump lists, Recycle Bin records.

One evidence item is one file: a registry file (a copy of C:\\Windows\\System32\\config\\SYSTEM, or the output of
"reg save HKLM\\SYSTEM"), an event log (.evtx), a Prefetch file (.pf), a shortcut (.lnk) or a jump list. It is read once, read-only, after its fingerprint was checked.
One finding per USB storage device, one per "log was cleared" event, one overview per event log, one per Prefetch file and one per shortcut.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

from forensicsre import TOOL_NAME, __version__
from forensicsre.core import packs
from forensicsre.core.custody import utc_now
from forensicsre.core.hashing import hash_file
from forensicsre.engines.windows import amcache, evtx, hivelog, jumplist, lnk, meaning, prefetch, recycle, regf, report, shellbags, shimcache, traces, usb
from forensicsre.engines.document.ole import MAGIC as OLE_MAGIC

ADDON_ID = "windows_activity"
MAX_FILE = 256 * 1024 * 1024
NOT_CHECKED = [
    "whether any file was copied to or from the device: the registry does not record that",
    "who used the device: this hive does not name a person",
    "whether the computer's clock was right; all dates come from that clock",
    "deleted registry keys, older copies of the hive and the setupapi log",
    "devices that Windows lists elsewhere: phones (MTP) and fast USB drives listed under SCSI",
]
LOG_NOT_CHECKED = [
    "who sat at the computer: the log names an account, not a person",
    "why a log was cleared",
    "what the log held before it was cleared; older copies and unused space in the file were not searched",
    "whether the computer's clock was right; all times come from that clock",
    "the meaning of the other events; the message texts Windows shows are not stored in the log",
]
RUN_NOT_CHECKED = [
    "who started the program: a Prefetch file does not name a person",
    "what was done in the program, and whether a listed file was read, changed or only looked up",
    "runs that Windows did not record: the file is written some seconds after a start, and recording can be switched off",
    "whether the program file is the one of that name; it was not examined here",
    "whether the computer's clock was right; all times come from that clock",
]
LINK_NOT_CHECKED = [
    "when the shortcut was made or used: that is in the file dates of the shortcut, not inside it",
    "who made it, and whether the target was opened; shortcuts in the folder Recent are normally made when a file is opened",
    "whether the target still exists or was changed since",
    "whether the computer's clock was right; the dates are those of the target when the shortcut was last written",
]
TRACE_NOT_CHECKED = [
    "who sat at the computer: a user account or its number is named, not a person",
    "deleted registry keys and older copies of the file",
    "whether the named programs and files still exist, and what is in them",
    "whether the computer's clock was right; all times come from that clock",
]
HAND_BUILT = "this reader was checked only with files built by hand from the published layout, not yet with a file of a real computer"
HAND_BUILT_USER = "programs that start by themselves, installed programs, volumes and shares: this part was checked only with files built by hand"
MAX_SHOWN_FILES = 20
SHOWN_ROWS = 30
MAX_SAVED_EVENTS = 5000


def _when(text: str | None) -> str:
    return text.replace("T", " ").replace("+00:00", " UTC") if text else "not stored"


def _device_finding(d: dict) -> dict:
    last = f"last connected {_when(d['last_connected'])}" if d["last_connected"] else "connection time not stored"
    serial = (f"Serial number: {d['serial']} (from the device)" if d["serial_from_device"] else
              f"Identifier: {d['serial']} (made by Windows: the device gave no serial number)")
    detail = [f"Vendor: {d['vendor'] or 'not given'}; product: {d['product'] or 'not given'}; revision: {d['revision'] or 'not given'}",
              serial, f"USB vendor and product number: {d['usb_id'] or 'not found'}",
              f"Stored in MountedDevices: {', '.join('drive letter ' + x for x in d['drive_letters']) or 'no drive letter (letters are reused)'}",
              f"First installed: {_when(d['first_installed'])}", f"Installed: {_when(d['installed'])}",
              f"Last connected: {_when(d['last_connected'])}", f"Last removed: {_when(d['last_removed'])}",
              f"Registry key last written: {_when(d['key_written'])} (can change for other reasons, for example an update)",
              f"Registry key: {d['key']}"]
    return {"title": f"USB storage device was connected: {d['name']}, {'serial' if d['serial_from_device'] else 'identifier'} "
                     f"{d['serial']}, {last}",
            "severity": "low", "confidence": "high" if d["last_connected"] else "medium", "event_time": d["last_connected"],
            "detail": "\n".join(detail), "tags": ["usb-storage", "registry"]}


def _run_finding(p) -> dict:
    count = f"{p.run_count} run{'' if p.run_count == 1 else 's'}"
    detail = [f"Program: {p.program or p.name + ' (its path is not in the list of files)'}",
              f"Run count: {p.run_count}; path hash in the file: {p.hash}; Prefetch version: {p.version}",
              "Stored run times (Windows keeps up to 8): " + (", ".join(map(_when, p.times)) or "none")]
    detail += [f"Volume: serial {v['serial']}, created {_when(v['created'])}, {v['device']}" for v in p.volumes]
    shown = p.interesting[:MAX_SHOWN_FILES]
    if shown:
        detail.append("Files in user folders or on another volume that were touched at a start (without AppData and Windows' own desktop.ini files):")
        detail += [f"  {f}" for f in shown]
        if len(p.interesting) > len(shown):
            detail.append(f"  and {len(p.interesting) - len(shown)} more (work file)")
    detail.append(f"{len(p.files)} file names in all (work file). The list does not say at which start a file was touched.")
    return {"title": f"Windows recorded runs of a program: {p.name}, {count}, last {_when(p.last_run)}", "severity": "info",
            "confidence": "high" if p.last_run and not p.notes else "medium", "event_time": p.last_run,
            "detail": "\n".join(detail), "tags": ["prefetch", "program-run"]}


def _link_finding(s) -> dict:
    removable = s.drive_type == "removable"
    drive = f"{s.drive_type} drive{' ' + s.label if s.label else ''}, volume serial {s.serial}" if s.drive_type else ""
    if not s.target:
        title = "Shortcut read: no file or folder path is stored in it"
    elif s.drive_type or s.share:
        title = f"Shortcut points to a {'folder' if s.folder else 'file'}: {s.target}" + (f", {drive}" if drive else ", on a network share")
    elif s.target[1:3] == ":\\" or s.target.startswith("\\\\"):
        title = f"Shortcut points to a {'folder' if s.folder else 'file'}: {s.target}, path put together from its shell items"
    else:
        title = f"Shortcut points to an address: {s.target}"
    detail = [f"Target: {s.target or 'not stored as a path'}"]
    if s.drive_type:
        detail.append(f"Drive: {s.drive_type}; label: {s.label or 'none'}; volume serial: {s.serial}")
    if s.share:
        detail.append(f"Network share: {s.share}")
    if s.created or s.modified or s.accessed:
        detail += [f"Target size: {s.size} bytes" + (" (a folder)" if s.folder else ""),
                   f"Target created: {_when(s.created)}; modified: {_when(s.modified)}; accessed: {_when(s.accessed)}"]
    detail += [f"{name}: {value}" for name, value in (
        ("Relative path", s.relative), ("Working folder", s.working_dir), ("Arguments", s.arguments),
        ("Description", s.description), ("Made on computer", s.machine)) if value]
    return {"title": title, "severity": "low" if removable else "info", "confidence": "medium" if s.notes else "high",
            "detail": "\n".join(detail), "tags": ["shortcut"] + (["removable-drive"] if removable else [])}


def _list(rows, line) -> list:
    return [f"  {line(r)}" for r in rows[:SHOWN_ROWS]] + ([f"  and {len(rows) - SHOWN_ROWS:,} more (work file)"] if len(rows) > SHOWN_ROWS else [])


def _plural(n, one, many):
    return f"{n:,} {one if n == 1 else many}"


def _run_keys(rows):
    return {"title": f"Programs that start by themselves: {_plural(len(rows), 'entry', 'entries')}", "severity": "info", "confidence": "high",
            "tags": ["registry", "autostart"], "detail": "\n".join(_list(rows, lambda r: f"{r['name']}: {r['command']} ({r['where']}, key last written "
                                                                                    f"{_when(r['key_written'])})")
                                                                 + ["Only the Run keys were read; services and scheduled tasks start programs too."])}


def _system_findings(s) -> list:
    runs, odd = s["background_runs"], [r for r in s["services"] if r["outside_windows"]]
    bias = s["minutes_behind_utc"]
    out = []
    if any((s["computer"], s["time_zone"], s["last_shutdown"], s["services"])):
        out.append({"title": f"Windows settings: computer {s['computer'] or 'not named'}, last shutdown {_when(s['last_shutdown'])}", "severity": "info",
                    "confidence": "high", "tags": ["registry", "system"], "detail": "\n".join([
                        f"Time zone: {s['time_zone'] or 'not stored'}" + (f" (local time is UTC {-bias / 60:+g} hours)" if bias is not None else ""),
                        f"Last shutdown that Windows noted: {_when(s['last_shutdown'])}",
                        f"Services and drivers: {len(s['services']):,}; with a program outside the Windows folder: {len(odd):,}"]
                        + _list(odd, lambda r: f"{r['name']} ({r['kind']}, start {r['start']}): {r['program']}, key last written {_when(r['key_written'])}")
                        + ["Many ordinary programs install such services."])})
    if runs:
        out.append({"title": f"Programs with a recorded last run (background activity): {_plural(len(runs), 'run recorded', 'runs recorded')}",
                    "severity": "info", "confidence": "medium", "event_time": runs[0]["time"], "tags": ["registry", "program-run"],
                    "detail": "\n".join(_list(runs, lambda r: f"{_when(r['time'])}: {r['program']} (user {r['sid']})")
                                         + ["Windows keeps only the newest run of each program and account here, and for about a week."])})
    return out


def _software_findings(s) -> list:
    out = [{"title": f"Installed Windows: {s['windows'] or 'not named'}, build {s['build'] or 'not given'}, installed {_when(s['installed_at'])}",
            "severity": "info", "confidence": "high", "tags": ["registry", "system"], "detail": "\n".join(
                ["Windows writes the installation date again at a big update.", f"User folders: {len(s['users'])}"]
                + _list(s["users"], lambda u: f"{u['folder']} ({u['sid']})") + [f"Installed programs in the list of Windows: {len(s['programs']):,}"]
                + _list(sorted(s["programs"], key=lambda p: p["key_written"] or "", reverse=True), lambda p: f"{p['name']} {p['version'] or ''}, installed "
                        f"{p['installed'] or 'date not stored'}, key last written {_when(p['key_written'])}"))}]
    if s["networks"]:
        out.append({"title": f"Networks this computer was connected to: {len(s['networks'])}", "severity": "info", "confidence": "high",
                    "tags": ["registry", "network-history"], "detail": "\n".join(_list(s["networks"], lambda n: f"{n['name']}: first {n['first']}, last {n['last']}"))})
    return out + ([_run_keys(s["autostart"])] if s["autostart"] else [])


def _focus(seconds) -> str:
    return f", in front for {seconds // 60} min {seconds % 60} s" if seconds else ""


def _with_logs(path: Path, data: bytes, case) -> tuple:
    """(the registry file with the changes of its log files, report). Read only: the changes are put into a copy in memory."""
    if not hivelog.dirty(data):
        return data, None
    known = {str(Path(e["path"])).lower(): e["sha256"] for e in case.evidence.all()}
    names = {(path.name + end).lower() for end in (".LOG1", ".LOG2", ".LOG")}
    logs, seen, notes = [], {}, []
    for p in sorted(path.parent.iterdir()):
        if p.name.lower() in names and p.is_file() and p.stat().st_size:
            if p.stat().st_size > MAX_FILE:
                notes.append(f"{p.name} is too large and was not read")
                continue
            raw = p.read_bytes()
            seen[p.name] = hashlib.sha256(raw).hexdigest()
            if known.get(str(p).lower(), seen[p.name]) != seen[p.name]:
                notes.append(f"{p.name} has changed since it was registered as evidence and was not used")
            else:
                logs.append((p.name, raw))
    if not seen and not notes:
        return data, None
    data, result = hivelog.apply(data, logs)
    result["notes"] = notes + result["notes"]
    case.custody.record("registry_logs_read", {"evidence_file": path.name, "files": seen, "applied": result["applied"], "change_sets": result["entries"],
                                               "note": "read only; changes were put into a copy in memory"})
    if result["applied"]:
        result["notes"].append(f"{_plural(result['entries'], 'change set', 'change sets')} from {' and '.join(result['files'])} {'was' if result['entries'] == 1 else 'were'} "
                               "put into a copy in memory; the evidence file is unchanged. The log files lay next to it; their fingerprints are in the custody log")
    else:
        result["notes"].append(f"log files were found ({', '.join(seen)}), but none has changes that fit this registry file")
    return data, result


def _user_findings(u) -> list:
    out = []
    if u["programs"]:
        out.append({"title": f"Programs started from the desktop by this user: {len(u['programs'])}", "severity": "info", "confidence": "medium",
                    "event_time": u["programs"][0]["last"], "tags": ["registry", "program-run"], "detail": "\n".join(_list(
                        u["programs"], lambda p: f"{p['program']}: {p['runs']} starts, last {_when(p['last'])}" + _focus(p.get("focus_seconds")))
                        + ["Windows counts starts from the desktop, the start menu and the task bar here (UserAssist), not from a command line."])})
    if u["recent_files"]:
        out.append({"title": f"Files opened by this user, newest first: {len(u['recent_files'])}", "severity": "info", "confidence": "medium",
                    "event_time": u["recent_files_changed"], "tags": ["registry", "recent-files"], "detail": "\n".join(
                        _list(u["recent_files"], str) + [f"The list was last changed {_when(u['recent_files_changed'])}; single times and folders are not stored."]
                        + (["Newest name of each kind, with the last change of that list:"] + _list(
                            u["recent_by_type"], lambda t: f"{t['type']}: {t['newest']}, opened {_when(t['opened'])} ({_plural(t['names'], 'name', 'names')} in the list)") if u["recent_by_type"] else []))})
    typed = [f"Run box: {x}" for x in u["run_box"]] + [f"address line of a folder window: {x}" for x in u["typed_paths"]]
    if typed:
        out.append({"title": f"Commands and paths typed by this user: {len(typed)}", "severity": "info", "confidence": "medium",
                    "event_time": max((t for t in (u["run_box_changed"], u["typed_paths_changed"]) if t), default=None), "tags": ["registry", "typed"], "detail": "\n".join(
                        _list(typed, str) + [f"Run box list last changed {_when(u['run_box_changed'])}; address line list last changed {_when(u['typed_paths_changed'])}. "
                                             "These are normally the times of the newest entry of each list; the others have none."])})
    if u["mounted"]:
        out.append({"title": f"Volumes and network shares this user was connected to: {len(u['mounted'])}", "severity": "info", "confidence": "medium",
                    "tags": ["registry", "mounted"], "detail": "\n".join(_list(u["mounted"], lambda m: f"{m['name']}, key last written {_when(m['key_written'])}")
                                                                         + ["A volume id in { } can be compared with MountedDevices in the SYSTEM file."])})
    if u["installed"]:
        out.append({"title": f"Programs installed for this user only: {len(u['installed'])}", "severity": "info", "confidence": "high",
                    "tags": ["registry", "installed"], "detail": "\n".join(_list(u["installed"], lambda p: f"{p['name']} {p['version'] or ''}, key last "
                                                                                 f"written {_when(p['key_written'])}"))})
    if u["autostart"]:
        out.append(_run_keys(u["autostart"]))
    return out or [{"title": "User registry file read: none of the lists this tool knows is in it", "severity": "info", "confidence": "medium", "tags": ["registry"],
                    "detail": "Looked for: started programs, recent files, typed commands and paths, volumes and shares, programs that start by themselves."}]


def _recycle_finding(r) -> dict:
    return {"title": f"File put into the Recycle Bin: {r['path']}, {_when(r['deleted'])}", "severity": "info", "confidence": "high", "event_time": r["deleted"],
            "tags": ["recycle-bin"], "detail": f"Original place: {r['path']}\nSize: {r['size']:,} bytes\nDeleted: {_when(r['deleted'])}\n"
            "The content is in the file of the same name that begins with $R instead of $I, as long as the bin was not emptied."}


def _meaning_findings(groups) -> list:
    return [{"title": f"{g['title']}: {g['count']:,}", "severity": g["severity"], "confidence": "high", "event_time": g["times"][-1] if g["times"] else None,
             "tags": ["event-log", "event-" + g["id"].replace("_", "-")], "detail": "\n".join(_list(g["lines"], str) + [g["note"]])} for g in groups]


def _log_findings(log, gone: list) -> tuple:
    """(findings, summary lines) for one event log."""
    found, count = [], f"{len(log.events)} event{'' if len(log.events) == 1 else 's'}"
    for c in gone:
        account = "\\".join(x for x in (c["domain"], c["user"]) if x) or "not readable"
        found.append({"title": f"Windows event log was cleared: {c['log']}, by account {account}, {_when(c['time'])}",
                      "severity": "medium", "confidence": "high", "event_time": c["time"], "tags": ["log-cleared", "event-log"],
                      "detail": "\n".join([
                          f"Event {c['event_id']}, record {c['record']}, provider Microsoft-Windows-Eventlog, computer {c['computer'] or 'not given'}",
                          f"Cleared log: {c['log']}", f"Account: {account}; SID: {c['sid'] or 'not in this event'}",
                          f"Saved to a file before clearing: {c['backup'] or 'no path given'}",
                          "Windows writes this event itself when a log is cleared. Clearing can be normal maintenance."])})
    channels = ", ".join(sorted({e.channel for e in log.events if e.channel})) or "not given"
    computers = ", ".join(sorted({e.computer for e in log.events if e.computer})) or "not given"
    times = sorted(e.time for e in log.events if e.time)
    detail = [f"Log: {channels}; computer: {computers}"]
    if times:
        detail.append(f"First event: {_when(times[0])}; last event: {_when(times[-1])}")
    top = Counter((e.provider or "not readable", e.event_id) for e in log.events).most_common(10)
    if top:
        detail.append("Most frequent: " + "; ".join(f"{p} {i if i is not None else '?'} ({n})" for (p, i), n in top))
    first = min((e.record for e in log.events if e.event_id is not None), default=0)
    if first > 1:
        detail.append(f"The first event has number {first}, so {first - 1} earlier event{'' if first == 2 else 's are'}"
                      f"{' is' if first == 2 else ''} not in this file (cleared, overwritten or left out by an export)")
    if log.missing:
        gaps = ", ".join(str(a) if a == b else f"{a} to {b}" for a, b in log.missing[:20])
        detail.append(f"Record numbers missing inside the log: {gaps}{' and more' if len(log.missing) > 20 else ''} "
                      "(this can have technical reasons, for example a filtered export)")
    if gone:
        detail.append(f"Events that say a log was cleared: {len(gone)} (own findings)")
    else:
        detail.append("No event in this file says that a log was cleared. This does not mean that no log was cleared: 1102 is "
                      "written to the Security log, 104 to the System log, and old events are overwritten.")
    found.append({"title": f"Windows event log read: {channels}, {count}", "severity": "info", "confidence": "high",
                  "detail": "\n".join(detail), "tags": ["event-log"]})
    lines = [f"Event log {channels}: {count}" + (f", {_when(times[0])} to {_when(times[-1])}" if times else "")]
    lines += [f"  {f['title']}" for f in found[:-1]]
    if not gone:
        lines.append("  No event says that a log was cleared (this does not mean that none was).")
    return found, lines


def run(case, evidence_id: str, root=None, manifest: dict | None = None, chosen_by: str = "examiner",
        all_traces: bool = False) -> dict:
    """all_traces: also the findings of version 0.4.0 for SYSTEM hives and event logs. Without it they keep the findings (and finding
    numbers) of 0.3.0; the work file holds the facts in both cases."""
    root = Path(root or case.root)
    addon = {"id": ADDON_ID, "version": (manifest or {}).get("version", "unknown")}
    item = next((e for e in case.evidence.all() if e["id"] == evidence_id), None)
    if item is None:
        raise FileNotFoundError(f"evidence {evidence_id} is not registered in case {case.case_id}")
    path = Path(item["path"])
    with open(path, "rb") as handle:
        data = handle.read(MAX_FILE + 1)
    too_large = len(data) > MAX_FILE
    sha256 = hash_file(path)["sha256"] if too_large else hashlib.sha256(data).hexdigest()
    if sha256 != item["sha256"]:
        case.custody.record("analysis_refused", {
            "evidence_id": evidence_id, "addon": addon, "reason": "fingerprint changed since registration",
            "sha256_registered": item["sha256"], "sha256_now": sha256})
        raise ValueError(f"evidence {evidence_id} has changed since it was registered. Analysis refused.")
    case.custody.record("analysis_started", {
        "evidence_id": evidence_id, "addon": addon, "sha256_verified": sha256, "mode": "static, read-only",
        "addon_chosen_by": chosen_by})

    created, result, log, gone, problem, notes = [], None, None, [], None, []
    card = link = binned = facts = jumps = listed = bags = logs = None
    groups, more = [], []

    def add(**kw):
        created.append(case.findings.add(source=ADDON_ID, evidence_id=evidence_id, location=str(path), **kw).id)

    try:
        if too_large:
            raise regf.NotReadable(f"the file is larger than {MAX_FILE // (1024 * 1024)} MiB")
        if data[:8] == b"ElfFile\0":
            log = evtx.read(data)
            notes, gone, groups = log.notes, evtx.cleared(log), meaning.explain(log)
        elif data[:3] == b"MAM" or data[4:8] == b"SCCA":
            card = prefetch.read(data)
            notes = card.notes
        elif data[:4] == lnk.MAGIC[:4]:
            link = lnk.read(data)
            notes = link.notes
        elif data[:8] == OLE_MAGIC or jumplist.looks_like(data):
            jumps = jumplist.read(data, path.name)
            notes, more = jumps["notes"], report.jump_list(jumps)
        elif recycle.looks_like(data):
            binned = recycle.read(data)
            notes = [HAND_BUILT]
        else:
            data, logs = _with_logs(path, data, case)
            hive = regf.Hive(data)
            notes = hive.notes
            notes += logs["notes"] if logs else []
            which = traces.kind(hive.root)
            if which is None and amcache.looks_like(hive.root):
                listed = amcache.read(hive.root)
                more = report.amcache(listed)
                notes += listed["notes"]
            elif which is None and hive.root.subkey("Local Settings"):
                bags = shellbags.read(hive.root) or {"folders": [], "notes": [], "present": False}
                more = report.shellbags(bags) if bags.get("present", True) else report.no_shellbags()
                notes += bags["notes"]
            elif which in ("SOFTWARE", "NTUSER"):
                facts = traces.software(hive.root) if which == "SOFTWARE" else traces.user(hive.root)
                more = _software_findings(facts) if which == "SOFTWARE" else _user_findings(facts)
                notes += [HAND_BUILT] if which == "SOFTWARE" else [HAND_BUILT_USER] if facts["autostart"] or facts["installed"] or facts["mounted"] else []
                if which == "NTUSER" and (bags := shellbags.read(hive.root)):
                    more = [f for f in more if f["tags"] != ["registry"]] + report.shellbags(bags)
                    notes += bags["notes"]
            else:
                result = usb.history(hive)
                facts = traces.system(hive.root)
                facts["shimcache"] = shim = shimcache.from_system(hive.root)
                more = _system_findings(facts) + (report.shimcache(shim) if shim else [])
                notes += shim["notes"] if shim else []
    except regf.NotReadable as exc:
        problem = str(exc)

    if log is not None:
        found, lines = _log_findings(log, gone)
        for f in found:
            add(**f, not_checked=LOG_NOT_CHECKED + notes)
        for f in _meaning_findings(groups) if all_traces else []:
            add(**f, not_checked=LOG_NOT_CHECKED + notes)
            lines.append(f"  {f['title']}")
        if groups and not all_traces:
            lines.append("More in this log: " + ", ".join(f"{g['title'][:1].lower()}{g['title'][1:]} ({g['count']})" for g in groups) + "; --all-traces makes findings of them")
    elif card is not None:
        f = _run_finding(card)
        add(**f, not_checked=RUN_NOT_CHECKED + notes)
        lines = [f["title"]] + [f"  touched at a start: {x}" for x in card.interesting[:5]]
        lines += [f"  volume serial {v['serial']}" for v in card.volumes]
        lines.append("A Prefetch file does not say who started the program or what was done in it.")
    elif link is not None:
        f = _link_finding(link)
        add(**f, not_checked=LINK_NOT_CHECKED + notes)
        lines = [f["title"]]
        if link.modified:
            lines.append(f"  target modified {_when(link.modified)}, {link.size} bytes")
        lines.append("The shortcut itself does not say when or by whom it was used.")
    elif binned is not None:
        f = _recycle_finding(binned)
        add(**f, not_checked=["who deleted the file: the folder of the bin is named after an account number (SID)", "the content ($R file)"] + notes)
        lines = [f["title"]]
    elif jumps is not None or listed is not None or bags is not None or facts is not None and result is None:
        lines = []
        for f in more:
            add(**{**f, "not_checked": f.get("not_checked", TRACE_NOT_CHECKED) + notes})
            lines.append(f["title"])
    elif result is None:
        add(title="Windows file not analyzed", severity="info", confidence="high", tags=["not-analyzed"],
            detail=f"Reason: {problem}.\nThis add-on reads SYSTEM, SOFTWARE, NTUSER.DAT, UsrClass.dat and Amcache.hve registry files, event logs (.evtx), Prefetch files (.pf), shortcuts (.lnk), jump lists and Recycle Bin records ($I). Nothing was guessed.",
            not_checked=["the content of this file"] + notes)
        lines = [f"Not analyzed. Reason: {problem}."]
    else:
        devices = sorted(result["devices"], key=lambda d: d["last_connected"] or "", reverse=True)
        count = f"{len(devices)} device{'' if len(devices) == 1 else 's'}"
        lines = [f"USB storage history: {count} in {result['control_set']}"
                 + (f" of computer {result['computer_name']}" if result["computer_name"] else "")]
        for d in devices:
            f = _device_finding(d)
            add(**f, not_checked=NOT_CHECKED + notes)
            lines.append(f"  {f['title']}" + (f", {', '.join('drive letter ' + x for x in d['drive_letters'])}" if d["drive_letters"] else ""))
        if not devices:
            add(title="No USB storage devices are listed in this SYSTEM registry file", severity="info", confidence="medium",
                detail=f"{result['control_set']}\\Enum\\USBSTOR " + ("is empty." if result["usbstor_present"] else "does not exist.")
                       + "\nThis does not mean that none was connected: the list can be removed, and some devices are listed elsewhere.",
                not_checked=NOT_CHECKED + notes, tags=["registry"])
        for f in more if all_traces else []:
            add(**{**f, "not_checked": f.get("not_checked", TRACE_NOT_CHECKED) + notes})
            lines.append(f["title"])
        if more and not all_traces:
            lines.append(f"More in this file: services, settings, {len(facts['background_runs'])} recorded program runs, "
                         f"{len(shim['entries']) if shim else 0} ShimCache entries; --all-traces makes findings of them")
        lines.append("Connected does not mean that files were copied; the registry does not record that.")
    lines += [f"Note: {n}" for n in notes]

    work = case.dir / "work"
    work.mkdir(exist_ok=True)
    run_no = len(list(work.glob(f"{evidence_id}-{ADDON_ID}-[0-9][0-9][0-9].json"))) + 1
    report_path = work / f"{evidence_id}-{ADDON_ID}-{run_no:03d}.json"
    raw = json.dumps({"tool": {"name": TOOL_NAME, "version": __version__}, "addon": addon, "packs": packs.snapshot(root),
                      "analyzed_at": utc_now(), "evidence": item, "problem": problem, "notes": notes, "usb": result,
                      "registry": facts, "registry_logs": logs, "jump_list": jumps, "amcache": listed, "shellbags": bags, "recycle_bin": binned, "event_meanings": groups,
                      "prefetch": card and card.as_dict(), "shortcut": link and link.as_dict(),
                      "event_log": log and {"events_read": len(log.events), "events_saved": min(len(log.events), MAX_SAVED_EVENTS),
                                            "unreadable": log.unreadable, "missing_records": log.missing[:1000], "cleared": gone,
                                            "events": [e.as_dict() for e in log.events[:MAX_SAVED_EVENTS]]},
                      "findings": created}, indent=2, ensure_ascii=False).encode("utf-8", "replace")
    report_path.write_bytes(raw)
    case.custody.record("analysis_finished", {
        "evidence_id": evidence_id, "addon": addon, "findings": created,
        "outputs": {report_path.name: {"sha256": hashlib.sha256(raw).hexdigest()}}})
    return {"report_path": str(report_path), "findings": created, "summary_text": "\n".join(lines), "attention": None,
            "warnings": []}
