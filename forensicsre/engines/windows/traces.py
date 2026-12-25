"""What three registry files of Windows say, besides the USB history (usb.py): SYSTEM, SOFTWARE and NTUSER.DAT (branch win-01).

Works on any key object with name, written, subkeys(), subkey(), values() and value(): a hive file read by regf.py, or the
registry of the running PC (platform/live). Only facts are returned; what they can and cannot mean is said by the add-on.
Not read, because no known tool or real file was there to check it: nothing here. (Own modules: shimcache.py, amcache.py, shellbags.py)
"""
from __future__ import annotations

import codecs
import re
import struct
from datetime import datetime

from .regf import iso
from .shellitem import names as _names

MAX_ROWS = 5000
START = {0: "at boot", 1: "by the system", 2: "automatic", 3: "on demand", 4: "disabled"}
RUN_KEYS = [f"{lead}Microsoft\\Windows\\CurrentVersion\\{name}" for lead in ("", "WOW6432Node\\")
            for name in ("Run", "RunOnce", "Policies\\Explorer\\Run")]
FOLDERS = {"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": "System32", "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": "SysWOW64",
           "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": "Windows", "{6D809377-6AF0-444B-8957-A3773F02200E}": "Program Files",
           "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": "Program Files (x86)"}
EXPLORER = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer"


def below(key, path: str):
    for part in path.split("\\"):
        key = key.subkey(part) if key else None
    return key


def _get(key, name, kind=str):
    value = key.value(name) if key else None
    found = value.value() if value else None
    return found if isinstance(found, kind) and found != "" else None


def _filetime(data, at=0):
    return iso(struct.unpack_from("<Q", data, at)[0]) if len(data) >= at + 8 else None


def _wide(data) -> str:
    """The text at the start of a binary value, up to its zero character."""
    return data[:len(data) & ~1].decode("utf-16-le", "replace").split("\0")[0]


def _local(data):
    try:
        y, mo, _, d, h, mi, s, _ = struct.unpack("<8H", data)
        return f"{datetime(y, mo, d, h, mi, s)} (local time)"
    except (struct.error, ValueError):
        return None


def kind(root) -> str | None:
    if root.subkey("Select"):
        return "SYSTEM"
    if below(root, "Microsoft\\Windows NT"):
        return "SOFTWARE"
    if below(root, "Software\\Microsoft") or root.subkey("Control Panel"):
        return "NTUSER"
    return None


def outside_windows(command: str) -> bool:
    """Does this service program stand outside the Windows folder? Empty and relative paths belong to Windows."""
    path = command.strip().lstrip('"').lower().replace("/", "\\")
    path = re.sub(r"^\\\?\?\\", "", path)
    path = re.sub(r"^(%systemroot%|%windir%|\\systemroot)(?=\\)", r"c:\\windows", path)
    if not re.match(r"[a-z]:\\|\\\\|%", path):
        return False
    return "\\..\\" in path or not re.match(r"[a-z]:\\windows\\", path)


def services(control) -> list:
    out = []
    found = below(control, "Services")
    for k in found.subkeys() if found else []:
        kind_of = _get(k, "Type", int)
        if kind_of is None or len(out) >= MAX_ROWS:
            continue                                                       # keys without a type are settings only
        program = _get(k, "ImagePath") or ""
        stored = START.get(_get(k, "Start", int), "not given")
        change = k.subkey("StartOverride")                                 # Windows switches unused boot drivers off this way
        change = _get(change, "0", int) if change else None
        out.append({"name": k.name, "start": START.get(change, stored), "start_stored": stored,
                    "kind": "driver" if kind_of & 0x0B else "service", "program": program, "account": _get(k, "ObjectName"),
                    "key_written": iso(k.written), "outside_windows": outside_windows(program)})
    return out


def control_set(root):
    """The key of the control set in use (a hive file has Select; the live registry has CurrentControlSet)."""
    live = root.subkey("CurrentControlSet")
    number = _get(root.subkey("Select"), "Current", int)
    return live or (root.subkey(f"ControlSet{number:03d}") if number is not None else None)


def system(root) -> dict:
    c = control_set(root)
    zone, windows = below(c, "Control\\TimeZoneInformation"), below(c, "Control\\Windows")
    shutdown = windows.value("ShutdownTime") if windows else None
    bias = _get(zone, "ActiveTimeBias", int)
    runs = []
    for service in ("bam", "dam"):
        for state in (f"Services\\{service}\\State\\UserSettings", f"Services\\{service}\\UserSettings"):
            users = below(c, state)
            for user in users.subkeys() if users else []:
                for v in user.values():
                    when = _filetime(v.data) if v.kind == 3 else None
                    if when and len(runs) < MAX_ROWS:
                        runs.append({"sid": user.name, "program": v.name, "time": when})
    rows = services(c)
    log = next((r for r in rows if r["name"].lower() == "eventlog"), None)
    main = next((r for r in rows if r["name"].lower() == "sysmain"), None)
    memory = below(c, "Control\\Session Manager\\Memory Management")
    return {"computer": _get(below(c, "Control\\ComputerName\\ComputerName"), "ComputerName"),
            "time_zone": _get(zone, "TimeZoneKeyName") or _get(zone, "StandardName"),
            "minutes_behind_utc": bias - (1 << 32) if bias is not None and bias >> 31 else bias,
            "last_shutdown": _filetime(shutdown.data) if shutdown else None,
            "background_runs": sorted(runs, key=lambda r: r["time"], reverse=True), "services": rows,
            "settings": {"prefetch": _get(below(memory, "PrefetchParameters"), "EnablePrefetcher", int),
                         "clear_page_file": _get(memory, "ClearPageFileAtShutdown", int),
                         "event_log_service": log and log["start"], "sysmain_service": main and main["start"]}}


def autostart(root, prefix="") -> list:
    out = []
    for path in RUN_KEYS:
        k = below(root, prefix + path)
        for v in k.values() if k else []:
            text = v.value()
            if v.name and isinstance(text, str):
                out.append({"where": prefix + path, "name": v.name, "command": text, "key_written": iso(k.written)})
    return out


def installed(root, prefix="") -> list:
    out = []
    for lead in ("", "WOW6432Node\\"):
        k = below(root, prefix + lead + "Microsoft\\Windows\\CurrentVersion\\Uninstall")
        for p in k.subkeys() if k else []:
            name = _get(p, "DisplayName")
            if name and len(out) < MAX_ROWS:
                out.append({"name": name, "version": _get(p, "DisplayVersion"), "publisher": _get(p, "Publisher"),
                            "installed": _get(p, "InstallDate"), "key_written": iso(p.written)})
    return out


def software(root) -> dict:
    nt = below(root, "Microsoft\\Windows NT\\CurrentVersion")
    day, networks, users = _get(nt, "InstallDate", int), [], []
    k = below(nt, "NetworkList\\Profiles")
    for p in k.subkeys() if k else []:
        first, last = p.value("DateCreated"), p.value("DateLastConnected")
        networks.append({"name": _get(p, "ProfileName"), "first": _local(first.data) if first else None,
                         "last": _local(last.data) if last else None})
    k = below(nt, "ProfileList")
    for p in k.subkeys() if k else []:
        users.append({"sid": p.name, "folder": _get(p, "ProfileImagePath")})
    return {"windows": _get(nt, "ProductName"), "build": _get(nt, "CurrentBuild"),
            "installed_at": iso((day + 11644473600) * 10_000_000) if day else None,
            "programs": installed(root), "networks": networks, "users": users, "autostart": autostart(root)}


def _recent(key) -> list:
    """The names in one RecentDocs list, newest first."""
    found, order = {}, []
    for v in key.values() if key else []:
        if v.name.isdigit() and len(v.data) >= 4:
            found[int(v.name)] = _wide(v.data)
        elif v.name == "MRUListEx":
            order = list(struct.unpack(f"<{len(v.data) // 4}I", v.data[:len(v.data) & ~3]))
    return [found[n] for n in dict.fromkeys(order) if n in found] + [found[n] for n in sorted(found) if n not in order]


def user(root) -> dict:
    explorer = below(root, EXPLORER)
    programs = []
    k = below(explorer, "UserAssist")
    for group in k.subkeys() if k else []:
        count = group.subkey("Count")
        for v in count.values() if count else []:
            name = codecs.decode(v.name, "rot13")
            old = re.fullmatch(r"UEME_RUN(?:PATH|PIDL|CPL):(.+)", name, re.S)
            if len(v.data) == 16 and old:                                  # Windows XP and Vista: counting begins at 5
                name, runs, last, focus = old[1], struct.unpack_from("<I", v.data, 4)[0], _filetime(v.data, 8), 0
                runs = runs - 5 if runs > 5 else runs
            elif len(v.data) == 72 and not name.startswith("UEME_"):
                runs, focus, last = struct.unpack_from("<I", v.data, 4)[0], struct.unpack_from("<I", v.data, 12)[0], _filetime(v.data, 60)
            else:
                continue                                                   # a counter of Windows, or an unknown layout
            if runs or last:
                lead = name[:38].upper()
                named = FOLDERS.get(lead) or (_names().get(lead[1:-1].lower()) if name[38:39] == "\\" else None)
                programs.append({"program": named + name[38:] if named else name, "runs": runs, "last": last, **({"focus_seconds": focus // 1000} if focus else {})})
    docs = explorer.subkey("RecentDocs") if explorer else None
    recent = _recent(docs)
    by_type = [{"type": k.name, "newest": names[0], "opened": iso(k.written), "names": len(names)} for k in (docs.subkeys() if docs else []) if (names := _recent(k))]
    box = explorer.subkey("RunMRU") if explorer else None
    commands = {v.name: v.value() for v in box.values()} if box else {}
    typed = explorer.subkey("TypedPaths") if explorer else None
    paths = {int(v.name[3:]): v.value() for v in typed.values() if re.fullmatch(r"url\d{1,5}", v.name)} if typed else {}
    points = explorer.subkey("MountPoints2") if explorer else None
    mounted = [{"name": k.name.replace("#", "\\"), "key_written": iso(k.written)} for k in (points.subkeys() if points else [])
               if k.name[:1] in "#{" or len(k.name) == 1]
    return {"autostart": autostart(root, "Software\\"), "installed": installed(root, "Software\\"),
            "programs": sorted(programs, key=lambda p: p["last"] or "", reverse=True)[:MAX_ROWS],
            "recent_files": recent, "recent_by_type": sorted(by_type, key=lambda t: t["opened"] or "", reverse=True),
            "recent_files_changed": iso(docs.written) if docs else None,
            "run_box": [str(commands[c]).removesuffix("\\1") for c in str(commands.get("MRUList") or "") if c in commands],
            "run_box_changed": iso(box.written) if box else None, "typed_paths_changed": iso(typed.written) if typed else None,
            "typed_paths": [str(paths[n]) for n in sorted(paths)], "mounted": mounted}
