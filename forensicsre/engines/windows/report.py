"""Findings of the newer Windows sources (branches win-02 and later), in plain words. Each function gets the facts of a reader and gives
finding dictionaries, "not_checked" included. No verdicts: a trace says what Windows stored, not who did it or why."""
from __future__ import annotations

SHOWN = 30
CLOCK = "whether the computer's clock was right; all times come from that clock"
PERSON = "who sat at the computer: the file belongs to a user account, not to a person"


def when(text: str | None) -> str:
    return text.replace("T", " ").replace("+00:00", " UTC") if text else "not stored"


def plural(n: int, one: str, many: str) -> str:
    return f"{n:,} {one if n == 1 else many}"


def rows(items, line, shown: int = SHOWN) -> list:
    return [f"  {line(r)}" for r in items[:shown]] + ([f"  and {len(items) - shown:,} more (work file)"] if len(items) > shown else [])


def newest(items, field: str = "time") -> str | None:
    return max((r[field] for r in items if r.get(field)), default=None)


JUMP_NOT_CHECKED = [
    PERSON,
    "whether the item was really opened, read or changed: a program or Windows itself can add items",
    "whether the named files still exist, and what is in them",
    "items that were removed from the list, older copies of the file",
    "whether the program belongs to the number in the file name: the names come from a published list, not from this computer",
    CLOCK,
]


def _outside(e: dict) -> str | None:
    """"removable drive ..." or "network ..." for an item that is not on a fixed drive."""
    link, path = e.get("link") or {}, e["path"] or ""
    if link.get("drive_type") in ("removable", "CD or DVD"):
        return f"{link['drive_type']} drive{' ' + link['label'] if link.get('label') else ''}, volume serial {link['serial']}"
    if link.get("drive_type") == "network" or link.get("share") or path.startswith("\\\\"):
        return f"network{', ' + link['share'] if link.get('share') else ''}"
    return None


def _jump_line(e: dict) -> str:
    extra = [e["group"] and f"group {e['group']}", "pinned" if e["pinned"] else None, e["host"] and f"computer {e['host']}",
             e["count"] is not None and f"counter {e['count']}", (e["link"] or {}).get("arguments") and f"arguments {e['link']['arguments']}"]
    return (f"{when(e['time'])}: " if e["time"] else "") + (e["path"] or "no path stored") + "".join(f", {x}" for x in extra if x)


def jump_list(j: dict) -> list:
    items, last = j["entries"], newest(j["entries"])
    ordered = sorted(items, key=lambda e: e["time"] or "", reverse=True) if last else items
    title = (f"Jump list of {j['app_name'] or 'a program that is not named'}: {plural(len(items), 'entry', 'entries')}, "
             + (f"newest {when(last)}" if last else "no times stored"))
    detail = [f"Program number in the file name: {j['app_id'] or 'none'}; name in the published list: {j['app_name'] or 'not found'}",
              f"Kind: {j['kind']} (" + ("Windows adds items by itself" if j["kind"] == "automatic" else "the program chose the items; this kind has no time for each item") + ")"]
    detail += rows(ordered, _jump_line)
    if last:
        detail.append("The time is when Windows last updated the entry, normally when the item was last opened with this program.")
    if j["links_only"]:
        detail.append("Shortcuts that are in the file but not in its list:")
        detail += rows(j["links_only"], lambda x: x["target"] or "no path stored")
    if not items:
        detail.append("An empty list does not mean that nothing was opened: the list can be cleared or switched off.")
    out = [{"title": title, "severity": "info", "confidence": "medium", "event_time": last, "tags": ["jump-list", "recent-files"],
            "detail": "\n".join(detail), "not_checked": JUMP_NOT_CHECKED}]
    outside = [(e, _outside(e)) for e in ordered if _outside(e)]
    if outside:
        out.append({"title": f"Jump list names files outside the fixed drives: {plural(len(outside), 'entry', 'entries')}", "severity": "low",
                    "confidence": "medium", "event_time": newest([e for e, _ in outside]), "tags": ["jump-list", "removable-drive"],
                    "detail": "\n".join(rows(outside, lambda x: f"{_jump_line(x[0])} ({x[1]})")
                                         + ["The volume serial can be compared with shortcuts, Prefetch files and the USB history."]),
                    "not_checked": JUMP_NOT_CHECKED + ["whether files were copied to or from that place"]})
    return out


SHIM_NOT_CHECKED = [
    "whether any of these programs ran: ShimCache does not show that. Prefetch files, UserAssist and background runs (BAM) can be compared",
    "when Windows made the entry: only the date of the file is stored",
    "flags in the entries that some tools read as \"executed\"; Microsoft has not published their meaning",
    "entries since the last shutdown: Windows writes the list when it shuts down",
    "who used the computer: the list belongs to the whole computer",
    "whether the files still exist, and what is in them",
]
USUAL = ("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\", "sysvol\\windows\\", "sysvol\\program files\\", "sysvol\\program files (x86)\\")


def shimcache(s: dict) -> list:
    if s["problem"]:
        return [{"title": "ShimCache not read", "severity": "info", "confidence": "high", "tags": ["registry", "shimcache", "not-analyzed"],
                 "detail": f"Reason: {s['problem']}. Nothing was guessed.", "not_checked": ["the ShimCache of this file"]}]
    items = s["entries"]
    plain = lambda e: e["path"].lower().removeprefix("\\\\?\\")
    odd = [e for e in items if (plain(e)[1:2] in (":", "\\") or plain(e).startswith("sysvol\\")) and not plain(e).startswith(USUAL)]
    kept = {e["place"] for e in odd}
    rest = [e for e in items if e["place"] not in kept]
    line = lambda e: f"{e['place']}: {' '.join(e['path'].split(chr(9)))}, file last changed {when(e['file_modified'])}"
    detail = ["An entry does NOT prove that the program ran: Windows also notes files that were only looked at, for example shown in a folder window.",
              f"Layout: {s['layout']}; from {s['control_set']}; key last written {when(s['key_written'])}. The number is the place in the list, the newest entry first.",
              "The date is when the file itself was last changed, not when it was used."]
    if odd:
        detail += [f"Outside the folders Windows and Program Files ({len(odd):,}):"] + rows(odd, line)
    if rest:
        detail += [f"Others ({len(rest):,}):"] + rows(rest, line, 10)
    if s["other_sets"]:
        detail.append(f"Not read: the list in {', '.join(s['other_sets'])} (an older state of the settings).")
    return [{"title": f"Program files Windows noted for compatibility (ShimCache): {plural(len(items), 'entry', 'entries')}; this does not show that they ran",
             "severity": "info", "confidence": "medium", "tags": ["registry", "shimcache"], "detail": "\n".join(detail), "not_checked": SHIM_NOT_CHECKED}]


AM_NOT_CHECKED = [
    "whether any of these programs ran: AmCache lists files that were found, also by a task that only looks around",
    "whether the stored SHA-1 fits the file: the file itself was not here",
    "who put the files there or used them: the list belongs to the whole computer",
    "drivers, devices and removed entries in this file",
    "whether the time is really that of the first note: Windows can write an entry again",
    CLOCK,
]


def amcache(a: dict) -> list:
    files, programs = a["files"], a["programs"]
    odd = [f for f in files if not f["path"].lower().startswith(USUAL)]
    rest = [f for f in files if f["path"].lower().startswith(USUAL)]
    line = lambda f: (f"{f['path']}: first noted {when(f['noted'])}, SHA-1 {f['sha1'] or 'not stored'}" + (f", {f['size']:,} bytes" if f["size"] is not None else "")
                      + (f", maker {f['publisher']}" if f["publisher"] else "") + (f", program {f['program']}" if f["program"] else ""))
    detail = ["An entry shows that the file was on the computer. It does NOT prove that it ran.",
              "\"First noted\" is when the entry was last written, normally when Windows first listed the file.",
              "The SHA-1 is the one Windows stored. For a file larger than about 31 MB it covers only the first 31 MB, so it then differs from a hash of the whole file."]
    if odd:
        detail += [f"Outside the folders Windows and Program Files ({len(odd):,}):"] + rows(odd, line)
    if rest:
        detail += [f"Others ({len(rest):,}):"] + rows(rest, line, 10)
    if not files:
        detail.append("An empty list does not mean that no programs were there.")
    out = [{"title": f"Program files Windows listed on this computer (AmCache): {plural(len(files), 'file', 'files')}, {sum(bool(f['sha1']) for f in files):,} with SHA-1; "
                     "this does not show that they ran", "severity": "info", "confidence": "medium", "event_time": newest(files, "noted"), "tags": ["registry", "amcache"],
            "detail": "\n".join(detail), "not_checked": AM_NOT_CHECKED}]
    if programs:
        out.append({"title": f"Installed programs in AmCache: {plural(len(programs), 'program', 'programs')}", "severity": "info", "confidence": "medium",
                    "event_time": newest(programs, "noted"), "tags": ["registry", "amcache", "installed"], "detail": "\n".join(rows(
                        programs, lambda p: f"{p['name'] or 'no name'} {p['version'] or ''}, maker {p['publisher'] or 'not given'}, installed {p['installed'] or 'date not stored'}"
                        f"{' (as stored, no time zone)' if p['installed'] else ''}, noted {when(p['noted'])}")
                        + ["Apps that come with Windows are in this list too."]), "not_checked": AM_NOT_CHECKED})
    return out


BAG_NOT_CHECKED = [
    "whether files in these folders were opened, copied or changed: only the folder view is remembered",
    "who sat at the computer: the registry file belongs to a user account, not to a person",
    "whether the folders still exist, and what was in them",
    "folders opened in other ways (command line, other file managers): they leave no shellbag",
    "deleted registry keys and older copies of the file",
    CLOCK,
]


def shellbags(s: dict) -> list:
    folders = s["folders"]
    far = [f for f in folders if f["place"]]
    line = lambda f: (f"{f['path']}" + (f" ({f['place']})" if f["place"] else "") + ": " + (f"last opened {when(f['last_opened'])}, " if f["last_opened"] else "")
                      + f"entry last changed {when(f['key_written'])}" + (f", folder's own dates: created {when(f['created'])}, modified {when(f['modified'])}" if f["modified"] else ""))
    late = lambda items: sorted(items, key=lambda f: f["last_opened"] or f["key_written"] or "", reverse=True)
    about = ["\"Last opened\" is an estimate: it is the last change of the list in which this folder stands first. The other folders have no such time.",
             "\"Entry last changed\" can also mean that a folder inside it was opened for the first time.",
             "The folder's own dates are those it had when Windows made the entry (UTC, two-second steps)."]
    if not folders:
        about = ["An empty list does not mean that no folders were opened: the list can be removed."]
    out = [{"title": f"Folders this user looked at in Windows Explorer (shellbags): {plural(len(folders), 'folder', 'folders')}", "severity": "info", "confidence": "medium",
            "event_time": newest(folders, "last_opened"), "tags": ["registry", "shellbags"], "detail": "\n".join(rows(late(folders), line) + about), "not_checked": BAG_NOT_CHECKED}]
    if far:
        out.append({"title": f"Shellbags name folders on other drives, phones or the network: {plural(len(far), 'folder', 'folders')}", "severity": "low", "confidence": "medium",
                    "event_time": newest(far, "last_opened"), "tags": ["registry", "shellbags", "other-drives"], "detail": "\n".join(rows(late(far), line) + [
                        "A drive letter does not say what kind of drive it was: a USB stick, a second disk, a DVD or a disk image can all be E:. Compare with the USB history in the SYSTEM file.",
                        *about[:1]]), "not_checked": BAG_NOT_CHECKED})
    return out


def no_shellbags() -> list:
    return [{"title": "User classes registry file read (UsrClass.dat): no shellbags in it", "severity": "info", "confidence": "medium", "tags": ["registry", "shellbags"],
             "detail": "Looked for: the key BagMRU, the list of folders seen in Windows Explorer. This does not mean that no folders were opened.", "not_checked": BAG_NOT_CHECKED}]
