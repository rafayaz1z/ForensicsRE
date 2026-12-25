"""Live Response Collector 0.1.0 (branch win-01): facts that are lost when the computer is switched off.

Analogy: arriving at a room where the kettle is still warm: write down what is running and who is there before anything is
switched off. It only reads and lists: processes, connections, services, logon sessions, volumes, neighbours in the network
and programs that start by themselves. It starts no other program, sends nothing and stops nothing.
Not part of it: a copy of the memory (RAM) or of the memory of one process.
"""
from __future__ import annotations

import hashlib
import json

from forensicsre import TOOL_NAME, __version__
from forensicsre.core import packs
from forensicsre.core.custody import utc_now
from forensicsre.platform import live

ADDON_ID = "live_response"
NOTE = ("running this program changes the computer a little: it is a new process, it uses memory, and Windows or Linux may note its start; the case "
        "folder is written where the case is")
NOT_CHECKED = [
    "the memory (RAM) and the memory of single processes: not copied",
    "programs that hide themselves from the system: the answers come from the running system, which could be changed to hide something",
    "whether any listed program or connection is wanted or not; this is a list, not a judgement",
    "short-lived processes and connections that began and ended before or after this moment",
    "changes while the list was made: the parts are read one after another, so a row can be gone a moment later, and two lists seldom agree fully",
    "other users' details, when not started as administrator or root (see the problems of each part)",
    "scheduled tasks, services' settings, browser and file traces; use copies of the files for them",
]
SHOW = {"processes": ("process", "processes"), "connections": ("network connection or open port", "network connections and open ports"),
        "services": ("service or driver", "services and drivers"), "sessions": ("logon session", "logon sessions"), "volumes": ("volume", "volumes"),
        "neighbours": ("neighbour in the network", "neighbours in the network"), "autostart": ("autostart entry", "autostart entries")}


def run(case, evidence_id: str, **kw):
    raise ValueError("the Live Response Collector reads the running computer, not an evidence file: use 'run.py collect --case ID'")


def collect(case, root=None, manifest: dict | None = None) -> dict:
    if not live.PARTS:
        raise ValueError("the Live Response Collector is built for Windows and Linux only")
    addon = {"id": ADDON_ID, "version": (manifest or {}).get("version", "unknown")}
    admin = live.is_admin()
    case.custody.record("live_collection_started", {"addon": addon, "administrator": admin, "parts": list(live.PARTS), "note": NOTE})
    sections = {}
    for name, part in live.PARTS.items():
        started = utc_now()
        try:
            rows, touched, problems = part()
        except Exception as exc:                                             # one part must not stop the others; the reason is kept
            rows, touched, problems = [], [], [f"{type(exc).__name__}: {exc}"]
        sections[name] = {"started": started, "finished": utc_now(), "rows": rows, "touched": touched, "problems": problems}
    s = sections["system"]["rows"][0] if sections["system"]["rows"] else {}
    lines = [f"Computer: {s.get('computer', 'not known')}, {s.get('system', 'system not known')}",
             f"Its clock: {s.get('time_local', 'not known')} (UTC: {s.get('time_utc', 'not known')}); running since about {s.get('started_about', 'not known')}",
             f"Started as administrator or root: {'yes' if admin else 'no'}"]
    lines += [f"{len(sections[n]['rows']):,} {one if len(sections[n]['rows']) == 1 else many}" for n, (one, many) in SHOW.items() if n in sections]
    lines += [f"Problem in {n}: {p}" for n, x in sections.items() for p in x["problems"]]
    lines.append(f"Note: {NOTE}.")
    work = case.dir / "work"
    work.mkdir(exist_ok=True)
    path = work / f"live-{len(list(work.glob('live-[0-9][0-9][0-9].json'))) + 1:03d}.json"
    f = case.findings.add(source=ADDON_ID, title=f"Running computer listed: {s.get('computer', 'name not known')}", severity="info", confidence="high",
                          detail="\n".join(lines + [f"All rows: work/{path.name}"]), location=f"work/{path.name}", tags=["live-response"],
                          event_time=s.get("time_utc"), not_checked=NOT_CHECKED)
    raw = json.dumps({"tool": {"name": TOOL_NAME, "version": __version__}, "addon": addon, "packs": packs.snapshot(root or case.root),
                      "administrator": admin, "note": NOTE, "sections": sections, "finding": f.id}, indent=1, ensure_ascii=False).encode("utf-8", "replace")
    with open(path, "xb") as handle:
        handle.write(raw)
    case.custody.record("live_collection_finished", {
        "addon": addon, "finding": f.id, "rows": {n: len(x["rows"]) for n, x in sections.items()},
        "touched": {n: x["touched"] for n, x in sections.items()}, "problems": {n: x["problems"] for n, x in sections.items() if x["problems"]},
        "outputs": {path.name: {"sha256": hashlib.sha256(raw).hexdigest()}}})
    return {"report_path": str(path), "finding": f.id, "summary_text": "\n".join(lines), "sections": sections}
