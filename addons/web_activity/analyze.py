"""Web Activity add-on 0.1.0: visits, downloads and search terms from a History file of Chrome or Edge.

One evidence item is one History file (a copy from the browser's profile folder). It is read once, read-only, after its
fingerprint was checked, and opened in memory only. Nothing is looked up online and no address is opened.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from forensicsre import TOOL_NAME, __version__
from forensicsre.core import packs
from forensicsre.core.custody import utc_now
from forensicsre.core.hashing import hash_file
from forensicsre.engines.web import chromium

ADDON_ID = "web_activity"
MAX_FILE = 512 * 1024 * 1024
SHOWN, MAX_DOWNLOADS, MAX_SAVED = 30, 50, 5000
NOT_CHECKED = [
    "who used the browser: the file belongs to a browser profile, not to a person",
    "whether the computer's clock was right; all times come from that clock",
    "private (InPrivate, Incognito) windows: they are not written to this file",
    "deleted entries in unused space of the file; the browser itself removes visits after about 90 days",
    "whether the newest visits or all visits were deleted: this leaves no missing number",
    "cookies, bookmarks, cache and other profiles or browsers",
]


def _count(number: int, one: str) -> str:
    return f"{number} {one}" + ("" if number == 1 else "es" if one.endswith("ss") else "s")


def _when(text: str | None) -> str:
    return text.replace("T", " ").replace("+00:00", " UTC") if text else "time not readable"


def _cut(text: str, size: int = 200) -> str:
    return text if len(text) <= size else text[:size] + " [cut]"


def _size(number: int | None) -> str:
    return "unknown" if number is None else str(number)


def _overview(h) -> dict:
    times = [v.time for v in h.visits if v.time]
    title = f"Browser history read: {_count(len(h.visits), 'visit')} to {_count(h.urls, 'address')}"
    detail = []
    if times:
        title += f", {_when(times[0])} to {_when(times[-1])}"
    if h.visits:
        detail.append("Visits:" if len(h.visits) <= SHOWN else f"Visits (the newest {SHOWN}; more are in the work file):")
        for v in h.visits[-SHOWN:]:
            about = "; ".join(x for x in (_cut(v.title, 100) if v.title != v.url else "", v.how, "came from another device through sync" if v.other_device else "") if x)
            detail.append(f"  {_when(v.time)}  {_cut(v.url)}  ({about})")
        sites = Counter(m[1].lower() for v in h.visits if (m := re.match(r"https?://(?:[^/?#@]*@)?([^/?#:]+)", v.url, re.I)))
        if sites:
            detail.append("Most visited sites: " + ", ".join(f"{_cut(s, 80)} ({n})" for s, n in sites.most_common(10)))
    else:
        detail.append("No visits are stored. This does not mean that the browser was not used: history can be deleted, and private "
                      "windows are not stored.")
    if h.missing_visits:
        detail.append(f"{_count(h.missing_visits, 'visit number')} {'is' if h.missing_visits == 1 else 'are'} missing between 1 and the newest "
                      "visit: these visits are not in the file (deleted, removed by age, or never kept)")
    return {"title": title, "severity": "info", "confidence": "high", "event_time": times[-1] if times else None,
            "detail": "\n".join(detail), "tags": ["browser-history"]}


def _download(d) -> dict:
    name = _cut(re.split(r"[\\/]", d.path)[-1] or "name not stored", 120)
    head = (f"File was downloaded in the browser: {name}, {_size(d.received)} bytes" if d.state == "complete"
            else f"Download was started in the browser, {d.state}: {name}")
    detail = [f"State: {d.state}; received {_size(d.received)} of {_size(d.total)} bytes; type: {d.mime or 'not stored'}",
              f"Saved as: {_cut(d.path) or 'not stored'}", f"Downloaded from: {_cut(d.url) or 'not stored'}",
              f"Page: {_cut(d.page) or 'not stored'}", f"Started: {_when(d.start)}", f"Ended: {_when(d.end) if d.end else 'not stored'}",
              "The file itself is not part of this evidence; whether it was opened or still exists was not checked."]
    return {"title": f"{head}, {_when(d.start)}", "severity": "low", "confidence": "high", "event_time": d.start,
            "detail": "\n".join(detail), "tags": ["download", "browser-history"]}


def _findings(h) -> list:
    out = [_overview(h)] + [_download(d) for d in h.downloads[-MAX_DOWNLOADS:]]
    if h.searches:
        note = "With the last visit of the result page" + (f" (the newest {SHOWN})" if len(h.searches) > SHOWN else "") + ":"
        out.append({"title": f"Search terms in the browser history: {len(h.searches)}", "severity": "info", "confidence": "medium",
                    "event_time": h.searches[-1].time, "tags": ["web-search", "browser-history"],
                    "detail": "\n".join([note] + [f"  {_when(s.time)}  {_cut(s.term)}" for s in h.searches[-SHOWN:]])})
    return out


def run(case, evidence_id: str, root=None, manifest: dict | None = None, chosen_by: str = "examiner") -> dict:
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

    created, history, problem = [], None, None
    try:
        if too_large:
            raise chromium.NotReadable(f"the file is larger than {MAX_FILE // (1024 * 1024)} MiB")
        history = chromium.read(data)
    except chromium.NotReadable as exc:
        problem = str(exc)
        found = [{"title": "Browser file not analyzed", "severity": "info", "confidence": "high", "tags": ["not-analyzed"],
                  "detail": f"Reason: {problem}.\nThis add-on reads the History file of Chrome and Edge. Nothing was guessed."}]
        skipped, lines = ["the content of this file"], [f"Not analyzed. Reason: {problem}."]
    else:
        notes = list(history.notes)
        if len(history.downloads) > MAX_DOWNLOADS:
            notes.append(f"only the newest {MAX_DOWNLOADS} of {len(history.downloads)} downloads are findings; more are in the work file")
        found, skipped = _findings(history), NOT_CHECKED + notes
        lines = [found[0]["title"]] + [f"  {f['title']}" for f in found[1:]] + [f"Note: {n}" for n in notes]
    for f in found:
        created.append(case.findings.add(source=ADDON_ID, evidence_id=evidence_id, location=str(path), not_checked=skipped, **f).id)

    saved = history.as_dict() if history else None
    if saved:
        for part in ("visits", "downloads", "searches"):
            saved[f"{part}_read"] = len(saved[part])
            saved[part] = saved[part][-MAX_SAVED:]
    work = case.dir / "work"
    work.mkdir(exist_ok=True)
    run_no = len(list(work.glob(f"{evidence_id}-{ADDON_ID}-[0-9][0-9][0-9].json"))) + 1
    report_path = work / f"{evidence_id}-{ADDON_ID}-{run_no:03d}.json"
    raw = json.dumps({"tool": {"name": TOOL_NAME, "version": __version__}, "addon": addon, "packs": packs.snapshot(root),
                      "analyzed_at": utc_now(), "evidence": item, "problem": problem, "history": saved, "findings": created},
                     indent=2, ensure_ascii=False).encode("utf-8", "replace")
    report_path.write_bytes(raw)
    case.custody.record("analysis_finished", {
        "evidence_id": evidence_id, "addon": addon, "findings": created,
        "outputs": {report_path.name: {"sha256": hashlib.sha256(raw).hexdigest()}}})
    return {"report_path": str(report_path), "findings": created, "summary_text": "\n".join(lines), "attention": None,
            "warnings": []}
