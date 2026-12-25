"""Anti-Cover-up Checks add-on 0.1.0 (branch win-01): signs of changed dates, cleared logs, fewer traces and hidden data.

One evidence item: a disk image (raw or E01), an event log (.evtx), a SYSTEM or NTUSER.DAT registry file, or a Prefetch file.
Read only. Each sign is a finding of low or medium severity with its ordinary causes; the overview says what was looked for.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from forensicsre import TOOL_NAME, __version__
from forensicsre.core import packs
from forensicsre.core.custody import utc_now
from forensicsre.core.hashing import hash_file
from forensicsre.engines.disk import ImageReader, disk_kind, ewf
from forensicsre.engines.disk.reader import TimeUp
from forensicsre.engines.windows import cover, evtx, prefetch, regf, traces

ADDON_ID = "anti_cover_up"
MAX_FILE = 256 * 1024 * 1024
SECONDS = 300
LOOKED = {
    "disk image": "NTFS dates that disagree, second contents (streams), file names that do not fit the content, data outside the partitions",
    "event log": "events that say a log was cleared, missing record numbers, times that go back, clock changes",
    "SYSTEM registry file": "settings that keep fewer traces, records of programs that can remove traces",
    "NTUSER registry file": "records of programs that can remove traces", "Prefetch file": "the name of a program that can remove traces"}
NOT_CHECKED = [
    "who did it, and why: these signs have ordinary causes too",
    "traces that were removed completely; what is gone without a mark cannot be shown",
    "the change journal ($UsnJrnl), $LogFile, shadow copies and the inside of archives and encrypted containers",
    "hidden messages inside pictures or sound (steganography) and hidden areas of the disk (HPA, DCO)",
    "programs that remove traces under another name; only a short list of names is known",
]


def run(case, evidence_id: str, root=None, manifest: dict | None = None, chosen_by: str = "examiner") -> dict:
    root = Path(root or case.root)
    addon = {"id": ADDON_ID, "version": (manifest or {}).get("version", "unknown")}
    item = next((e for e in case.evidence.all() if e["id"] == evidence_id), None)
    if item is None:
        raise FileNotFoundError(f"evidence {evidence_id} is not registered in case {case.case_id}")
    path = Path(item["path"])
    sha256 = hash_file(path)["sha256"]
    if sha256 != item["sha256"]:
        case.custody.record("analysis_refused", {"evidence_id": evidence_id, "addon": addon, "reason": "fingerprint changed since registration",
                                                 "sha256_registered": item["sha256"], "sha256_now": sha256})
        raise ValueError(f"evidence {evidence_id} has changed since it was registered. Analysis refused.")
    case.custody.record("analysis_started", {"evidence_id": evidence_id, "addon": addon, "sha256_verified": sha256, "mode": "static, read-only",
                                             "addon_chosen_by": chosen_by})
    kind, found, notes, facts, problem = None, [], [], {}, None
    try:
        kind, found, notes, facts = _look(path)
    except (regf.NotReadable, ewf.NotReadable) as exc:
        problem = str(exc)
    except TimeUp:
        problem = f"the time limit of {SECONDS} seconds was reached"
    created = []

    def add(**kw):
        created.append(case.findings.add(source=ADDON_ID, evidence_id=evidence_id, location=str(path), **kw).id)
    unchecked = NOT_CHECKED + notes[:20]
    if problem or kind is None:
        why = problem or "this kind of file is not known here (disk images, .evtx, SYSTEM, NTUSER.DAT and .pf files are)"
        add(title="Signs of a cover-up: not checked", severity="info", confidence="high", detail=f"Reason: {why}.", tags=["not-analyzed"],
            not_checked=["the content of this file"] + unchecked)
        lines = [f"Not checked. Reason: {why}."]
    else:
        lines = [f"Looked for in this {kind}: {LOOKED[kind]}.", f"Signs found: {len(found)}"] + [f"  {f['title']}" for f in found]
        lines += [f"Read: {x}" for x in facts.get("volumes", [])]
        lines.append("A sign has ordinary causes too. No sign does not mean that nothing was removed or hidden.")
        add(title=f"Anti-cover-up checks of this {kind}: {len(found)} sign{'' if len(found) == 1 else 's'}", severity="info", confidence="medium",
            detail="\n".join(lines), tags=["anti-cover-up"], not_checked=unchecked)
        for f in found:
            add(**{k: v for k, v in f.items() if k != "rows"}, not_checked=unchecked)
    work = case.dir / "work"
    work.mkdir(exist_ok=True)
    number = len(list(work.glob(f"{evidence_id}-{ADDON_ID}-[0-9][0-9][0-9].json"))) + 1
    report_path = work / f"{evidence_id}-{ADDON_ID}-{number:03d}.json"
    raw = json.dumps({"tool": {"name": TOOL_NAME, "version": __version__}, "addon": addon, "packs": packs.snapshot(root), "analyzed_at": utc_now(),
                      "evidence": item, "kind": kind, "problem": problem, "notes": notes, "facts": facts, "signs": found, "findings": created},
                     indent=2, ensure_ascii=False).encode("utf-8", "replace")
    report_path.write_bytes(raw)
    case.custody.record("analysis_finished", {"evidence_id": evidence_id, "addon": addon, "findings": created,
                                              "outputs": {report_path.name: {"sha256": hashlib.sha256(raw).hexdigest()}}})
    return {"report_path": str(report_path), "findings": created, "summary_text": "\n".join(lines), "attention": None, "warnings": []}


def _look(path) -> tuple:
    with open(path, "rb") as handle:
        head = handle.read(4096)
    if disk_kind(head):
        source = ewf.EwfSource(path) if ewf.kind(head[:8]) else None
        try:
            with ImageReader(path, source=source, read_budget=1 << 62, seconds=SECONDS) as reader:
                return ("disk image", *cover.image_checks(reader))
        finally:
            if source:
                source.close()
    if head[:8] != b"ElfFile\0" and head[:4] != b"regf" and head[:3] != b"MAM" and head[4:8] != b"SCCA":
        return None, [], [], {}
    if path.stat().st_size > MAX_FILE:
        raise regf.NotReadable(f"the file is larger than {MAX_FILE // (1024 * 1024)} MiB")
    data = path.read_bytes()
    if head[:8] == b"ElfFile\0":
        log = evtx.read(data)
        return "event log", cover.log_checks(log), log.notes, {"events": len(log.events)}
    if head[:4] == b"regf":
        hive = regf.Hive(data)
        which = traces.kind(hive.root)
        if which not in ("SYSTEM", "NTUSER"):
            return None, [], [], {}
        found = cover.system_checks(hive.root) if which == "SYSTEM" else cover.user_checks(hive.root)
        return f"{which} registry file", found, hive.notes, {}
    card = prefetch.read(data)
    return "Prefetch file", cover.prefetch_checks(card), card.notes, {}
