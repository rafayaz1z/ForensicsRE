"""The rule table of the chat helper (Stage 3, checkpoint 3h). No AI, no network; reads only.

Analogy: a signpost table. Each row says "if you see this sign, this guide explains it and this add-on can look
further". The rows come from three places, and every suggestion keeps the exact sign that caused it:
  1. guides (forensicsre/helper/guides.py): a guide whose trigger matches a finding (or an evidence type) is shown,
     and the add-ons in its "suggests" list are suggested with that trigger and finding id;
  2. add-on manifests (addons/*/addon.json, "suggests_for"): a finding tag or an evidence type in that list suggests
     the add-on. Two fixed mappings: the summary tags "pe" / "elf" mean "pe_program" / "elf_program", and the
     attention tags "attention:high" / "attention:medium" mean "suspicious_finding" only on a finding that also has a program tag
     (pe, elf, ...; session 2026-12-13b: never for pictures or disk images);
  3. an add-on that already produced findings in this case is not suggested again (it is listed as already run).
Evidence types: a picture (Stage 2b) or a disk or volume image (Stage 4a) is recognised from its first bytes
(content_type), read only; since gui2-27 also registry hives, event logs, Prefetch files, shortcuts, Chrome and Edge
history, Nmap XML files and .NET programs (artifact_kind); since 1.1 also jump lists and Recycle Bin records.
Risk wording is the helper's own (tool text). Names and descriptions come from the manifests (module text) and pass
the report's verdict-word check; a description that fails it is withheld, never shown as the tool's words.
"""
from __future__ import annotations

from ..core import addons as addons_mod
from ..engines.disk import disk_kind
from ..engines.image import detect
from ..engines.net.capture import kind as capture_kind
from ..report.honesty import verdict_words
from .guides import evidence_matches, finding_matches

KIND_TO_TYPE = {"pe": "pe_program", "elf": "elf_program"}
SUSPICIOUS_TAGS = ("attention:high", "attention:medium")
SUSPICIOUS_TYPE = "suspicious_finding"
# Session 2026-12-13b (G39 point 10): an attention tag means "suspicious_finding" (which suggests running the sample in
# the Safe Run Box) only on a finding that is itself about a program. A picture or a disk image with the same level is
# never a sample to run.
PROGRAM_TAGS = ("pe", "elf", "macho", "dotnet", "script")
HEAD_BYTES = 2048                  # 64 for pictures; 1,024 for an MBR or GPT header (Stage 4a); 2,048 for an ext superblock (2026-12-14b)
CHOICES = "Run it / Install it first / Not now"
DEFAULT_RISK = "Reads copies of the evidence only; it does not change the evidence."
RISK = {
    "safe_run_box": ("Runs the sample inside an isolated virtual machine; it must never run on this computer or on the "
                     "computer that holds the evidence, and some samples hide what they do in a sandbox."),
    "live_response": "Collects data from a running computer, which changes that computer a little.",
    "memory": DEFAULT_RISK + " Memory copies can be very large.",
    "network": DEFAULT_RISK,
}
STATUS_TEXT = {
    "complete": "complete",
    "partial": "partial (built, with the limits listed in docs/GAPS.md)",
    "planned": "planned (not built yet, so Run it and Install it first are not possible yet)",
    "reserved": "reserved (an empty place for later; nothing can run)",
    "open": "open slot (needs an outside program; nothing is bundled)",
}


def load_addons(root) -> dict:
    """{add-on id: {"name", "description", "status", "suggests_for", "origin": "module", "withheld"}} from the
    manifests. Unreadable manifests are left out (the Coverage Board reports them)."""
    out = {}
    for data in addons_mod.list_addons(root):
        if "error" in data or not isinstance(data.get("id"), str):
            continue
        name = data.get("name") if isinstance(data.get("name"), str) else data["id"]
        desc = data.get("description") if isinstance(data.get("description"), str) else ""
        short = data.get("short")               # one sentence for the chat; the Board shows the full description
        if isinstance(short, str) and short.strip():
            desc = short
        withheld = bool(verdict_words(name) or verdict_words(desc) or not desc.strip())
        sf = data.get("suggests_for") if isinstance(data.get("suggests_for"), list) else []
        out[data["id"]] = {"id": data["id"], "name": name, "description": desc, "status": data.get("status"),
                           "suggests_for": [s for s in sf if isinstance(s, str)], "origin": "module",
                           "withheld": withheld}
    return out


def content_type(ev) -> str | None:
    """The evidence type for the rule table (Stage 2b). The evidence register records "unidentified" until the
    Evidence identifier exists; for such an item the first HEAD_BYTES of the file are read (read only, never written)
    and a picture found by content (forensicsre/engines/image/detect.py, never by name) is type "picture"; an MBR
    or GPT is "disk_image", a filesystem boot sector without a table "volume_image" (engines/disk); a pcap or
    pcapng recording is "pcap" (engines/net, branch net-01). Any read
    problem leaves the recorded type unchanged."""
    t = ev.get("type")
    if t != "unidentified" or not isinstance(ev.get("path"), str):
        return t
    try:
        with open(ev["path"], "rb") as handle:
            head = handle.read(HEAD_BYTES)
    except OSError:
        return t
    if detect.category(detect.detect(head[:64])) == "image":
        return "picture"
    if capture_kind(head):
        return "pcap"
    return disk_kind(head) or artifact_kind(ev["path"], head) or t


# gui2-27 (scenario test): the files the Windows Activity, Web Activity, Vulnerability Check and Code Viewer add-ons
# read, recognised by the same first bytes their own readers check (never by name), so the rule table suggests the
# add-on the demo guide uses. Nothing here reads more than the SQLite schema pages or (for an MZ file) the PE headers.
LNK_MAGIC = b"L\0\0\0" + bytes.fromhex("0114020000000000c000000000000046")       # engines/windows/lnk.py MAGIC
MAX_PE_READ = 32 * 1024 * 1024
MAX_SCHEMA_PAGES = 64


def artifact_kind(path, head: bytes) -> str | None:
    """registry_hive, event_log, prefetch_file, shortcut_file, jump_list, recycle_bin, browser_history, nmap_xml or
    dotnet_program, or None.
    Read only; any read or parse problem gives None (the type stays as it was)."""
    if head[:4] == b"regf":                                           # engines/windows/regf.py
        return "registry_hive"
    if head[:8] == b"ElfFile\0":                                      # engines/windows/evtx.py
        return "event_log"
    if head[:4] == b"MAM\x04" or head[4:8] == b"SCCA":                 # engines/windows/prefetch.py
        return "prefetch_file"
    if head[:20] == LNK_MAGIC:
        return "shortcut_file"
    try:
        kind = _explorer_record(path, head)
    except Exception:  # noqa: BLE001 - a damaged file keeps the type it had; the add-on itself says what is wrong
        return None
    if kind:
        return kind
    if b"<nmaprun" in head:                                           # engines/scan/nmap.py: the root element
        return "nmap_xml"
    try:
        if head[:16] == b"SQLite format 3\0" and _chromium_history(path, head):
            return "browser_history"
        if head[:2] == b"MZ" and _dotnet(path):
            return "dotnet_program"
    except (OSError, ValueError, IndexError, MemoryError):
        return None
    return None


def _explorer_record(path, head: bytes) -> str | None:
    """jump_list or recycle_bin, with the checks of engines/windows/jumplist.py and recycle.py, in the order of the
    Windows Activity add-on: an empty custom jump list begins like a Recycle Bin record. The whole file is read
    (bounded), and only when its first bytes allow one of the two."""
    from ..engines.document.ole import MAGIC as OLE_MAGIC, Ole
    from ..engines.windows import jumplist, recycle
    ole = head[:8] == OLE_MAGIC
    custom = head[:4] == b"\2\0\0\0" and head[8:12] == bytes(4)
    record = head[:8] in (b"\x01" + bytes(7), b"\x02" + bytes(7))
    if not (ole or custom or record):
        return None
    with open(path, "rb") as fh:
        data = fh.read(MAX_PE_READ + 1)
    if len(data) > MAX_PE_READ:
        return None
    if ole:                                                     # an Office file is an OLE file too: it needs a DestList
        card = Ole(data).find("DestList")
        return "jump_list" if card and not card["is_storage"] else None
    if jumplist.looks_like(data):
        return "jump_list"
    return "recycle_bin" if recycle.looks_like(data) else None


def _chromium_history(path, head: bytes) -> bool:
    """True when the SQLite schema (the sqlite_master table, read page by page from its own b-tree, at most
    MAX_SCHEMA_PAGES pages) creates the tables urls and visits, which engines/web/chromium.py reads."""
    import re
    size = int.from_bytes(head[16:18], "big")
    size = 65536 if size == 1 else size
    if size < 512 or size & (size - 1):
        return False
    text, todo, seen = b"", [1], set()
    with open(path, "rb") as fh:
        while todo and len(seen) < MAX_SCHEMA_PAGES:
            n = todo.pop(0)
            if n in seen or n < 1:
                continue
            seen.add(n)
            fh.seek((n - 1) * size)
            page = fh.read(size)
            at = 100 if n == 1 else 0
            if len(page) < at + 12:
                break
            kind, cells = page[at], int.from_bytes(page[at + 3:at + 5], "big")
            if kind == 0x0D:
                text += page
            elif kind == 0x05:
                for i in range(cells):
                    ptr = int.from_bytes(page[at + 12 + 2 * i:at + 14 + 2 * i], "big")
                    todo.append(int.from_bytes(page[ptr:ptr + 4], "big"))
                todo.append(int.from_bytes(page[at + 8:at + 12], "big"))
    return all(re.search(rb'CREATE TABLE\s+["`\[]?' + name + rb'["`\]]?\s*\(', text)
               for name in (b"urls", b"visits"))


def _dotnet(path) -> bool:
    """True for a PE file with a valid CLR (.NET) header, as engines/binary/pe.py checks it (a fake one is False)."""
    from ..engines.binary import pe
    with open(path, "rb") as fh:
        data = fh.read(MAX_PE_READ)
    try:
        return bool((pe.parse(data).get("clr") or {}).get("valid"))
    except Exception:  # noqa: BLE001 - the parser says "could not parse" its own way; here it only means "not .NET"
        return False


def addons_for_type(kind, addons: dict) -> list:
    """The add-ons whose manifest lists this evidence type in "suggests_for" (row 2 of the rule table, for one item;
    match_case names each add-on once per case). Order: the order of load_addons."""
    return [aid for aid, a in addons.items() if kind and kind in a["suggests_for"]] if kind else []


def _view(f) -> dict:
    return {"id": f.id, "tags": [t for t in (f.tags or []) if isinstance(t, str)],
            "title": f.title if isinstance(f.title, str) else "", "source": f.source, "evidence_id": f.evidence_id}


def match_case(findings, evidence, guides, addons) -> dict:
    """The rule table applied to a case. Returns {"guides", "suggestions", "already_run"}; reads only."""
    views = [_view(f) for f in findings]
    guide_hits = []
    kinds = None                                            # read once for each item, not once for each guide
    for g in guides:
        hit = None
        for v in views:
            cond = finding_matches(g["trigger"], v)
            if cond:
                hit = {"id": g["id"], "guide": g, "condition": cond, "finding_id": v["id"]}
                break
        if hit is None:
            if kinds is None:
                kinds = [(ev, content_type(ev)) for ev in evidence]
            for ev, kind in kinds:
                cond = evidence_matches(g["trigger"], kind)
                if cond:
                    hit = {"id": g["id"], "guide": g, "condition": cond, "evidence_id": ev.get("id")}
                    break
        if hit:
            guide_hits.append(hit)
    replaced = {r for h in guide_hits for r in h["guide"].get("replaces", [])}      # a more exact guide matched
    guide_hits = [h for h in guide_hits if h["id"] not in replaced]

    ran = {}
    for v in views:
        if v["source"] in addons:
            ran.setdefault(v["source"], []).append(v["id"])
    suggestions, already = [], {}

    def add(aid, cond, via, finding_id=None, evidence_id=None):
        if aid not in addons or any(s["addon"] == aid for s in suggestions):
            return
        if aid in ran:
            already[aid] = ran[aid]
            return
        a = addons[aid]
        suggestions.append({"addon": aid, "name": a["name"], "status": a["status"], "condition": cond,
                            "trigger": f"{cond[0]} {cond[1]}", "via": via, "finding_id": finding_id,
                            "evidence_id": evidence_id, "what": a["description"], "withheld": a["withheld"],
                            "risk": RISK.get(aid, DEFAULT_RISK), "choices": CHOICES})

    for h in guide_hits:
        for aid in h["guide"]["suggests"]:
            add(aid, h["condition"], f"guide {h['id']}", h.get("finding_id"), h.get("evidence_id"))
    for v in views:
        for tag in v["tags"]:
            words = {tag}
            if tag in KIND_TO_TYPE:
                words.add(KIND_TO_TYPE[tag])
            if tag in SUSPICIOUS_TAGS and any(p in v["tags"] for p in PROGRAM_TAGS):
                words.add(SUSPICIOUS_TYPE)
            for aid, a in addons.items():
                for want in a["suggests_for"]:
                    if want in words:
                        add(aid, ("finding tag", tag), f"suggests_for {want}", finding_id=v["id"])
    for ev in evidence:
        t = content_type(ev)
        for aid, a in addons.items():
            if isinstance(t, str) and t in a["suggests_for"]:
                add(aid, ("evidence type", t), f"suggests_for {t}", evidence_id=ev.get("id"))
    return {"guides": guide_hits, "suggestions": suggestions, "already_run": already}
