"""Guides (playbooks) for the chat helper (Stage 3, checkpoint 3g).

Analogy: a binder of checklists. Each page says when to open it (the trigger), what the sign means, what to do next,
which add-ons can help, words to learn and the limits. The binder is checked page by page before it is used; a page
that is torn, has unknown boxes or uses verdict words is not used, and the whole binder is refused with the reason.
Nothing is guessed or repaired.

File: packs/guide_packs/<pack>/guides.json, format "forensicsre-guides/1" (machine-readable version of
docs/GUIDE_FORMAT.md):
    {"format": "forensicsre-guides/1",
     "guides": [{"id", "title", "trigger", "meaning", "next_steps", "suggests", "teaching", "limits", "example"}]}
  * trigger: an object with one or more of "finding_tags" (exact tag), "finding_tag_prefixes", "title_words" (whole
    words or phrases in a finding title, any case) and "evidence_types" (the evidence register's "type");
    optional "requires_tags" (session 2026-12-13): a finding matches only if it ALSO has at least one of these tags
    (for example malware-triage needs "pe" or "elf", so a picture's attention tag never opens it); it is not a
    condition on its own, so a trigger needs at least one other condition;
  * example: the known trigger example, {"finding": {"tags", "title", "severity", "source"?}} or
    {"evidence_type": "..."}; it must match the guide's own trigger, so every guide is proven to be reachable;
  * replaces (optional, 2026-12-18): ids of more general guides that are not shown when this guide matches;
  * suggests: add-on ids that exist in addons/<id>/addon.json;
  * every text passes honesty.verdict_words (no "safe", "clean", "malicious", "proves" ...); no control or hidden
    characters; length limits (G-limits below).
The guide pack's version is its pack.json version, which the pack manager records in every custody entry and report.
load_all() reads every installed guide pack: starter-guides first (broken: GuideError, no guide is used), then the
others by name; a broken one, or one that repeats a guide id, is left out and reported.
Reads only; never writes.
"""
from __future__ import annotations

import json
import re
import unicodedata
from pathlib import Path

from ..core import packs as packs_mod
from ..report.honesty import verdict_words

FORMAT = "forensicsre-guides/1"
GUIDES_FILE = "guides.json"
PACK_ID = "starter-guides"
OPTIONAL_FIELDS = ("replaces",)
FIELDS = ("id", "title", "trigger", "meaning", "next_steps", "suggests", "teaching", "limits", "example")
TRIGGER_KEYS = ("finding_tags", "finding_tag_prefixes", "title_words", "evidence_types", "requires_tags")
CONDITION_KEYS = ("finding_tags", "finding_tag_prefixes", "title_words", "evidence_types")
SEVERITIES = ("info", "low", "medium", "high", "critical")
ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{1,63}")
ADDON_ID_RE = re.compile(r"[a-z0-9_]{2,64}")
MAX_FILE = 1024 * 1024          # bytes
MAX_TEXT = 1000                 # characters in one text field
MAX_ITEMS = 30                  # items in one list
MAX_GUIDES = 200


class GuideError(ValueError):
    """The guide file is refused. .problems lists every reason (a guide id or position, and what is wrong)."""

    def __init__(self, path, problems):
        self.path = path
        self.problems = list(problems)
        super().__init__(f"guide file {Path(path).name} refused: " + "; ".join(self.problems[:5])
                         + (f" (and {len(self.problems) - 5} more)" if len(self.problems) > 5 else ""))


def _hidden(text: str) -> bool:
    return any(unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Cn") for c in text)


def _text(where, value, problems, field):
    if not isinstance(value, str) or not value.strip():
        problems.append(f"{where}: {field} must be a non-empty text")
        return
    if len(value) > MAX_TEXT:
        problems.append(f"{where}: {field} is longer than {MAX_TEXT} characters")
    if _hidden(value):
        problems.append(f"{where}: {field} contains a control or hidden character")
    words = verdict_words(value)
    if words:
        problems.append(f"{where}: {field} uses verdict words {words}")


def _text_list(where, value, problems, field, minimum=1):
    if not isinstance(value, list) or not (minimum <= len(value) <= MAX_ITEMS):
        problems.append(f"{where}: {field} must be a list of {minimum} to {MAX_ITEMS} texts")
        return
    for i, item in enumerate(value):
        _text(where, item, problems, f"{field}[{i + 1}]")


def finding_matches(trigger: dict, finding: dict):
    """The trigger condition that matches a finding ({"tags", "title"}) as (label, value), or None. The value is the
    guide's own word (never text from the finding), so the helper can print it as module text."""
    tags = [t for t in (finding.get("tags") or []) if isinstance(t, str)]
    title = finding.get("title") if isinstance(finding.get("title"), str) else ""
    required = trigger.get("requires_tags")
    if required and not any(t in tags for t in required):
        return None
    for tag in trigger.get("finding_tags", []):
        if tag in tags:
            return ("finding tag", tag)
    for prefix in trigger.get("finding_tag_prefixes", []):
        for tag in tags:
            if tag.startswith(prefix):
                return ("finding tag starting with", prefix)
    for word in trigger.get("title_words", []):
        if re.search(r"(?<!\w)" + re.escape(word) + r"(?!\w)", title, re.IGNORECASE):
            return ("words in the finding title", word)
    return None


def evidence_matches(trigger: dict, evidence_type):
    """("evidence type", type) when the evidence type is one of the trigger's evidence types, else None."""
    if isinstance(evidence_type, str) and evidence_type in trigger.get("evidence_types", []):
        return ("evidence type", evidence_type)
    return None


def _check_trigger(where, trig, problems):
    if not isinstance(trig, dict) or not trig:
        problems.append(f"{where}: trigger must be an object with at least one condition")
        return False
    unknown = sorted(set(trig) - set(TRIGGER_KEYS))
    if unknown:
        problems.append(f"{where}: trigger has unknown conditions {unknown}")
    ok = True
    if not any(k in trig for k in CONDITION_KEYS):
        problems.append(f"{where}: trigger needs at least one condition besides requires_tags")
        ok = False
    if "requires_tags" in trig and any(k in trig for k in CONDITION_KEYS) and \
            not any(k in trig for k in ("finding_tags", "finding_tag_prefixes", "title_words")):
        problems.append(f"{where}: requires_tags applies to findings only and needs a finding condition")
        ok = False
    for key in TRIGGER_KEYS:
        if key in trig:
            vals = trig[key]
            if not (isinstance(vals, list) and 1 <= len(vals) <= MAX_ITEMS
                    and all(isinstance(v, str) and v.strip() and len(v) <= 100 and not _hidden(v) for v in vals)):
                problems.append(f"{where}: trigger {key} must be a list of 1 to {MAX_ITEMS} short texts")
                ok = False
    return ok and not unknown


def _check_example(where, example, trig, problems):
    if not isinstance(example, dict) or len(example) != 1 or not (set(example) <= {"finding", "evidence_type"}):
        problems.append(f"{where}: example must be {{\"finding\": {{...}}}} or {{\"evidence_type\": \"...\"}} "
                        "(the known trigger example)")
        return
    if "evidence_type" in example:
        if not evidence_matches(trig, example["evidence_type"]):
            problems.append(f"{where}: the trigger example does not match the guide's own trigger")
        return
    f = example["finding"]
    if not isinstance(f, dict) or set(f) - {"tags", "title", "severity", "source"} or \
            not isinstance(f.get("tags"), list) or not all(isinstance(t, str) for t in f["tags"]) or \
            not isinstance(f.get("title"), str) or f.get("severity") not in SEVERITIES:
        problems.append(f"{where}: example finding needs tags (list), title (text) and severity ({', '.join(SEVERITIES)})")
        return
    if not finding_matches(trig, f):
        problems.append(f"{where}: the trigger example does not match the guide's own trigger")


def check_guides(data, known_addons=None) -> list:
    """Every problem in parsed guide data (a list of texts; empty means accepted)."""
    problems = []
    if not isinstance(data, dict) or set(data) != {"format", "guides"}:
        return ['the file must be an object with exactly the keys "format" and "guides"']
    if data["format"] != FORMAT:
        problems.append(f'format must be "{FORMAT}"')
    guides = data["guides"]
    if not isinstance(guides, list) or not (1 <= len(guides) <= MAX_GUIDES):
        return problems + [f"guides must be a list of 1 to {MAX_GUIDES} guides"]
    seen = set()
    for n, g in enumerate(guides, start=1):
        where = f"guide {n}"
        if not isinstance(g, dict):
            problems.append(f"{where}: must be an object")
            continue
        if isinstance(g.get("id"), str) and ID_RE.fullmatch(g["id"]):
            where = f"guide {n} ({g['id']})"
            if g["id"] in seen:
                problems.append(f"{where}: duplicate id")
            seen.add(g["id"])
        else:
            problems.append(f"{where}: id must be lowercase letters, numbers and - (2 to 64 characters)")
        missing = [k for k in FIELDS if k not in g]
        unknown = sorted(set(g) - set(FIELDS) - set(OPTIONAL_FIELDS))
        if missing:
            problems.append(f"{where}: missing fields {missing}")
        if unknown:
            problems.append(f"{where}: unknown fields {unknown}")
        if missing:
            continue
        _text(where, g["title"], problems, "title")
        _text(where, g["meaning"], problems, "meaning")
        _text_list(where, g["next_steps"], problems, "next_steps")
        _text_list(where, g["limits"], problems, "limits")
        rep = g.get("replaces", ["none"])
        if not isinstance(rep, list) or not (1 <= len(rep) <= MAX_ITEMS) or \
                not all(isinstance(r, str) and ID_RE.fullmatch(r) for r in rep):
            problems.append(f"{where}: replaces must be a list of 1 to {MAX_ITEMS} guide ids")
        sug = g["suggests"]
        if not isinstance(sug, list) or len(sug) > MAX_ITEMS or \
                not all(isinstance(s, str) and ADDON_ID_RE.fullmatch(s) for s in sug):
            problems.append(f"{where}: suggests must be a list of add-on ids")
        elif known_addons is not None:
            for s in sug:
                if s not in known_addons:
                    problems.append(f"{where}: suggests an unknown add-on {s!r}")
        teach = g["teaching"]
        if not isinstance(teach, list) or len(teach) > MAX_ITEMS:
            problems.append(f"{where}: teaching must be a list of {{term, meaning}}")
        else:
            for i, t in enumerate(teach, start=1):
                if not isinstance(t, dict) or set(t) != {"term", "meaning"}:
                    problems.append(f"{where}: teaching[{i}] must have exactly term and meaning")
                    continue
                _text(where, t["term"], problems, f"teaching[{i}] term")
                _text(where, t["meaning"], problems, f"teaching[{i}] meaning")
        if _check_trigger(where, g["trigger"], problems):
            _check_example(where, g["example"], g["trigger"], problems)
    return problems


def known_addon_ids(root) -> set:
    base = Path(root) / "addons"
    return {p.parent.name for p in base.glob("*/addon.json")} if base.is_dir() else set()


def load_guide_file(path, known_addons=None) -> list:
    """Read and check one guide file. Returns the list of guides; raises GuideError (never guesses or repairs)."""
    path = Path(path)
    try:
        size = path.stat().st_size
        if size > MAX_FILE:
            raise GuideError(path, [f"the file is larger than {MAX_FILE} bytes"])
        raw = path.read_bytes()
    except OSError as exc:
        raise GuideError(path, [f"could not read the file: {exc}"])
    if len(raw) > MAX_FILE:
        raise GuideError(path, [f"the file is larger than {MAX_FILE} bytes"])
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise GuideError(path, [f"not UTF-8 text (byte {exc.start})"])
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except ValueError as exc:
        raise GuideError(path, [f"not valid JSON: {exc}"])
    problems = check_guides(data, known_addons)
    if problems:
        raise GuideError(path, problems)
    return data["guides"]


def _no_duplicate_keys(pairs):
    keys = [k for k, _ in pairs]
    dup = sorted({k for k in keys if keys.count(k) > 1})
    if dup:
        raise ValueError(f"duplicate keys {dup}")
    return dict(pairs)


def load_pack(root, pack_id: str = PACK_ID) -> dict:
    """The installed guide pack: {"id", "version", "guides"}. Raises GuideError if the pack or its guides are broken."""
    root = Path(root)
    folder = root / "packs" / packs_mod.PACK_TYPES["guide"] / pack_id
    manifest = folder / "pack.json"
    try:
        meta = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GuideError(manifest, [f"could not read the pack manifest: {exc}"])
    problems = packs_mod.validate_manifest(meta) if isinstance(meta, dict) else ["pack.json is not an object"]
    if not problems and meta.get("type") != "guide":
        problems.append("pack type is not guide")
    if problems:
        raise GuideError(manifest, problems)
    guides = load_guide_file(folder / GUIDES_FILE, known_addon_ids(root))
    return {"id": meta["id"], "version": meta["version"], "guides": guides}


def load_all(root) -> tuple:
    """([pack, ...], [GuideError, ...]): starter-guides first, then the other guide packs in order of name."""
    packs, problems = [load_pack(root)], []
    folder = Path(root) / "packs" / packs_mod.PACK_TYPES["guide"]
    seen = {g["id"] for g in packs[0]["guides"]}
    for sub in sorted(p.name for p in folder.iterdir() if p.name != PACK_ID and (p / "pack.json").is_file()):
        try:
            pack = load_pack(root, sub)
            twice = sorted(seen & {g["id"] for g in pack["guides"]})
            if twice:
                raise GuideError(folder / sub / GUIDES_FILE, [f"guide ids {twice} are already in another pack"])
        except GuideError as exc:
            problems.append(exc)
            continue
        seen |= {g["id"] for g in pack["guides"]}
        packs.append(pack)
    return packs, problems
