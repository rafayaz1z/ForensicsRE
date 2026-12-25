"""Accuracy Scoring add-on (demo build item 3, 2026-12-14): planted versus found, and tool against tool.

Analogy: the ground truth is the answer key written before the exam; each tool's found list is an answer sheet.
This add-on marks every sheet against the same key and lays two sheets side by side. It never sits the exam itself:
it runs no other tool. Another tool's answers come in a file made outside ForensicsRE (for Sleuth Kit by the lab
script lab/tsk_compare.py), and the sheet says so.

Steps (`run.py score --case ID --evidence E001 --truth GT.json [--compare "Name=FOUND.json" ...]`):
  1. Read the ground truth and every other found list strictly (docs/GROUND_TRUTH_FORMAT.md); a broken file is
     refused whole. The ground truth must name the evidence's own SHA-256.
  2. Build ForensicsRE's found list from the latest disk add-on work files of that evidence, after checking each
     file's SHA-256 against the analysis_finished custody entry (a changed work file refuses the scoring).
  3. Score every tool against the truth, and ForensicsRE against every other tool (the other tool as reference).
  4. Copy the inputs into the work folder byte for byte, write the result (JSON) and the comparison sheet
     (Markdown), add one finding and one accuracy_scored custody entry with every SHA-256.
Standard library only.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from forensicsre import TOOL_NAME, __version__

ADDON_ID = "accuracy_scoring"
TRUTH_FORMAT = "forensicsre-groundtruth/1"
FOUND_FORMAT = "forensicsre-found/1"
MAX_TRUTH_BYTES = 4 * 1024 * 1024
MAX_FOUND_BYTES = 256 * 1024 * 1024
MAX_TRUTH_ITEMS = 100_000
MAX_FOUND_ITEMS = 2_000_000
MAX_LISTED = 200
KINDS = ("file", "deleted_file", "carve")
TRUTH_KINDS = KINDS + ("indicator",)          # 0.2.0: planted actions scored against the case's findings
TYPES = ("file", "folder", "carved")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,39}$")
FAT_FS = re.compile(r"^FAT", re.IGNORECASE)


def not_checked(used: dict, others: int, carve_planted: int) -> list:
    """The list for this scoring. used: from found_from_case(); others: number of --compare lists; carve_planted:
    carved files in the ground truth."""
    vol = used["volumes"]
    out = ["only items listed in the ground truth were scored; other items a tool found were counted, not judged",
           "the other tools' results were read from files made outside ForensicsRE; ForensicsRE did not run those tools "
           "and checked only the file format and the image fingerprint they name" if others else
           "no other tool's results were given, so nothing was compared with another tool"]
    if carve_planted and used["carving"] != "run":
        out.append(f"{carve_planted} planted carved files were not looked for (carving was not run in the disk analysis)")
    if vol["ntfs"]:
        out.append("NTFS compressed or encrypted files are not read by ForensicsRE (gap G41), so their hashes are not "
                   "compared; deleted NTFS files are hashed from the clusters their record still names, which may have "
                   "been reused")
    kinds = " and ".join(k for k, n in (("FAT", vol["fat"]), ("ext", vol["ext"])) if n)
    if kinds:
        out.append(f"deleted files on {kinds} are matched by path only; their content is not read from the folder entry "
                   "(gaps G40, G47)")
    return out


# ----- reading the two formats ---------------------------------------------------------------------------------------
def _read_json(path, limit: int, what: str):
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"{what}: not a file: {p}")
    raw = p.read_bytes()
    if len(raw) > limit:
        raise ValueError(f"{what}: larger than {limit:,} bytes")
    try:
        return json.loads(raw.decode("utf-8")), raw
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{what}: not UTF-8 JSON ({exc})") from None


def _int(v, what, minimum=0):
    if isinstance(v, bool) or not isinstance(v, int) or v < minimum:
        raise ValueError(f"{what} must be a whole number of at least {minimum}")
    return v


def _sha(v, what, allow_none=False):
    if v is None and allow_none:
        return None
    if not isinstance(v, str) or not SHA_RE.match(v):
        raise ValueError(f"{what} must be 64 lower-case hex characters")
    return v


def _text(v, what, limit=4096):
    if not isinstance(v, str) or not v or len(v) > limit:
        raise ValueError(f"{what} must be text of 1 to {limit} characters")
    if any(ord(c) < 32 or ord(c) == 127 for c in v):
        raise ValueError(f"{what} holds a control character")
    return v


def _path(v, what):
    _text(v, what)
    if not v.startswith("/"):
        raise ValueError(f"{what} must start with /")
    return v


def _fields(obj, required, optional, what):
    if not isinstance(obj, dict):
        raise ValueError(f"{what} must be an object")
    missing = [k for k in required if k not in obj]
    unknown = [k for k in obj if k not in required and k not in optional]
    if missing or unknown:
        raise ValueError(f"{what}: missing fields {missing}, unknown fields {unknown}")


def check_truth(t: dict) -> dict:
    _fields(t, ("format", "image", "volumes", "items"), ("built_by",), "ground truth")
    if t["format"] != TRUTH_FORMAT:
        raise ValueError(f"ground truth: format is {t['format']!r}, not {TRUTH_FORMAT!r}")
    _fields(t["image"], ("name", "size", "sha256"), (), "ground truth image")
    _text(t["image"]["name"], "ground truth image name", 255)
    _int(t["image"]["size"], "ground truth image size")
    _sha(t["image"]["sha256"], "ground truth image sha256")
    if "built_by" in t:
        _text(t["built_by"], "ground truth built_by")
    if not isinstance(t["volumes"], list) or not isinstance(t["items"], list):
        raise ValueError("ground truth: volumes and items must be lists")
    if len(t["items"]) > MAX_TRUTH_ITEMS:
        raise ValueError(f"ground truth: more than {MAX_TRUTH_ITEMS:,} items")
    vols = {}
    for i, v in enumerate(t["volumes"]):
        _fields(v, ("id", "start", "fs"), (), f"ground truth volume {i + 1}")
        _text(v["id"], f"volume {i + 1} id", 40)
        _int(v["start"], f"volume {v['id']} start")
        _text(v["fs"], f"volume {v['id']} fs", 40)
        if v["id"] in vols:
            raise ValueError(f"ground truth: volume id {v['id']!r} is used twice")
        vols[v["id"]] = v
    ids = set()
    for i, it in enumerate(t["items"]):
        what = f"ground truth item {i + 1}"
        if not isinstance(it, dict) or it.get("kind") not in TRUTH_KINDS:
            raise ValueError(f"{what}: kind must be one of {', '.join(TRUTH_KINDS)}")
        if it["kind"] == "indicator":
            _fields(it, ("id", "kind", "tag"), ("mentions", "label"), what)
            _text(it["tag"], f"{what} tag", 80)
            if "mentions" in it and (not isinstance(it["mentions"], list) or len(it["mentions"]) > 20):
                raise ValueError(f"{what}: mentions must be a list of at most 20 texts")
            for m in it.get("mentions", []):
                _text(m, f"{what} mention")
            if "label" in it:
                _text(it["label"], f"{what} label", 200)
            _text(it["id"], f"{what} id", 40)
            if it["id"] in ids:
                raise ValueError(f"ground truth: item id {it['id']!r} is used twice")
            ids.add(it["id"])
            continue
        if it["kind"] == "carve":
            _fields(it, ("id", "kind", "offset", "size", "sha256"), (), what)
            _int(it["offset"], f"{what} offset")
        else:
            _fields(it, ("id", "kind", "volume", "path", "size", "sha256"), (), what)
            if it["volume"] not in vols:
                raise ValueError(f"{what}: volume {it['volume']!r} is not in the volumes list")
            _path(it["path"], f"{what} path")
        _text(it["id"], f"{what} id", 40)
        _int(it["size"], f"{what} size")
        _sha(it["sha256"], f"{what} sha256")
        if it["id"] in ids:
            raise ValueError(f"ground truth: item id {it['id']!r} is used twice")
        ids.add(it["id"])
    return t


def check_found(f: dict) -> dict:
    _fields(f, ("format", "tool", "image_sha256", "items"), (), "found list")
    if f["format"] != FOUND_FORMAT:
        raise ValueError(f"found list: format is {f['format']!r}, not {FOUND_FORMAT!r}")
    _fields(f["tool"], ("name", "version"), (), "found list tool")
    _text(f["tool"]["name"], "found list tool name", 80)
    _text(f["tool"]["version"], "found list tool version", 80)
    _sha(f["image_sha256"], "found list image_sha256")
    if not isinstance(f["items"], list) or len(f["items"]) > MAX_FOUND_ITEMS:
        raise ValueError(f"found list: items must be a list of at most {MAX_FOUND_ITEMS:,}")
    for i, it in enumerate(f["items"]):
        what = f"found item {i + 1}"
        _fields(it, ("volume_start", "path", "type", "deleted", "size", "sha256"), ("offset",), what)
        if it["type"] not in TYPES:
            raise ValueError(f"{what}: type must be one of {', '.join(TYPES)}")
        if not isinstance(it["deleted"], bool):
            raise ValueError(f"{what}: deleted must be true or false")
        if it["volume_start"] is not None:
            _int(it["volume_start"], f"{what} volume_start")
        if it["path"] is not None:
            _path(it["path"], f"{what} path")
        if it["size"] is not None:
            _int(it["size"], f"{what} size")
        _sha(it["sha256"], f"{what} sha256", allow_none=True)
        if it.get("offset") is not None:
            _int(it["offset"], f"{what} offset")
        if it["type"] == "carved" and it.get("offset") is None:
            raise ValueError(f"{what}: a carved item needs an offset")
    return f


def load_truth(path) -> dict:
    obj, _ = _read_json(path, MAX_TRUTH_BYTES, "ground truth")
    return check_truth(obj)


def load_found(path) -> dict:
    obj, _ = _read_json(path, MAX_FOUND_BYTES, "found list")
    return check_found(obj)


# ----- scoring ------------------------------------------------------------------------------------------------------
def _rest(name: str) -> str:
    return name[1:].casefold()


def _relaxed_key(vol, path):
    folder, _, name = path.rpartition("/")
    return (vol, folder.casefold(), _rest(name)) if name else None


def score(truth: dict, found: dict, findings=None) -> dict:
    """Score one found list against the ground truth. Per kind: planted, path_matched, hash_compared,
    hash_matched, size_matched, content_differs (= wrong: found with another hash), missed (ids); deleted files also
    first_character_lost; carve also attempted. "indicator" (0.2.0): planted, found, wrong, missed, attempted, scored
    against `findings` (objects with tags, title, detail); without findings it is not compared."""
    vols = {v["id"]: v for v in truth["volumes"]}
    files, deleted, relaxed, carved = {}, {}, {}, {}
    for it in found["items"]:
        if it["type"] == "carved":
            if it["sha256"]:
                carved.setdefault(it["sha256"], it)
            continue
        if it["path"] is None or it["volume_start"] is None:
            continue
        key = (it["volume_start"], it["path"])
        if it["deleted"]:
            deleted.setdefault(key, it)
            rk = _relaxed_key(*key)
            if rk:
                relaxed.setdefault(rk, it)
        elif it["type"] == "file":
            files.setdefault(key, it)
    out = {}
    for kind in KINDS:
        out[kind] = {"planted": 0, "path_matched": 0, "hash_compared": 0, "hash_matched": 0, "size_matched": 0,
                     "content_differs": [], "missed": []}
    out["deleted_file"]["first_character_lost"] = 0
    out["carve"]["attempted"] = any(it["type"] == "carved" for it in found["items"])
    ind = out["indicator"] = {"planted": 0, "found": 0, "found_ids": [], "wrong": [], "missed": [],
                              "attempted": findings is not None}
    for it in truth["items"]:
        if it["kind"] == "indicator":
            ind["planted"] += 1
            if findings is None:
                continue
            tagged = [f for f in findings if it["tag"] in (f.tags or [])]
            text = lambda f: f"{f.title}\n{f.detail or ''}"  # noqa: E731
            if any(all(m in text(f) for m in it.get("mentions", [])) for f in tagged):
                ind["found"] += 1
                ind["found_ids"].append(it["id"])
            elif tagged:
                ind["wrong"].append(it["id"])
            else:
                ind["missed"].append(it["id"])
            continue
        s = out[it["kind"]]
        s["planted"] += 1
        hit = None
        if it["kind"] == "carve":
            hit = carved.get(it["sha256"])
        else:
            vol = vols[it["volume"]]
            key = (vol["start"], it["path"])
            if it["kind"] == "file":
                hit = files.get(key)
            else:
                hit = deleted.get(key)
                if hit is None and FAT_FS.match(vol["fs"]):
                    hit = relaxed.get(_relaxed_key(*key))
                    if hit is not None:
                        s["first_character_lost"] += 1
                        hit = dict(hit, _relaxed=True)
        if hit is None:
            s["missed"].append(it["id"])
            continue
        if not hit.get("_relaxed"):
            s["path_matched"] += 1
        if hit.get("size") == it["size"]:
            s["size_matched"] += 1
        if hit.get("sha256"):
            s["hash_compared"] += 1
            if hit["sha256"] == it["sha256"]:
                s["hash_matched"] += 1
            else:
                s["content_differs"].append(it["id"])
    for kind in KINDS:
        s = out[kind]
        s["missed"] = s["missed"][:MAX_LISTED]
        s["content_differs"] = s["content_differs"][:MAX_LISTED]
        s["wrong"] = s["content_differs"]
    return out


def agreement(ours: dict, other: dict) -> dict:
    """ForensicsRE against another tool, the other tool as reference, only on the volumes ForensicsRE listed."""
    our_vols = {it["volume_start"] for it in ours["items"] if it["volume_start"] is not None}
    index = {}
    relaxed = {}
    for it in ours["items"]:
        if it["path"] is None or it["volume_start"] is None or it["type"] == "carved":
            continue
        cat = "deleted" if it["deleted"] else it["type"]
        index.setdefault((cat, it["volume_start"], it["path"]), it)
        if it["deleted"]:
            rk = _relaxed_key(it["volume_start"], it["path"])
            if rk:
                relaxed.setdefault(rk, it)
    out = {c: {"reference": 0, "path_matched": 0, "hash_compared": 0, "hash_matched": 0, "not_matched": [],
               "hash_differs": []} for c in ("file", "folder", "deleted")}
    out["deleted"]["first_character_lost"] = 0
    for it in other["items"]:
        if it["path"] is None or it["volume_start"] not in our_vols or it["type"] == "carved":
            continue
        cat = "deleted" if it["deleted"] else it["type"]
        s = out[cat]
        s["reference"] += 1
        mine = index.get((cat, it["volume_start"], it["path"]))
        if mine is None and cat == "deleted":
            rk = _relaxed_key(it["volume_start"], it["path"])
            mine = relaxed.get(rk) if rk else None
            if mine is not None:
                s["first_character_lost"] += 1
        elif mine is not None:
            s["path_matched"] += 1
        if mine is None:
            if len(s["not_matched"]) < MAX_LISTED:
                s["not_matched"].append(f"{it['volume_start']}:{it['path']}")
            continue
        if mine.get("sha256") and it.get("sha256"):
            s["hash_compared"] += 1
            if mine["sha256"] == it["sha256"]:
                s["hash_matched"] += 1
            elif len(s["hash_differs"]) < MAX_LISTED:
                s["hash_differs"].append(f"{it['volume_start']}:{it['path']}")
    keys = {(("deleted" if it["deleted"] else it["type"]), it["volume_start"], it["path"]) for it in other["items"]
            if it["path"] is not None and it["type"] != "carved"}
    out["ours_only"] = sum(1 for k in index if k not in keys)
    return out


# ----- ForensicsRE's own found list ----------------------------------------------------------------------------------
def _sha_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def found_from_case(case, evidence_id: str) -> tuple[dict, dict]:
    """ForensicsRE's found list from the latest disk work files of the evidence, each checked against the
    analysis_finished custody entry. Returns (found list, {work file name: sha256})."""
    item = next((e for e in case.evidence.all() if e["id"] == evidence_id), None)
    if item is None:
        raise ValueError(f"evidence {evidence_id} is not registered in case {case.case_id}")
    work = case.dir / "work"
    runs = sorted(work.glob(f"{evidence_id}-disk-[0-9][0-9][0-9].json")) if work.is_dir() else []
    if not runs:
        raise ValueError(f"no disk analysis of {evidence_id} yet: run 'run.py analyze --addon disk' first")
    main = runs[-1]
    logged = {}
    for e in case.custody.entries():
        d = e.get("detail") or {}
        if e.get("action") == "analysis_finished" and d.get("evidence_id") == evidence_id and \
                (d.get("addon") or {}).get("id") == "disk" and main.name in (d.get("outputs") or {}):
            logged = {k: v.get("sha256") for k, v in d["outputs"].items()}
    if not logged:
        raise ValueError(f"work file {main.name} has no analysis_finished custody entry")
    used = {}
    for name, digest in logged.items():
        p = work / name
        if not p.is_file() or _sha_file(p) != digest:
            raise ValueError(f"work file {name} has changed since it was logged (or is missing); scoring refused")
        used[name] = digest
    report = json.loads(main.read_text(encoding="utf-8"))
    items = []

    def listing(v):
        name = v.get("listing_file")
        if not name or name not in used:
            return None
        return json.loads((work / name).read_text(encoding="utf-8"))

    for v in report.get("fat_volumes") or []:
        data = listing(v) if v.get("read") else None
        for e in (data or {}).get("entries", []):
            items.append({"volume_start": v["base"], "path": e["path"], "type": "folder" if e.get("is_dir") else "file",
                          "deleted": bool(e.get("deleted")), "size": None if e.get("is_dir") else e.get("size"),
                          "sha256": e.get("sha256")})
    for v in report.get("ntfs_volumes") or []:
        for r in (listing(v) or {}).get("records", []):
            if not r.get("path") or r.get("base_record"):
                continue
            data_attr = next((a for a in r.get("attributes", []) if a.get("type") == "0x80"
                              and not a.get("stream_name")), None)
            size = r.get("content_size", data_attr.get("size") if data_attr else None)
            items.append({"volume_start": v["base"], "path": r["path"], "type": "folder" if r.get("is_dir") else "file",
                          "deleted": not r.get("in_use"), "size": None if r.get("is_dir") else size,
                          "sha256": r.get("sha256")})
    for v in report.get("ext_volumes") or []:
        data = listing(v) or {}
        for e in data.get("entries", []):
            if e.get("type") not in ("file", "folder"):
                continue
            items.append({"volume_start": v["base"], "path": e["path"], "type": e["type"], "deleted": False,
                          "size": e.get("size") if e["type"] == "file" else None, "sha256": e.get("sha256")})
        for lo in data.get("deleted", []):
            if not lo.get("name"):
                continue
            items.append({"volume_start": v["base"], "path": lo["folder"].rstrip("/") + "/" + lo["name"],
                          "type": "folder" if lo.get("dirent_type") == "folder" else "file", "deleted": True,
                          "size": None, "sha256": None})
    carving = report.get("carving") or {}
    for c in carving.get("files", []) if carving.get("run", True) else []:
        items.append({"volume_start": None, "path": None, "type": "carved", "deleted": False, "size": c.get("length"),
                      "sha256": c.get("sha256"), "offset": c.get("offset")})
    found = {"format": FOUND_FORMAT, "tool": {"name": TOOL_NAME, "version": __version__},
             "image_sha256": item["sha256"], "items": items}
    return check_found(found), {"disk_work_file": main.name, "files": used,
                                "carving": "run" if carving.get("run", True) and "files" in carving else "not run",
                                "volumes": {"fat": sum(1 for v in report.get("fat_volumes") or [] if v.get("read")),
                                            "ntfs": len(report.get("ntfs_volumes") or []),
                                            "ext": len(report.get("ext_volumes") or [])}}


# ----- the comparison sheet ------------------------------------------------------------------------------------------
def _cell(s: dict, kind: str) -> str:
    if kind == "carve" and not s.get("attempted"):
        return "carving not attempted"
    found = s["path_matched"] + s.get("first_character_lost", 0)
    hashes = f"{s['hash_matched']} of {s['hash_compared']} hashes equal" if s["hash_compared"] else "no hashes compared"
    return f"{found} of {s['planted']} found; {hashes}"


def _md(text) -> str:
    return str(text).replace("|", "\\|")


def sheet(truth: dict, truth_sha: str, evidence: dict, scores: dict, agreements: dict, inputs: list,
          unchecked: list) -> str:
    tools = list(scores)
    lines = ["# Accuracy against planted truth", "",
             f"Evidence: {evidence['id']}, SHA-256 `{evidence['sha256']}` (the ground truth names the same image).",
             f"Ground truth: {len(truth['items'])} items, SHA-256 `{truth_sha}`"
             + (f", built by {_md(truth['built_by'])}" if truth.get("built_by") else "") + ".", ""]
    for inp in inputs:
        lines.append(f"- {_md(inp['name'])}: {_md(inp['tool']['name'])} {_md(inp['tool']['version'])}, results read "
                     f"from a file made outside ForensicsRE (SHA-256 `{inp['sha256']}`); ForensicsRE did not run it.")
    lines += ["", "## Planted versus found", "", "| Kind | " + " | ".join(_md(t) for t in tools) + " |",
              "|---|" + "---|" * len(tools)]
    names = {"file": "files", "deleted_file": "deleted files", "carve": "carved files"}
    for kind in KINDS:
        lines.append(f"| {names[kind]} | " + " | ".join(_cell(scores[t][kind], kind) for t in tools) + " |")
    lines += ["", "Deleted files on FAT: \"found\" includes names whose first character was lost (FAT overwrites it); "
              "those are counted in the work file as first_character_lost.", ""]
    labels = {it["id"]: it.get("label") or it["tag"] for it in truth["items"] if it["kind"] == "indicator"}
    if labels:
        lines.insert(lines.index("Deleted files on FAT: \"found\" includes names whose first character was lost (FAT "
                                 "overwrites it); those are counted in the work file as first_character_lost.") - 1,
                     "| planted actions (indicators) | " + " | ".join(
                         (f"{scores[t]['indicator']['found']} of {scores[t]['indicator']['planted']} found, "
                          f"{len(scores[t]['indicator']['missed'])} missed, {len(scores[t]['indicator']['wrong'])} wrong"
                          if scores[t]["indicator"]["attempted"] else "not compared (no findings)") for t in tools) + " |")
    for t in tools:
        for kind in KINDS:
            s = scores[t][kind]
            if kind == "carve" and not s.get("attempted"):
                continue
            if s["missed"]:
                lines.append(f"- {_md(t)}, {names[kind]} missed: {', '.join(s['missed'])}")
            if s["content_differs"]:
                lines.append(f"- {_md(t)}, {names[kind]} found with a different hash: {', '.join(s['content_differs'])}")
    if labels:
        s = scores[TOOL_NAME]["indicator"]
        lines += ["", "## Planted actions: found / missed / wrong", "",
                  "Found: a finding with the expected tag names every expected text. Wrong: findings with the tag "
                  "exist, but none names them. Missed: no finding has the tag. Searched in all findings of the case.",
                  ""]
        for state, ids in (("found", s["found_ids"]), ("missed", s["missed"]), ("wrong", s["wrong"])):
            for i in ids:
                lines.append(f"- {state}: {i} ({_md(labels[i])})")
    for name, a in agreements.items():
        lines += ["", f"## ForensicsRE compared with {_md(name)} ({_md(name)} as reference, volumes ForensicsRE read)", "",
                  "| Kind | Listed by the reference | Same path in ForensicsRE | Hashes compared | Hashes equal |",
                  "|---|---|---|---|---|"]
        for cat in ("file", "folder", "deleted"):
            s = a[cat]
            extra = f" (+{s['first_character_lost']} first character lost)" if s.get("first_character_lost") else ""
            lines.append(f"| {cat} | {s['reference']} | {s['path_matched']}{extra} | {s['hash_compared']} | "
                         f"{s['hash_matched']} |")
        lines.append(f"\nListed by ForensicsRE but not by {_md(name)}: {a['ours_only']}.")
        for cat in ("file", "folder", "deleted"):
            if a[cat]["not_matched"]:
                lines.append(f"- {cat}, listed by {_md(name)} only (first {MAX_LISTED}): "
                             + ", ".join(_md(x) for x in a[cat]["not_matched"][:50]))
            if a[cat]["hash_differs"]:
                lines.append(f"- {cat}, different hash: " + ", ".join(_md(x) for x in a[cat]["hash_differs"][:50]))
    lines += ["", "## Not checked", ""] + [f"- {n}" for n in unchecked] + [
        "", "Where two tools differ, neither is assumed right: each difference needs a look at the image.", ""]
    return "\n".join(lines)


# ----- the case step -------------------------------------------------------------------------------------------------
def parse_compare(arg: str):
    """'Name=path' -> (name, Path). Raises ValueError."""
    name, sep, path = arg.partition("=")
    name = name.strip()
    if not sep or not NAME_RE.match(name) or not path:
        raise ValueError(f"--compare must be NAME=FILE with a short name of letters, digits, spaces or ._()+- "
                         f"(got {arg!r})")
    return name, Path(path)


def score_case(case, evidence_id: str, truth_path, compare=(), manifest: dict | None = None) -> dict:
    manifest = manifest or {"id": ADDON_ID, "version": "unknown"}
    addon = {"id": ADDON_ID, "version": manifest.get("version", "unknown")}
    compare = [parse_compare(c) if isinstance(c, str) else c for c in compare]
    if len({n for n, _ in compare}) != len(compare) or any(n == TOOL_NAME for n, _ in compare):
        raise ValueError("--compare names must be different from each other and from ForensicsRE")
    item = next((e for e in case.evidence.all() if e["id"] == evidence_id), None)
    if item is None:
        raise ValueError(f"evidence {evidence_id} is not registered in case {case.case_id}")
    truth_obj, truth_raw = _read_json(truth_path, MAX_TRUTH_BYTES, "ground truth")
    truth = check_truth(truth_obj)
    if truth["image"]["sha256"] != item["sha256"]:
        raise ValueError("the ground truth is for another image (its SHA-256 differs from the evidence's)")
    others = []
    for name, path in compare:
        obj, raw = _read_json(path, MAX_FOUND_BYTES, f"found list {name}")
        f = check_found(obj)
        if f["image_sha256"] != item["sha256"]:
            raise ValueError(f"found list {name} is for another image (its image_sha256 differs from the evidence's)")
        others.append((name, f, raw))
    try:
        ours, used = found_from_case(case, evidence_id)
    except ValueError as exc:
        if "changed since" in str(exc):
            case.custody.record("accuracy_refused", {"evidence_id": evidence_id, "addon": addon, "reason": str(exc)})
        raise
    case_findings = [f for f in case.findings.read()[0] if f.source != ADDON_ID]
    scores = {TOOL_NAME: score(truth, ours, findings=case_findings)}
    agreements = {}
    for name, f, _ in others:
        scores[name] = score(truth, f)
        agreements[name] = agreement(ours, f)
    work = case.dir / "work"
    n = len(list(work.glob(f"{evidence_id}-accuracy-[0-9][0-9][0-9].json"))) + 1
    stem = f"{evidence_id}-accuracy-{n:03d}"
    outputs = {}

    def write(name, data: bytes):
        with open(work / name, "xb") as handle:          # create-only
            handle.write(data)
        outputs[name] = {"sha256": hashlib.sha256(data).hexdigest()}

    truth_sha = hashlib.sha256(truth_raw).hexdigest()
    write(f"{stem}-truth.json", truth_raw)
    inputs = []
    for i, (name, f, raw) in enumerate(others, 1):
        write(f"{stem}-compare-{i}.json", raw)
        inputs.append({"name": name, "tool": f["tool"], "file": f"{stem}-compare-{i}.json",
                       "sha256": hashlib.sha256(raw).hexdigest()})
    unchecked = not_checked(used, len(others), sum(1 for it in truth["items"] if it["kind"] == "carve"))
    text = sheet(truth, truth_sha, item, scores, agreements, inputs, unchecked)
    result = {"tool": {"name": TOOL_NAME, "version": __version__}, "addon": addon, "evidence": item,
              "truth": {"file": f"{stem}-truth.json", "sha256": truth_sha}, "inputs": inputs, "ours": used,
              "scores": scores, "agreement": agreements}
    write(f"{stem}.json", json.dumps(result, indent=2, ensure_ascii=False).encode("utf-8"))
    write(f"{stem}.md", text.encode("utf-8"))
    o = scores[TOOL_NAME]
    planted = sum(o[k]["planted"] for k in KINDS)
    got = sum(o[k]["path_matched"] for k in ("file", "deleted_file")) + o["deleted_file"]["first_character_lost"] \
        + o["carve"]["hash_matched"]
    names = {"file": "files", "deleted_file": "deleted files", "carve": "carved files"}
    summary = [f"ForensicsRE found {got} of {planted} planted items. "
               + "; ".join(f"{names[k]}: {_cell(o[k], k)}" for k in KINDS) + "."]
    for name, a in agreements.items():
        summary.append(f"Against {name}: {a['file']['path_matched']} of {a['file']['reference']} files with the same "
                       f"path, {a['file']['hash_matched']} of {a['file']['hash_compared']} compared hashes equal; "
                       f"folders {a['folder']['path_matched']} of {a['folder']['reference']}; deleted "
                       f"{a['deleted']['path_matched'] + a['deleted']['first_character_lost']} of "
                       f"{a['deleted']['reference']}.")
    oi = o["indicator"]
    if oi["planted"]:
        summary.append(f"Planted actions (indicators): {oi['found']} found, {len(oi['missed'])} missed, "
                       f"{len(oi['wrong'])} wrong, of {oi['planted']}.")
    summary.append(f"Comparison sheet: work/{stem}.md.")
    f = case.findings.add(title=f"Accuracy against planted truth: ForensicsRE found {got} of {planted} planted items",
                          detail="\n".join(summary), severity="info", source=ADDON_ID, evidence_id=evidence_id,
                          location=f"work/{stem}.md", confidence="high", not_checked=unchecked,
                          tags=["accuracy_scoring", "lab_comparison"])
    case.custody.record("accuracy_scored", {
        "evidence_id": evidence_id, "addon": addon, "truth": {"name": truth["image"]["name"], "sha256": truth_sha,
                                                              "items": len(truth["items"])},
        "compare": [{"name": i["name"], "tool": i["tool"], "sha256": i["sha256"]} for i in inputs],
        "disk_work_file": used["disk_work_file"], "outputs": outputs, "findings": [f.id],
        "planted": planted, "found": got})
    return {"sheet_path": str(work / f"{stem}.md"), "result_path": str(work / f"{stem}.json"), "findings": [f.id],
            "summary_text": "\n".join(summary)}


def run(case, evidence_id: str, root=None, manifest: dict | None = None, **kw) -> dict:
    raise ValueError("the Accuracy Scoring add-on needs a ground truth: use "
                     "'run.py score --case ID --evidence E001 --truth FILE [--compare NAME=FILE]'")
