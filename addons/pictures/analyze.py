"""Pictures add-on (Stage 2b): evidence in, findings out.

Steps for one evidence item (the same pattern as Programs and Malware):
  1. Read the file once, read-only, and fingerprint exactly those bytes. If the fingerprint differs from the one
     taken when the evidence was registered, stop (logged in the custody log as analysis_refused).
  2. Read the picture with our own readers (forensicsre/engines/image: JPEG, PNG, GIF, BMP, WebP, TIFF/EXIF, XMP;
     type by content) and run the picture checks (forensicsre/engines/image/checks.py).
  3. Save the full metadata dump and the indicators in the case's work folder (never next to the evidence).
  4. Write findings in the standard format and record everything in the chain of custody.

Only the structure and the metadata are read. The pixels are not analyzed, nothing is looked up, nothing is run.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from forensicsre import TOOL_NAME, __version__
from forensicsre.core import packs
from forensicsre.core.custody import utc_now
from forensicsre.core.hashing import hash_file
from forensicsre.engines import image
from forensicsre.engines.image import checks

ADDON_ID = "pictures"
SOURCE = ADDON_ID
MAX_FILE = image.MAX_FILE
AI_DETAIL = ("This is an estimate from metadata only, not proof. A missing indicator does not mean the picture was "
             "not made with AI, and an indicator that is present can come from a program that only edited or "
             "converted the picture. Metadata can be copied, edited or removed. The pixels were not analyzed "
             "(gap G38).")


def _write_json(path: Path, obj) -> str:
    text = json.dumps(obj, indent=2, ensure_ascii=False, default=str)
    path.write_text(text, encoding="utf-8", newline="\n")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _plural(n, one, many):
    return f"{n} {one if n == 1 else many}"


def run(case, evidence_id: str, root=None, manifest: dict | None = None, chosen_by: str = "examiner") -> dict:
    """Analyze one evidence item of an open case as a picture. Returns what was produced."""
    root = Path(root or case.root)
    manifest = manifest or {"id": ADDON_ID, "version": "unknown"}
    addon = {"id": ADDON_ID, "version": manifest.get("version", "unknown")}
    item = next((e for e in case.evidence.all() if e["id"] == evidence_id), None)
    if item is None:
        raise FileNotFoundError(f"evidence {evidence_id} is not registered in case {case.case_id}")
    path = Path(item["path"])

    # 1. Read once, read-only, and check the fingerprint of the exact bytes we analyze.
    with open(path, "rb") as handle:
        data = handle.read(MAX_FILE + 1)
    too_large = len(data) > MAX_FILE
    sha256 = hash_file(path)["sha256"] if too_large else hashlib.sha256(data).hexdigest()
    if sha256 != item["sha256"]:
        case.custody.record("analysis_refused", {
            "evidence_id": evidence_id, "addon": addon, "reason": "fingerprint changed since registration",
            "sha256_registered": item["sha256"], "sha256_now": sha256})
        raise ValueError(f"evidence {evidence_id} has changed since it was registered "
                         f"(SHA-256 now {sha256[:16]}..., registered {item['sha256'][:16]}...). Analysis refused.")
    case.custody.record("analysis_started", {
        "evidence_id": evidence_id, "addon": addon, "sha256_verified": sha256,
        "mode": "static, read-only (structure and metadata; pixels not analyzed)", "addon_chosen_by": chosen_by})

    created = []

    def add(**kw):
        # A title is one line: a line break taken from metadata becomes a space here, so it can never start a line
        # that looks like a report line (module text keeps line breaks); the detail keeps the value as it is.
        kw["title"] = " ".join(kw["title"].splitlines())
        f = case.findings.add(source=SOURCE, evidence_id=evidence_id, location=str(path), **kw)
        created.append(f.id)
        return f

    # 2. Read and check.
    parsed = image.parse(data[:MAX_FILE] if not too_large else b"", name=path.name)
    if too_large:
        parsed["ok"], parsed["error"] = False, f"file larger than {MAX_FILE // (1024 * 1024)} MiB, not read"
    result = checks.checks(parsed, path.name)
    kind = parsed.get("format") or parsed.get("detected") or "unknown"

    # 3. Work files.
    work = case.dir / "work"
    work.mkdir(exist_ok=True)
    run_no = len(list(work.glob(f"{evidence_id}-{ADDON_ID}-[0-9][0-9][0-9].json"))) + 1
    stem = f"{evidence_id}-{ADDON_ID}-{run_no:03d}"
    indicators = [{"type": "sha256", "value": item["sha256"], "source": "evidence fingerprint"},
                  {"type": "md5", "value": item["md5"], "source": "evidence fingerprint"}]
    indicators += result["text_indicators"]
    files = {}
    ind_path = work / f"{stem}-indicators.json"
    files[ind_path.name] = _write_json(ind_path, indicators)

    # 4. Findings.
    summary_text = "\n".join(result["summary_lines"])
    add(title=f"Picture summary: {result['headline']}", severity="info", confidence="medium",
        detail=summary_text, not_checked=result["not_checked"],
        tags=["summary", "picture", str(kind), f"attention:{result['attention']}"])
    if not parsed.get("ok"):
        add(title="Could not read the file completely as a picture", severity="info", confidence="high",
            detail=f"Reason: {parsed.get('error') or 'the structure was damaged or cut off'}. What could be read "
                   "is listed in the other findings; nothing was guessed.",
            not_checked=["picture structure after the point where reading stopped"], tags=["could-not-parse"])
    for ind in result["indicators"]:
        add(title=ind["title"], severity=ind["severity"], confidence=ind["confidence"], detail=ind["detail"],
            not_checked=ind["not_checked"], tags=ind["tags"])
    if parsed.get("category") == "image":
        ai = result["ai"]
        positive = [i for i in ai["indicators"] if i["strength"] in ("strong", "weak")]
        notes = [i for i in ai["indicators"] if i["strength"] == "note"]
        lines = ([f"  - {i['strength']}: {i['text']}" for i in positive]
                 or ["  - none of the indicators this module looks for"])
        if notes:
            lines += ["Notes (these do not count towards the level):"] + [f"  - {i['text']}" for i in notes]
        tags = ["ai-likelihood", f"ai-likelihood:{ai['level'].replace(' ', '-')}"]
        if ai["level"] == "moderate":
            tags.append("image_generated")
        add(title=f"AI-image likelihood estimate: {ai['level']} (from metadata, not proof)", severity="info",
            confidence="low", detail="Indicators looked for (only these count): strong: a C2PA / JUMBF block "
                                     "naming a picture generator or trainedAlgorithmicMedia, the XMP "
                                     "DigitalSourceType trainedAlgorithmicMedia; weak: a generator name in the "
                                     "metadata, PNG text keys that generators write (parameters, prompt, workflow), "
                                     "an XMP DigitalSourceType for algorithmic or composite synthetic media. Level: "
                                     "weak = one weak indicator; moderate = one strong or two different weak "
                                     "indicators. Missing camera metadata never raises the level.\nFound:\n"
                                     + "\n".join(lines) + "\n\n" + AI_DETAIL,
            not_checked=["a C2PA / JUMBF block, where present, was not verified or read in full",
                         "no learned detector was used (planned as a model pack)"] + checks.NOT_CHECKED_ALWAYS,
            tags=tags)
    texts = result["text_indicators"]
    counted = {k: sum(1 for i in texts if i["type"] == k) for k in ("url", "email", "ip")}
    add(title=f"Indicators extracted: {_plural(counted['url'], 'URL', 'URLs')}, "
              f"{_plural(counted['email'], 'e-mail address', 'e-mail addresses')}, "
              f"{_plural(counted['ip'], 'IP', 'IPs')}, plus file hashes", severity="info", confidence="medium",
        detail="Read from comments, PNG text chunks, XMP and EXIF text. Saved for the Threat Intelligence add-on. "
               "Nothing was looked up.\n" + "\n".join(f"  {i['type']}: {i['value']} ({i['source']})"
                                                      for i in indicators[:40])
               + ("\n  ..." if len(indicators) > 40 else ""),
        not_checked=["indicators were not checked against any threat-intelligence source",
                     "addresses are pattern matches in text and can be wrong"], tags=["indicators"])

    report_path = work / f"{stem}.json"
    report = {"tool": {"name": TOOL_NAME, "version": __version__}, "addon": addon, "packs": packs.snapshot(root),
              "analyzed_at": utc_now(), "evidence": item, "file_type": kind, "static_only": True,
              "parsed": parsed, "checks": {k: v for k, v in result.items() if k != "summary_lines"},
              "summary": result["summary_lines"], "indicators_file": ind_path.name, "findings": created}
    files[report_path.name] = _write_json(report_path, report)
    case.custody.record("analysis_finished", {
        "evidence_id": evidence_id, "addon": addon, "file_type": kind, "attention": result["attention"],
        "findings": created, "rule_packs": [],
        "outputs": {name: {"sha256": digest} for name, digest in files.items()}})
    return {"report_path": str(report_path), "findings": created, "file_type": kind, "summary_text": summary_text,
            "attention": result["attention"], "warnings": parsed.get("warnings", [])[:20]}
