"""Findings about the E01 container itself (branch img-01): what the set says about itself and what did not fit.
Wording rule as in checks.py: what was seen, never why, no verdict words."""
from __future__ import annotations

NOT_CHECKED = ["whether the set holds everything that was on the original disk (only the set itself was read)",
               "who made the set and when: the case details are text that anyone can type; they are not signed",
               "Ex01, L01, Lx01 and encrypted sets (they are not read)"]
MAX_SHOWN = 20


def _s(n: int, one: str, many: str) -> str:
    return f"{n:,} {one if n == 1 else many}"


def _hash_line(v: dict) -> str:
    if not v["stored"] and v["chunks_unreadable"]:
        return "Stored hash: none found in the segments that could be used, so the data was not compared with one."
    if not v["stored"]:
        return "Stored hash: none in the set, so the data could not be compared with one."
    said = {"match": "matches the data", "DIFFERENT": "is DIFFERENT from the data",
            "not compared": "not compared, because parts of the data could not be read"}
    return "Stored hash: " + "; ".join(f"{k.upper().replace('SHA1', 'SHA-1')} {said[s]}" for k, s in
                                       v["stored"].items()) + "."


def checks(container: dict) -> dict:
    """{"summary_lines", "indicators"} for the container facts of the add-on (info, problems, segments, verify)."""
    info, v, problems = container["info"], container["verify"], container["problems"]
    segs = container["segments"]
    ind = []

    def add(iid, title, severity, confidence, detail, not_checked=()):
        ind.append({"id": iid, "title": title, "severity": severity, "confidence": confidence, "detail": detail,
                    "tags": ["disk", "ewf", iid], "not_checked": [*not_checked, *NOT_CHECKED]})

    labels = {"case_number": "Case number", "evidence_number": "Evidence number", "description": "Description",
              "examiner": "Examiner", "notes": "Notes", "acquired": "Acquired", "system_date": "System date",
              "program_version": "Program version", "system": "System", "model": "Model",
              "serial_number": "Serial number", "label": "Label"}
    rows = [f"  {labels[k]}: {x}" for k, x in info["details"].items()]
    lines = [f"Container: E01, {_s(len(segs), 'segment file', 'segment files')}, {info['sectors']:,} sectors of "
             f"{info['bytes_per_sector']} bytes; {v['chunks_read']:,} of {v['chunks']:,} chunks read and their "
             "checksums fit.", _hash_line(v)]
    detail = lines + ["Case details written in the set" + (" (header):" if rows else ": none.")] + rows
    detail += [f"Media type: {info['media']}."]
    if info["password_hash_stored"]:
        detail.append("The set stores a password hash. The data of an E01 is not encrypted by it, so it was read; the "
                      "hash itself is not shown.")
    if v["sha256"]:
        detail += [f"MD5 of the disk data: {v['md5']}", f"SHA-1 of the disk data: {v['sha1']}",
                   f"SHA-256 of the disk data: {v['sha256']}"]
    detail += ["Segment files (SHA-256):"] + [f"  {s['name']}: {s['sha256']} ({s['registered']})" for s in
                                              segs[:MAX_SHOWN]]
    if len(segs) > MAX_SHOWN:
        detail.append(f"  and {len(segs) - MAX_SHOWN} more (all in the work file and the custody log)")
    unreg = [s for s in segs[1:] if s["registered"] != "registered, unchanged"]
    add("ewf_container", "E01 container: case details, segments and checksums", "info", "high", "\n".join(detail),
        ["whether segment files changed before this run: those not registered as evidence have no earlier fingerprint"]
        if unreg else [])
    differ = [k.upper().replace("SHA1", "SHA-1") for k, s in v["stored"].items() if s == "DIFFERENT"]
    if differ:
        add("ewf_hash_mismatch", f"E01: the stored {' and '.join(differ)} differs from the data", "high", "high",
            "Every chunk fits its own checksum, but the hash of the whole disk is not the one stored in the set. The "
            "data or the stored hash was changed or written wrongly after or during the acquisition; which one cannot "
            "be told from the set. The other findings describe the data as it is now.",
            ["which of the two is the original value"])
    if v["chunks_unreadable"]:
        shown = [f"  sectors {u['first_sector']:,} to {u['last_sector']:,}: {u['reason']}" for u in
                 v["unreadable"][:MAX_SHOWN]]
        if len(v["unreadable"]) > MAX_SHOWN:
            shown.append("  and more ranges (see the work file)")
        add("ewf_damaged", f"E01: {v['chunks_unreadable']:,} of {v['chunks']:,} chunks could not be read", "medium",
            "high", "Missing or damaged parts were left out; nothing was filled in. Steps that needed them say so.\n"
            + "\n".join(shown + [f"  {p}" for p in problems]), ["everything stored in the sectors listed"])
    elif problems:
        add("ewf_problems", "E01: parts of the container are damaged, all disk data was read", "low", "high",
            "\n".join(problems))
    if info["read_errors"] or info.get("read_errors_count"):
        rows = [f"  sector {a:,}, {_s(n, 'sector', 'sectors')}" for a, n in info["read_errors"][:MAX_SHOWN]]
        total = info["read_errors_count"]
        add("ewf_read_errors", f"E01: the acquisition recorded {_s(total, 'read error', 'read errors')}", "low", "high",
            "The program that copied the disk could not read these sectors. Such programs usually write zeros there, so "
            "zeros in these places do not show what was on the disk.\n" + "\n".join(rows)
            + (f"\n  and {total - len(rows):,} more" if total > len(rows) else ""),
            ["the original content of these sectors"])
    if v["chunks_unreadable"]:
        lines.append(f"E01: {v['chunks_unreadable']:,} chunks could not be read (missing or damaged parts); nothing was "
                     "filled in.")
    return {"summary_lines": lines, "indicators": ind}


def refused(name: str, reason: str) -> dict:
    """The one finding for a recognised container that is not read."""
    return {"title": f"Disk container recognised, not read: {name}", "severity": "info", "confidence": "high",
            "detail": f"Reason: {reason}", "tags": ["disk", "ewf", "could-not-parse"],
            "not_checked": ["everything inside the file: no partition, file or other content was read"]}
