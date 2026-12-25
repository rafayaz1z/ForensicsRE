"""The structure of a finding's detail text (GUI v2 step 16): plain text in, structure out, nothing guessed.

The add-ons write a detail as an explanation, then the items it found one per line indented by two spaces (sometimes
"  - "), then notes; some write one record as "Field: value" lines. parse() keeps every line and only sorts them:
  intro   the unindented lines before the first item (the plain explanation),
  fields  runs of three or more "Field: value" lines,
  items   one dict per indented line: text (the line as written), when (a time the line starts with), item (what
          the line is about), path / name / record / where / deleted where the line names them, values (the times
          compared, when the line compares two or more times), why (the line with those times taken out, so the
          comparison reads as words), detail (the rest of the line),
  middle  the unindented lines between items; each item's "group" is the last of them above it (report round),
  more    a line such as "... 7 more in the work file" (the items not listed are counted, never invented),
  outro   the unindented lines after the items.
None when the detail has no items and no field table: it is shown as written.
Standard library only."""
from __future__ import annotations

import re

TIME = r"\d{4}[-:]\d\d[-:]\d\d[ T]\d\d:\d\d(?::\d\d)?(?:\.\d+)?(?: UTC)?"
TIME_START = re.compile(rf"({TIME})\s+(.*)$")
LABELED = re.compile(rf"((?:\$[A-Z_]+ )?[A-Za-z_]+(?: time)?) ({TIME})")
FIELD = re.compile(r"([A-Z][^:\n]{0,40}): (\S.*)$")
RECORD = re.compile(r'record (\d+)(?: "([^"]*)")?(?: \([^)]*\))?: (.*)$')
QUOTED = re.compile(r'"([^"]+)"( \(deleted\))?(?:: | -> )(.*)$')
KEY = re.compile(r"([^:]{1,80}): (.*)$")
MORE = re.compile(r"(\.\.\. |and )[\d,]+ more\b")
RECORD_PATH = re.compile(r"<record (\d+)>(/.*)$")


def _times(r, rest):
    """values and why when the line compares two or more times; detail otherwise."""
    found = LABELED.findall(rest)
    if len(found) >= 2:
        r["values"] = [f"{label} {when}" for label, when in found]
        r["why"] = re.sub(r"\s+", " ", LABELED.sub(lambda m: m.group(1), rest)).strip()
    else:
        r["detail"] = rest


def _set_path(r, text):
    if text.startswith("/"):
        r["path"] = text
        r["name"] = text.rstrip("/").rsplit("/", 1)[-1] or text
    else:
        m = RECORD_PATH.match(text)
        r["name"] = (m.group(2).rsplit("/", 1)[-1] if m else text) or None


def item(text: str) -> dict:
    """One indented line, already without its indent and "- "."""
    r = {"text": text, "when": "", "item": "", "path": None, "name": None, "record": None, "where": None,
         "deleted": False, "values": [], "why": "", "detail": ""}
    m = TIME_START.match(text)
    if m:
        r["when"], rest = m.group(1), m.group(2)
        cells = re.split(r"\s{2,}", rest)
        if len(cells) >= 3 and cells[-1].startswith("[") and cells[-1].endswith("]"):     # the timeline's lines
            r["values"], r["item"], r["detail"] = [cells[0]], "  ".join(cells[1:-1]), cells[-1][1:-1]
            _set_path(r, r["item"])
        else:
            r["detail"] = rest
        return r
    m = RECORD.match(text)
    if m:
        r["record"] = int(m.group(1))
        if m.group(2):
            _set_path(r, m.group(2))
        r["item"] = f"record {m.group(1)}" + (f" {m.group(2)}" if m.group(2) else "")
        _times(r, m.group(3))
        return r
    m = QUOTED.match(text)
    if m:
        _set_path(r, m.group(1))
        if r["path"] is None:
            r["path"] = m.group(1)
        r["item"], r["deleted"] = m.group(1), bool(m.group(2))
        _times(r, m.group(3))
        return r
    m = KEY.match(text)
    if m:
        key, rest = m.group(1), m.group(2)
        inner = KEY.match(rest)
        if inner and len(LABELED.findall(inner.group(2))) >= 2:       # "where: name: two times compared"
            r["where"], r["item"] = key, inner.group(1)
            _set_path(r, inner.group(1))
            _times(r, inner.group(2))
        else:
            r["item"] = key
            _times(r, rest)
        return r
    r["detail"] = text
    return r


def parse(detail) -> dict | None:
    lines = str(detail or "").split("\n")
    kinds = []
    for line in lines:
        if line.startswith("  ") and line.strip():
            body = line.strip()
            body = body[2:] if body.startswith("- ") else body
            kinds.append(("more" if MORE.match(body) else "item", body))
        else:
            kinds.append(("text", line))
    more = next((b for k, b in kinds if k == "more"), "")
    first = next((i for i, (k, _) in enumerate(kinds) if k != "text"), len(kinds))
    last = max((i for i, (k, _) in enumerate(kinds) if k != "text"), default=-1)
    texts = [(i, b) for i, (k, b) in enumerate(kinds) if k == "text"]
    fields, in_fields = [], set()
    run = []
    for i, b in texts + [(None, "")]:
        m = FIELD.match(b) if i is not None else None
        if m and (not run or run[-1][0] == i - 1):
            run.append((i, m.group(1), m.group(2)))
            continue
        if len(run) >= 3:
            fields += [[k, v] for _, k, v in run]
            in_fields |= {j for j, _, _ in run}
        run = [(i, m.group(1), m.group(2))] if m else []
    # report round: an unindented line between items (such as "FAT volume in partition MBR 2: ...") heads the items
    # below it; it is kept in "middle" and as each item's "group", never dropped
    items, middle, group = [], [], None
    for i, (k, b) in enumerate(kinds):
        if k == "item":
            r = item(b)
            r["group"] = group
            items.append(r)
        elif k == "text" and first < i < last and i not in in_fields and b.strip():
            group = b
            middle.append(b)
    if not items and not fields:
        return None
    intro = [b for i, b in texts if i < first and i not in in_fields and b.strip()]
    outro = [b for i, b in texts if i > last and i not in in_fields and b.strip() and last >= 0]
    return {"intro": intro, "fields": fields, "items": items, "middle": middle, "more": more, "outro": outro}
