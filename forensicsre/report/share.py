"""Report sharing (Stage 3, checkpoint 3f2): `run.py report --share`.

Analogy: a photocopy with the home address blacked out. The report keeps every fingerprint, id and finding; only
the local paths the tool knows are shortened, and the report says so:
  * the case folder line becomes "Case folder: local path left out for sharing";
  * evidence paths keep only the file name;
  * finding locations that look like paths keep only the file name (other locations, such as "offset 0x40", stay);
  * work-file names that are paths keep only the file name (session c);
  * a full evidence path, work-file path or the case folder quoted inside a warning (for example in an error
    message) is replaced by the file name or by "[case folder]".
Strict rule (session c, gap G35): after shortening, every known path field is only a file name: no "/" or "\\", no
drive-letter prefix, no "file:" URL and no "~" (home folder or 8.3 short name). A name that still breaks this is
replaced by "(file name left out for sharing)". Honesty rule R10 refuses a shared report whose known fields break it.
Paths inside other text (finding titles and details, module output, custody messages) are NOT removed: the share
note says so, and the honesty check (rule R10) gives a note for each such text that looks like it contains a path.
share_data() returns a changed copy and never changes the data it is given. Reads and writes nothing.
"""
from __future__ import annotations

import copy
import re

from .model import quote_value

LEFT_OUT = "local path left out for sharing"
CASE_FOLDER_LINE = f"Case folder: {LEFT_OUT}"
CASE_FOLDER_MARK = "[case folder]"
SHARE_NOTES = (
    "This report was made for sharing: the case folder path is left out, and evidence paths and finding locations "
    "that are paths show only the file name. The full paths stay in the case folder (case.json, evidence.json and "
    "findings.jsonl), unchanged.",
    "Text from evidence or modules elsewhere in this report (finding titles and details, error messages, custody "
    "messages) may still contain paths; only the fields named above were shortened.",
    "The examiner name, case title and authorization statement are kept in this shared report.",
)
KEPT_FIELDS = ("examiner name", "case title", "authorization statement")
LEFT_OUT_NAME = "(file name left out for sharing)"
DRIVE_RE = re.compile(r"[A-Za-z]:")
# A drive letter path (C:\ or C:/), a UNC path (\\server or //server) or a home path (/home/..., /Users/...).
PATH_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/]|(?<![A-Za-z0-9:/\\])(\\\\|//)[^\\/\s]+[\\/]"
                     r"|(?<![A-Za-z0-9])/(home|Users)/")
SLASHES = re.compile(r"[\\/]")
PATH_MARK = "[path left out for sharing]"
DETAIL_PATHS = ("path", "source", "destination", "written_as")        # the fields of custody entries that hold local paths


def path_problem(text):
    """A short description of the first local path in the text (drive letter, UNC or home path), or None."""
    if not isinstance(text, str):
        return None
    m = PATH_RE.search(text)
    if not m:
        return None
    s = m.group(0)
    if re.match(r"[A-Za-z]:", s):
        return "a drive-letter path"
    if s.startswith(("\\\\", "//")):
        return "a UNC path"
    return "a home path"


def file_name_problem(value):
    """Why a known path field is not only a file name (strict share rule), or None. Not text counts as a problem."""
    if not isinstance(value, str):
        return "not text"
    if SLASHES.search(value):
        return "a path separator"
    if DRIVE_RE.match(value):
        return "a drive-letter prefix"
    if "file:" in value.lower():
        return "a file: URL"
    if "~" in value:
        return "a ~ (home folder or 8.3 short name)"
    return None


def looks_like_path(value) -> bool:
    return isinstance(value, str) and file_name_problem(value) is not None


def shorten(value) -> str:
    """The file name of a path, or LEFT_OUT_NAME when even the file name breaks the strict rule."""
    name = base_name(value)
    return name if file_name_problem(name) is None else LEFT_OUT_NAME


def base_name(value) -> str:
    """The last part of a path (after the last / or \\, and after a drive letter); LEFT_OUT_NAME when empty."""
    rest = re.sub(r"^[A-Za-z]:", "", str(value))
    name = [p for p in SLASHES.split(rest) if p]
    return name[-1] if name else LEFT_OUT_NAME


def _replace_known(text, known):
    for full, short in known:
        for form in (full, full.replace("\\", "\\\\")):            # str() and repr() forms of a Windows path
            for shown, new in ((quote_value(form), quote_value(short)), (form, short)):
                if shown and shown in text:
                    text = text.replace(shown, new)
    return text


def share_detail(detail):
    """A copy of a custody entry's detail in which each path field is left out in full (join-04): also /mnt, /media and /tmp, and folders
    with spaces. Other fields stay."""
    if isinstance(detail, dict):
        return {k: PATH_MARK if k in DETAIL_PATHS and looks_like_path(v) else share_detail(v) for k, v in detail.items()}
    if isinstance(detail, list):
        return [share_detail(v) for v in detail]
    return detail


def leave_out(text: str, paths) -> str:
    """The text without these exact paths, longest first (as written, and with doubled backslashes)."""
    for path in sorted(paths, key=len, reverse=True):
        for form in (path.replace("\\", "\\\\"), path):
            text = text.replace(form, PATH_MARK)
    return text


def share_data(data: dict) -> dict:
    """A copy of the report data for sharing (see the module text). The original is not changed."""
    out = copy.deepcopy(data)
    left_out = []
    known = []
    case = out.get("case") or {}
    if case.get("folder"):
        known.append((str(case["folder"]), CASE_FOLDER_MARK))
        left_out.append("case folder path")
    case["folder"] = None
    for ev in out.get("evidence") or []:
        path = ev.get("path")
        if isinstance(path, str) and path:
            ev["path"] = shorten(path) if looks_like_path(path) else path
            if ev["path"] != path:
                known.append((path, ev["path"]))
                left_out.append(f"folder of evidence {ev.get('id')}")
    for f in out.get("findings") or []:
        loc = f.get("location")
        if looks_like_path(loc):
            f["location"] = shorten(loc)
            left_out.append(f"folder in the location of finding {f.get('id')}")
    for wf in out.get("work_files") or []:
        name = wf.get("name")
        if looks_like_path(name):
            wf["name"] = shorten(name)
            known.append((name, wf["name"]))
            left_out.append(f"folder in work-file name {wf['name']}")
    known.sort(key=lambda kv: len(kv[0]), reverse=True)              # longest first: the case folder after the files
    for w in out.get("warnings") or []:
        if w.get("parts"):
            for p in w["parts"]:
                if p.get("origin") == "evidence":
                    p["text"] = _replace_known(p["text"], known)
            w["text"] = "".join(p["text"] for p in w["parts"])
    out["share"] = {"enabled": True, "left_out": left_out}
    return out
