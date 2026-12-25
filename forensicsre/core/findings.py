"""Findings notebook: every discovery goes in one standard shape.

Stage 3a (2026-12-12):
  * a damaged line (not JSON, bad UTF-8, a half line after a power cut, a missing, unknown or wrong field) is
    reported as "could not read line N: <reason>" and skipped. The tool never crashes on it and never guesses what the
    line meant. The file itself is never changed: findings are append-only.
  * corrections: one optional field `corrects` (the id of the finding it corrects). It is left out of the line when it
    is not used, so findings written before 3a and findings that are not corrections look exactly as before.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime
from pathlib import Path

from .custody import utc_now

SEVERITIES = ("info", "low", "medium", "high", "critical")
CONFIDENCES = ("low", "medium", "high")
ID_RE = re.compile(r"^F\d{4,}$")
TEXT_FIELDS = ("id", "title", "detail", "severity", "source", "created")          # required, text
OPTIONAL_TEXT = ("evidence_id", "location", "event_time", "confidence", "corrects")  # text or null
LIST_FIELDS = ("tags", "not_checked")                                               # list of text
MAX_REASON = 200


@dataclass
class Finding:
    id: str
    title: str
    detail: str
    severity: str
    source: str                      # which module produced it, or 'manual'
    created: str
    evidence_id: str | None = None   # which evidence item it came from
    location: str | None = None      # path or offset inside the evidence
    event_time: str | None = None    # when it happened, if known (ISO 8601)
    confidence: str | None = None
    tags: list = field(default_factory=list)
    not_checked: list = field(default_factory=list)  # what we could NOT check
    corrects: str | None = None      # Stage 3a: id of the finding this one corrects (optional)

    def to_dict(self) -> dict:
        d = asdict(self)
        if d["corrects"] is None:    # optional field: left out when unused (backward compatible lines)
            del d["corrects"]
        return d


KNOWN_FIELDS = frozenset(f.name for f in fields(Finding))


def _is_iso_time(value: str) -> bool:
    try:
        datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return False
    return True


def _check(data) -> str | None:
    """Return why a decoded line is not a valid finding, or None when it is valid."""
    if not isinstance(data, dict):
        return "not a JSON object"
    for name in TEXT_FIELDS:
        if name not in data:
            return f"missing field '{name}'"
    unknown = sorted(set(data) - KNOWN_FIELDS)
    if unknown:
        return f"unknown field '{unknown[0]}'"
    for name in TEXT_FIELDS:
        if not isinstance(data[name], str):
            return f"'{name}' must be text"
    for name in OPTIONAL_TEXT:
        if data.get(name) is not None and not isinstance(data[name], str):
            return f"'{name}' must be text or empty"
    for name in LIST_FIELDS:
        value = data.get(name, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            return f"'{name}' must be a list of text"
    if not ID_RE.match(data["id"]):
        return "id must look like F0001"
    if data["severity"] not in SEVERITIES:
        return f"severity must be one of {', '.join(SEVERITIES)}"
    if data.get("confidence") is not None and data["confidence"] not in CONFIDENCES:
        return f"confidence must be one of {', '.join(CONFIDENCES)}"
    if data.get("corrects") is not None and not ID_RE.match(data["corrects"]):
        return "corrects must look like F0001"
    return None


def _short(text: str) -> str:
    return text if len(text) <= MAX_REASON else text[:MAX_REASON] + "..."


class FindingStore:
    def __init__(self, path):
        self.path = Path(path)

    # ----- reading -------------------------------------------------------------------------------------------------
    def _scan(self):
        """Read the file once. Returns (findings, problems, used_lines, highest_id_number)."""
        findings, problems, used, highest = [], [], 0, 0
        if not self.path.exists():
            return findings, problems, used, highest
        with open(self.path, "rb") as handle:
            for number, raw in enumerate(handle, start=1):
                if not raw.strip():
                    continue
                used += 1
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    problems.append({"line": number, "reason": "not valid UTF-8 text"})
                    continue
                try:
                    data = json.loads(text)
                except json.JSONDecodeError as exc:
                    problems.append({"line": number, "reason": _short(f"not valid JSON ({exc.msg})")})
                    continue
                if isinstance(data, dict) and isinstance(data.get("id"), str) and ID_RE.match(data["id"]):
                    highest = max(highest, int(data["id"][1:]))
                reason = _check(data)
                if reason:
                    problems.append({"line": number, "reason": _short(reason)})
                    continue
                findings.append(Finding(**data))
        return findings, problems, used, highest

    def read(self):
        """Return (findings, problems). Each problem is {"line": N, "reason": "..."} for a line that was skipped."""
        findings, problems, _, _ = self._scan()
        return findings, problems

    def all(self) -> list:
        """Every readable finding. Damaged lines are skipped; use read() to see them."""
        return self._scan()[0]

    def get(self, finding_id: str) -> Finding | None:
        return next((f for f in self.all() if f.id == finding_id), None)

    def corrected_by(self, finding_id: str) -> list:
        return [f for f in self.all() if f.corrects == finding_id]

    def filter(self, severity=None, min_severity=None, tag=None, evidence_id=None, source=None) -> list:
        for name, value in (("severity", severity), ("min_severity", min_severity)):
            if value is not None and value not in SEVERITIES:
                raise ValueError(f"{name} must be one of {', '.join(SEVERITIES)}")
        out = []
        for f in self.all():
            if severity is not None and f.severity != severity:
                continue
            if min_severity is not None and SEVERITIES.index(f.severity) < SEVERITIES.index(min_severity):
                continue
            if tag is not None and tag not in f.tags:
                continue
            if evidence_id is not None and f.evidence_id != evidence_id:
                continue
            if source is not None and f.source != source:
                continue
            out.append(f)
        return out

    # ----- writing -------------------------------------------------------------------------------------------------
    def add(self, title, detail="", severity="info", source="manual", evidence_id=None,
            location=None, event_time=None, confidence=None, tags=None, not_checked=None,
            corrects=None) -> Finding:
        if severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {', '.join(SEVERITIES)}")
        if confidence is not None and confidence not in CONFIDENCES:
            raise ValueError(f"confidence must be one of {', '.join(CONFIDENCES)}")
        if not title or not title.strip():
            raise ValueError("a finding needs a title")
        if event_time is not None and not _is_iso_time(event_time):
            raise ValueError("event time must be an ISO 8601 date and time, for example 2026-12-01T10:00:00+00:00")
        for name, value in (("tags", tags), ("not checked", not_checked)):
            if value is not None and (not isinstance(value, (list, tuple)) or not all(isinstance(v, str) for v in value)):
                raise ValueError(f"{name} must be a list of text")
        existing, _, used, highest = self._scan()
        if corrects is not None:
            if not isinstance(corrects, str) or not ID_RE.match(corrects):
                raise ValueError("corrects must be a finding id such as F0001")
            if corrects not in {f.id for f in existing}:
                raise ValueError(f"finding {corrects} does not exist (or its line could not be read), so it cannot be corrected")
        finding = Finding(
            # Never reuse a number: count every non-blank line (damaged ones too) and every id seen.
            id=f"F{max(used, highest) + 1:04d}",
            title=title.strip(), detail=detail, severity=severity, source=source,
            created=utc_now(), evidence_id=evidence_id, location=location,
            event_time=event_time, confidence=confidence,
            tags=list(tags or []), not_checked=list(not_checked or []), corrects=corrects,
        )
        # A half line left by a power cut must not swallow the new finding: start on a fresh line.
        prefix = ""
        if self.path.exists() and self.path.stat().st_size:
            with open(self.path, "rb") as handle:
                handle.seek(-1, os.SEEK_END)
                if handle.read(1) != b"\n":
                    prefix = "\n"
        with open(self.path, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(prefix + json.dumps(finding.to_dict(), ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        return finding
