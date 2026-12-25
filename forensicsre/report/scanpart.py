"""The overview of a vulnerability scan for the report and the web page (va-24). It only sorts findings that are already in the case."""
from __future__ import annotations

TAG, SOURCE = "scan-run", "vulnerability_check"
ORDER = ("critical", "high", "medium", "low", "info")
KINDS = (("other-scanner", "another scanner said it"), ("cve-match", "version match"), ("packages", "version match of installed packages"), ("settings", "settings read from the inside"), ("login", "read after a login"))


def _get(f, name):
    return f.get(name) if isinstance(f, dict) else getattr(f, name)


def how(f) -> str:
    """In what way this result was found; from the tags and the line that the checks write."""
    tags = _get(f, "tags") or []
    for tag, text in KINDS:
        if tag in tags:
            return text
    for line in (_get(f, "detail") or "").splitlines():
        if line.startswith("How it was found: "):
            return line[18:].split(". Check ")[0].rstrip(".")[:80]
    return "answers of the services"


def rows(findings: list) -> list:
    """Highest severity first; inside it the surer ones first."""
    sure = {"high": 0, "medium": 1, "low": 2}
    out = [{"id": _get(f, "id"), "severity": _get(f, "severity"), "confidence": _get(f, "confidence") or "not recorded", "how": how(f), "title": _get(f, "title"), "place": _get(f, "location") or ""} for f in findings]
    return sorted(out, key=lambda r: (ORDER.index(r["severity"]) if r["severity"] in ORDER else 9, sure.get(r["confidence"], 3), r["id"]))


def line(r: dict) -> str:
    return f"{r['severity']}, confidence {r['confidence']}, {r['how']}: {r['title']} ({r['id']})"


def runs(findings: list) -> list:
    """[(the overview finding, its rows)], newest first; only runs whose findings are in the case."""
    known = {_get(f, "id"): f for f in findings}
    out = []
    for f in findings:
        tags = _get(f, "tags") or []
        if _get(f, "source") == SOURCE and TAG in tags:
            out.append((f, rows([known[t[7:]] for t in tags if t.startswith("result:") and t[7:] in known])))
    return out[::-1]
