"""Own check engine (va-15, gap G58): checks are data files in a numbered pack, not code. Format: docs/CHECK_FORMAT.md.

Analogy: the code is the inspector who writes down what can be seen; the pack is the clipboard with the questions. A question whose answer was never
written down is reported as "not checked", never as "fine".
A condition has three answers: yes, no, and None (the fact is missing). Nothing in a pack can run a command or send anything.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .cvedata import compare

FORMAT = "forensicsre-checks/1"
TYPES = {"safe": "what the service says about itself", "active": "safe active check", "authenticated": "check with a login or on the system itself"}
SEVERITIES, CONFIDENCE, SCOPES = ("info", "low", "medium", "high", "critical"), ("low", "medium", "high"), ("service", "host")
FIELDS = {"id", "title", "family", "type", "scope", "severity", "confidence", "when", "requires", "show", "cve", "cis", "cwe", "source", "fix", "not_checked"}
MUST = FIELDS - {"cve", "cis", "cwe", "show"}
OPS = {"equals", "in", "matches", "any_matches", "below", "above", "version_below", "true", "empty"}
MAX_CHECKS, MAX_TEXT, MAX_PATTERN = 5000, 4096, 300
ID = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)+")


class CheckError(ValueError):
    """A check pack that does not follow the format."""


def fact(facts: dict, name: str):
    """'tls.certificate.days' from nested facts; None when any step is missing."""
    here = facts
    for part in name.split("."):
        here = here.get(part) if isinstance(here, dict) else None
    return here


def _condition(node, where: str, depth: int = 0) -> None:
    if not isinstance(node, dict) or depth > 8:
        raise CheckError(f"{where}: a condition is an object, at most 8 deep")
    group = next((k for k in ("all", "any", "not") if k in node), None)
    if group:
        if len(node) != 1 or group != "not" and not (isinstance(node[group], list) and node[group]):
            raise CheckError(f"{where}: '{group}' stands alone and needs conditions")
        for one in [node[group]] if group == "not" else node[group]:
            _condition(one, where, depth + 1)
        return
    ops = set(node) - {"fact"}
    if not isinstance(node.get("fact"), str) or len(ops) != 1 or not ops <= OPS:
        raise CheckError(f"{where}: a condition needs 'fact' and exactly one of {', '.join(sorted(OPS))}")
    op = ops.pop()
    value = node[op]
    if op in ("matches", "any_matches"):
        if not isinstance(value, str) or len(value) > MAX_PATTERN or re.search(r"[*+}]\)*[*+{]", value):
            raise CheckError(f"{where}: pattern too long, or with a repeated repeat (can take forever)")
        try:
            re.compile(value)
        except re.error as exc:
            raise CheckError(f"{where}: pattern: {exc}") from None
    if op in ("below", "above") and (isinstance(value, bool) or not isinstance(value, (int, float))) or op == "in" and not isinstance(value, list) or op == "version_below" and not isinstance(value, str) \
            or op in ("true", "empty") and not isinstance(value, bool):
        raise CheckError(f"{where}: the value of '{op}' has the wrong kind")


def validate(check: dict, where: str = "check") -> dict:
    if not isinstance(check, dict):
        raise CheckError(f"{where}: not an object")
    where = str(check.get("id", where))
    if MUST - set(check) or set(check) - FIELDS:
        raise CheckError(f"{where}: missing {sorted(MUST - set(check))}, unknown {sorted(set(check) - FIELDS)}")
    if not ID.fullmatch(where):
        raise CheckError(f"{where}: an id looks like family.name")
    for key, allowed in (("type", TYPES), ("scope", SCOPES), ("severity", SEVERITIES), ("confidence", CONFIDENCE)):
        if check[key] not in allowed:
            raise CheckError(f"{where}: {key} must be one of {', '.join(allowed)}")
    for key in ("title", "family", "source", "fix", "not_checked"):
        if not isinstance(check[key], str) or not check[key].strip():
            raise CheckError(f"{where}: {key} is empty")
    if re.search(r"\b(?:is|are) (?:vulnerable|safe|secure|clean|malicious)\b|\bproof\b|\bproves?\b", " ".join((check["title"], check["fix"])), re.I):
        raise CheckError(f"{where}: the text claims more than a check can know")
    need = check["requires"]
    if not isinstance(need, dict) or set(need) - {"service", "ports", "packages", "facts"} or not all(isinstance(v, list) for v in need.values()):
        raise CheckError(f"{where}: requires takes lists of service, ports, packages, facts")
    for key in ("cve", "cis", "cwe", "show"):
        if not isinstance(check.get(key, []), list):
            raise CheckError(f"{where}: {key} is a list")
    _condition(check["when"], where)
    return check


def load(root, only: list | None = None) -> tuple:
    """([checks], [problems]) of all packs under packs/check_packs. A broken pack is left out and named."""
    checks, problems, seen = [], [], set()
    for manifest in sorted((Path(root) / "packs" / "check_packs").glob("*/pack.json")):
        try:
            pack = json.loads(manifest.read_text(encoding="utf-8"))
            if only and pack["id"] not in only:
                continue
            rows = []
            for path in sorted(manifest.parent.glob("*.json")):
                if path.name == "pack.json":
                    continue
                data = json.loads(path.read_text(encoding="utf-8"))
                if data.get("format") != FORMAT or not isinstance(data.get("checks"), list):
                    raise CheckError(f"{path.name}: format must be {FORMAT} with a list of checks")
                rows += [{**validate(c, f"{path.name} number {i}"), "pack": f"{pack['id']} {pack['version']}"} for i, c in enumerate(data["checks"], 1)]
            names = [c["id"] for c in rows]
            twice = {n for n in names if names.count(n) > 1 or n in seen}
            if twice:
                raise CheckError(f"ids used twice: {', '.join(sorted(twice))}")
            if len(checks) + len(rows) > MAX_CHECKS:
                raise CheckError("too many checks")
            seen.update(names)
            checks += rows
        except (OSError, ValueError, KeyError, AttributeError, RecursionError) as exc:
            problems.append(f"pack {manifest.parent.name} was left out: {exc}")
    return checks, problems


def _one(op: str, wanted, seen) -> bool | None:
    if op == "empty":
        return (seen in ("", [], {})) is wanted
    if op == "true":
        return None if not isinstance(seen, bool) else seen is wanted
    if op == "equals":
        return seen == wanted
    if op == "in":
        return seen in wanted
    if op == "matches":
        return re.search(wanted, seen[:MAX_TEXT]) is not None if isinstance(seen, str) else None
    if op == "any_matches":
        return any(re.search(wanted, str(x)[:MAX_TEXT]) for x in seen) if isinstance(seen, (list, tuple)) else None
    if op == "version_below":
        return compare(seen, wanted) < 0 if isinstance(seen, str) and seen[:1].isdigit() else None
    if isinstance(seen, bool) or not isinstance(seen, (int, float)):
        return None
    return seen < wanted if op == "below" else seen > wanted


def holds(node: dict, facts: dict, missing: set) -> bool | None:
    if "not" in node:
        inner = holds(node["not"], facts, missing)
        return None if inner is None else not inner
    for group, stop in (("all", False), ("any", True)):
        if group in node:
            answers = [holds(n, facts, missing) for n in node[group]]
            return stop if stop in answers else None if None in answers else not stop
    seen = fact(facts, node["fact"])
    op = next(k for k in node if k != "fact")
    answer = None if seen is None else _one(op, node[op], seen)
    if answer is None:
        missing.add(node["fact"])
    return answer


def wanted(check: dict, facts: dict) -> bool:
    """Does this check belong to this service or host at all?"""
    need = check["requires"]
    return (not need.get("service") or facts.get("service") in need["service"]) and (not need.get("ports") or facts.get("port") in need["ports"]) \
        and all(p in (facts.get("packages") or {}) for p in need.get("packages", [])) and all(fact(facts, f) is not None for f in need.get("facts", []))


def _short(value) -> str:
    text = ", ".join(map(str, value)) if isinstance(value, (list, tuple)) else str(value)
    return text if len(text) <= 300 else text[:300] + " ..."


def run(checks: list, scope: str, facts: dict, types: tuple = tuple(TYPES)) -> list:
    """One row per check that belongs here: state is "seen", "not seen" or "not checked" with the missing facts."""
    rows = []
    for check in checks:
        if check["scope"] != scope or not wanted(check, facts):
            continue
        row = {"id": check["id"], "title": check["title"], "family": check["family"], "severity": check["severity"], "confidence": check["confidence"], "how": TYPES[check["type"]],
               "cve": check.get("cve", []), "cis": check.get("cis", []), "cwe": check.get("cwe", []), "source": check["source"], "fix": check["fix"], "not_checked": check["not_checked"], "pack": check["pack"]}
        missing: set = set()
        answer = holds(check["when"], facts, missing) if check["type"] in types else None
        row["state"] = {True: "seen", False: "not seen", None: "not checked"}[answer]
        if answer is None:
            row["why"] = "nothing was read about: " + ", ".join(sorted(missing)) if missing else f"checks of the kind '{check['type']}' were not asked for"
        else:
            row["evidence"] = {name: _short(fact(facts, name)) for name in check.get("show", []) if fact(facts, name) is not None}
        rows.append(row)
    return rows
