"""Capabilities: plain statements of what a program CAN do, with the reason.

Analogy: looking at a toolbox, not watching the worker. A crowbar in the
box means the owner CAN open doors; it does not prove a break-in.
Normal software has many capabilities (an editor can read the clipboard).

How it works:
  1. build_features() turns a parsed PE or ELF (and the strings found in
     it) into simple facts: imported function names, libraries, section
     names, anomaly ids and counts.
  2. The rule engine runs the capability rule packs (for example
     packs/rule_packs/capabilities-core) over the file bytes and facts.
  3. Every match becomes a capability with its "why" lines.

Facts available to rules (all text is compared in lower case):
  lists:   import, library, export, section, anomaly, function (ELF static),
           linked (ELF: functions of a statically linked program: its symbol names, or C library
                  functions recognised by their bytes when it is stripped; G23)
  numbers: import_count, library_count, section_wx, max_section_entropy,
           max_code_section_entropy (PE, executable sections only), file_entropy, overlay_size, is_dll, signed, stripped,
           is_dotnet (PE: VALID CLR header), has_clr_directory (PE: .NET directory entry filled in, maybe fake),
           static, urls, ips, domains, emails, paths, registry_keys,
           commands, base64_blobs
"""
from __future__ import annotations

import re
from pathlib import Path

from forensicsre.engines.rules import load_rule_packs

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
NOT_CHECKED = [
    "did not run the file (static analysis only)",
    "did not unpack packed or compressed code",
    "functions looked up while running (GetProcAddress, dlsym) are not in the import list",
    "text that is encrypted or built while running is not visible",
]
_FACT = re.compile(r'^(\w+)\("(.*)"\)(?: -> (.*))?$')
_FACT_WORDS = {"import": "imports", "library": "uses library", "export": "exports",
               "section": "has section", "anomaly": "structure check", "function": "contains function",
               "linked": "links in"}
_KIND_COUNTS = {"url": "urls", "ip": "ips", "domain": "domains", "email": "emails", "path": "paths",
                "registry": "registry_keys", "command": "commands", "base64": "base64_blobs"}


def project_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _names(values):
    return {v for v in values if v}


def build_features(parsed: dict, strings_result: dict | None = None) -> dict:
    """Turn parser output into facts for the rule engine."""
    f: dict = {}
    counts = (strings_result or {}).get("counts", {})
    for kind, name in _KIND_COUNTS.items():
        if strings_result is not None:
            f[name] = counts.get(kind, 0)
    if not parsed or not parsed.get("ok"):
        return f

    f["anomaly"] = _names(a["id"] for a in parsed.get("anomalies", []))
    f["file_entropy"] = parsed.get("entropy", 0.0)
    overlay = parsed.get("overlay") or {}
    f["overlay_size"] = overlay.get("size_without_certificate", overlay.get("size", 0))

    if parsed["format"] == "pe":
        entries = parsed.get("imports", []) + parsed.get("delay_imports", [])
        f["import"] = _names(fn.get("name") for d in entries for fn in d["functions"])
        f["import_count"] = sum(len(d["functions"]) for d in parsed.get("imports", []))
        libs = _names(d["dll"].lower() for d in entries)
        f["library"] = libs | {lib.rsplit(".", 1)[0] for lib in libs}
        f["library_count"] = len({d["dll"].lower() for d in parsed.get("imports", [])})
        exports = parsed.get("exports") or {}
        f["export"] = _names(fn.get("name") for fn in exports.get("functions", []))
        sections = parsed.get("sections", [])
        f["section"] = _names(s["name"] for s in sections)
        f["section_wx"] = sum(1 for s in sections if s["writable"] and s["executable"])
        # G20: the embedded resources of a valid .NET program are not code and are left out.
        # Since 0.16.1 also the .rsrc section of a valid .NET program (icons, version text).
        dotnet = bool((parsed.get("clr") or {}).get("valid"))
        f["max_section_entropy"] = max([s.get("entropy_without_resources", s["entropy"]) for s in sections
                                        if s["entropy"] is not None and not (dotnet and s["name"] == ".rsrc")] or [0.0])
        # Executable sections only (added in rule pack 0.2.0, G6 P2): compressed pictures in .rsrc are not code.
        f["max_code_section_entropy"] = max([s.get("entropy_without_resources", s["entropy"]) for s in sections
                                             if s["executable"] and s["entropy"] is not None] or [0.0])
        f["is_dll"] = int(parsed.get("is_dll", False))
        # G21 (6e-1): is_dotnet = a VALID CLR header (pe._parse_clr); a fake, damaged or unread one is 0.
        # has_clr_directory = the loose fact "the .NET directory entry is filled in" (the parser's is_dotnet).
        f["is_dotnet"] = int(bool((parsed.get("clr") or {}).get("valid")))
        f["has_clr_directory"] = int(parsed.get("is_dotnet", False))
        f["signed"] = int((parsed.get("certificate") or {}).get("present", False))
    elif parsed["format"] == "elf":
        f["import"] = _names(i["name"] for i in parsed.get("imports", []))
        f["import_count"] = len(parsed.get("imports", []))
        f["library"] = _names(parsed.get("libraries", []))
        f["library_count"] = len(parsed.get("libraries", []))
        f["export"] = _names(e["name"] for e in parsed.get("exports", []))
        f["function"] = _names(parsed.get("functions", []))
        sections = parsed.get("sections", [])
        loads = [s for s in parsed.get("segments", []) if s["type_name"] == "LOAD"]
        f["section"] = _names(s["name"] for s in sections)
        f["section_wx"] = (sum(1 for s in sections if s["writable"] and s["executable"])
                           + sum(1 for s in loads if s["writable"] and s["executable"]))
        source = sections if sections else loads  # no section table: use the loader's segments
        f["max_section_entropy"] = max([s["entropy"] for s in source if s.get("entropy") is not None] or [0.0])
        stripped = parsed.get("symbols", {}).get("stripped", True)
        if stripped is not None:   # None: not known (G17), so the fact is left out rather than guessed
            f["stripped"] = int(stripped)
        if parsed.get("linking") in ("static", "dynamic"):
            f["static"] = int(parsed["linking"] == "static")
        if parsed.get("linking") == "static" and f["function"]:
            # G23: a static program imports nothing; the library functions linked into it (names kept, not stripped).
            f["linked"] = set(f["function"])
        elif parsed.get("linking") == "static" and parsed.get("recognised_functions"):
            f["linked"] = set(parsed["recognised_functions"])   # stripped: C library functions known by their bytes (functions.py)
    return f


def _why(match: dict) -> list:
    lines = []
    for fact in match.get("matched_features", []):
        m = _FACT.match(fact)
        if m:
            word = _FACT_WORDS.get(m.group(1), m.group(1))
            lines.append(f"{word} {m.group(3) or m.group(2)}")
        else:
            lines.append(fact)
    for s in match.get("matched_strings", []):
        times = f"{s['count']}{'+' if s['count_capped'] else ''} time{'s' if s['count'] != 1 else ''}"
        lines.append(f"contains \"{s['preview']}\" at offset {s['offsets'][0]:#x} ({times})")
    return lines


def analyze(data: bytes, parsed: dict, strings_result: dict | None = None, ruleset=None,
            root=None, time_limit: float = 10.0, skip: tuple | None = None) -> dict:
    """Run capability rules. Returns capabilities sorted by severity, plus what was not checked."""
    if ruleset is None:
        ruleset = load_rule_packs(root or project_root())
    ok = bool(parsed and parsed.get("ok"))
    scope = parsed["format"] if ok and parsed.get("format") in ("pe", "elf") else "file"
    features = build_features(parsed, strings_result)
    result = ruleset.match(data, features=features, scope=scope, filesize=len(data), time_limit=time_limit, max_scan=max(len(data), 1), skip=skip)

    caps = []
    for m in result["matches"]:
        caps.append({
            "id": m["id"], "title": m["title"], "description": m["description"],
            "severity": m["severity"], "confidence": m["confidence"], "attack": m["attack"],
            "why": _why(m), "not_checked": m.get("not_checked", []), "origin": m["origin"],
            "alone_is_enough": bool(m.get("alone_is_enough", False)),
        })
    caps.sort(key=lambda c: (SEVERITY_ORDER.get(c["severity"], 9), c["id"]))
    not_checked = list(NOT_CHECKED)
    if result["truncated"]:
        not_checked.append("rule matching stopped early (size or time limit); results are partial")
    if not ok:
        not_checked.append("the file could not be read as a Windows or Linux program, so only "
                           "byte and text rules ran")
    return {
        "capabilities": caps,
        "scope": scope,
        "rules_run": result["rules_run"],
        "rule_sources": ruleset.sources,
        "unavailable_features": result["unavailable_features"],
        "warnings": result["warnings"],
        "truncated": result["truncated"],
        "not_checked": not_checked,
    }
