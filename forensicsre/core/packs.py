"""Pack manager: numbered, tested updates (rules, version maps, guides, models).

Analogy: apps on a phone. The tool stays the same, packs add knowledge,
and every report records which pack versions were used.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

PACK_TYPES = {
    "version": "version_packs",   # memory maps for Windows/Linux builds
    "format": "format_packs",     # more file types and disk formats
    "rule": "rule_packs",         # detection patterns
    "guide": "guide_packs",       # playbooks and suggestion rules
    "check": "check_packs",       # questions of the vulnerability scanner
    "model": "models",            # learned models (later)
}
REQUIRED = ("id", "type", "name", "version", "description")


def parse_version(text: str) -> tuple:
    try:
        return tuple(int(part) for part in str(text).split("."))
    except ValueError:
        raise ValueError(f"version '{text}' must look like 1.2.0")


def validate_manifest(data: dict) -> list:
    problems = [f"missing field '{key}'" for key in REQUIRED if key not in data]
    if "type" in data and data["type"] not in PACK_TYPES:
        problems.append(f"type must be one of {', '.join(PACK_TYPES)}")
    if "version" in data:
        try:
            parse_version(data["version"])
        except ValueError as exc:
            problems.append(str(exc))
    return problems


def list_packs(root) -> list:
    root = Path(root)
    found = []
    for folder in PACK_TYPES.values():
        base = root / "packs" / folder
        if not base.is_dir():
            continue
        for manifest in sorted(base.glob("*/pack.json")):
            try:
                data = json.loads(manifest.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                found.append({"id": manifest.parent.name, "error": f"unreadable pack.json: {exc}"})
                continue
            problems = validate_manifest(data)
            if problems:
                data["error"] = "; ".join(problems)
            data["path"] = str(manifest.parent)
            found.append(data)
    return found


def snapshot(root) -> dict:
    """{pack_id: version} for the custody log and reports."""
    return {p["id"]: p["version"] for p in list_packs(root) if "error" not in p}


def install_pack(root, source_dir) -> dict:
    root, source = Path(root), Path(source_dir)
    manifest = source / "pack.json"
    if not manifest.is_file():
        raise FileNotFoundError(f"no pack.json found in {source}")
    data = json.loads(manifest.read_text(encoding="utf-8"))
    problems = validate_manifest(data)
    if problems:
        raise ValueError("invalid pack: " + "; ".join(problems))
    target = root / "packs" / PACK_TYPES[data["type"]] / data["id"]
    if target.exists():
        old = json.loads((target / "pack.json").read_text(encoding="utf-8"))
        if parse_version(data["version"]) <= parse_version(old["version"]):
            raise ValueError(
                f"pack {data['id']} version {old['version']} is already installed "
                f"(new one is {data['version']}); only newer versions can be installed"
            )
        shutil.rmtree(target)
    shutil.copytree(source, target)
    return data
