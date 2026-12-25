"""Add-on and slot loader. Reads addon.json / slot.json manifests."""
from __future__ import annotations

import json
from pathlib import Path

STATUSES = ("complete", "partial", "planned", "reserved", "open")
ADDON_REQUIRED = ("id", "name", "description", "level", "status")
LEVELS = ("1", "2", "3", "1-2")
# Folders that hold a slot.json (reserved or open places for plug-ins)
SLOT_FOLDERS = ("plugins/memory_capture", "connectors/cloud", "workers", "validators", "packs/models")


def _validate_common(data: dict, required) -> list:
    problems = [f"missing field '{key}'" for key in required if key not in data]
    if data.get("status") not in STATUSES:
        problems.append(f"status must be one of {', '.join(STATUSES)}")
    return problems


def list_addons(root) -> list:
    out = []
    for manifest in sorted((Path(root) / "addons").glob("*/addon.json")):
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            out.append({"id": manifest.parent.name, "name": manifest.parent.name,
                        "status": "planned", "error": f"unreadable addon.json: {exc}"})
            continue
        problems = _validate_common(data, ADDON_REQUIRED)
        if str(data.get("level")) not in LEVELS:
            problems.append("level must be 1, 2, 3 or 1-2")
        if problems:
            data["error"] = "; ".join(problems)
        out.append(data)
    return out


def load_entry(root, addon_id: str):
    """Load an add-on's code from the file named by "entry" in its addon.json.

    Returns (module, manifest). Add-ons stay outside the core package, so the
    core works without them (CLAUDE.md rule 8).
    """
    import importlib.util

    folder = (Path(root) / "addons" / addon_id).resolve()
    manifest_path = folder / "addon.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"add-on '{addon_id}' is not installed")
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    entry = data.get("entry")
    if not entry or data.get("status") in ("planned", "reserved"):
        raise ValueError(f"add-on '{addon_id}' has no working code yet (status: {data.get('status')})")
    path = (folder / entry).resolve()
    if folder not in path.parents or not path.is_file():
        raise ValueError(f"add-on '{addon_id}': entry file '{entry}' must be a file inside its folder")
    spec = importlib.util.spec_from_file_location(f"forensicsre_addon_{addon_id}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, data


def list_slots(root) -> list:
    out = []
    for folder in SLOT_FOLDERS:
        manifest = Path(root) / folder / "slot.json"
        if not manifest.is_file():
            continue
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            out.append({"id": folder, "name": folder, "status": "reserved", "error": str(exc)})
            continue
        problems = _validate_common(data, ("id", "name", "description", "status"))
        if problems:
            data["error"] = "; ".join(problems)
        out.append(data)
    return out
