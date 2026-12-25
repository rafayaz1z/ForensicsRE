"""Coverage Board: one honest table of what is Complete, Partial, Planned, Reserved or Open."""
from __future__ import annotations

import json
from pathlib import Path

from . import addons, packs

ORDER = {"complete": 0, "partial": 1, "open": 2, "planned": 3, "reserved": 4}
LABEL = {"complete": "Complete", "partial": "Partial", "open": "Open",
         "planned": "Planned", "reserved": "Reserved"}


def build_board(root) -> list:
    root = Path(root)
    rows = []
    core_file = Path(__file__).resolve().parent.parent / "data" / "core_components.json"
    for item in json.loads(core_file.read_text(encoding="utf-8")):
        rows.append({"kind": "Core", "name": item["name"], "status": item["status"],
                     "where": f"Stage {item['stage']}", "note": item.get("note", "")})
    for item in addons.list_addons(root):
        status = "planned" if "error" in item and item.get("status") not in addons.STATUSES else item["status"]
        rows.append({"kind": "Add-on", "name": item["name"], "status": status,
                     "where": f"Level {item.get('level', '?')}, Stage {item.get('stage', '?')}",
                     "note": item.get("error", item.get("note", ""))})
    for item in addons.list_slots(root):
        rows.append({"kind": "Slot", "name": item["name"], "status": item["status"],
                     "where": f"Stage {item.get('stage', '?')}", "note": item.get("note", "")})
    for item in packs.list_packs(root):
        if "error" in item:
            rows.append({"kind": "Pack", "name": item["id"], "status": "planned",
                         "where": "-", "note": item["error"]})
        else:
            rows.append({"kind": "Pack", "name": f"{item['name']} v{item['version']}",
                         "status": "partial", "where": item["type"], "note": "installed"})
    return rows


def summary(rows: list) -> dict:
    counts = {key: 0 for key in ORDER}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    return counts


def render_text(rows: list) -> str:
    widths = (7, 40, 9, 22)
    header = f"{'Kind':<{widths[0]}} {'Name':<{widths[1]}} {'Status':<{widths[2]}} {'Where':<{widths[3]}}"
    lines = [header, "-" * len(header)]
    for row in sorted(rows, key=lambda r: (["Core", "Add-on", "Slot", "Pack"].index(r["kind"]), ORDER.get(r["status"], 9), r["name"])):
        lines.append(f"{row['kind']:<{widths[0]}} {row['name'][:widths[1]]:<{widths[1]}} "
                     f"{LABEL.get(row['status'], row['status']):<{widths[2]}} {row['where']:<{widths[3]}}")
    counts = summary(rows)
    lines.append("")
    lines.append("Totals: " + ", ".join(f"{LABEL[k]} {counts[k]}" for k in ORDER))
    return "\n".join(lines)


def render_markdown(rows: list) -> str:
    out = ["# ForensicsRE Coverage Board", "", "| Kind | Name | Status | Where | Note |", "|---|---|---|---|---|"]
    for row in sorted(rows, key=lambda r: (["Core", "Add-on", "Slot", "Pack"].index(r["kind"]), ORDER.get(r["status"], 9), r["name"])):
        out.append(f"| {row['kind']} | {row['name']} | {LABEL.get(row['status'], row['status'])} | {row['where']} | {row['note']} |")
    counts = summary(rows)
    out += ["", "Totals: " + ", ".join(f"{LABEL[k]} {counts[k]}" for k in ORDER), ""]
    return "\n".join(out)
