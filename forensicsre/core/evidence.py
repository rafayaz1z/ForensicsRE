"""Evidence register: add evidence, fingerprint it, and re-check it later.

Rule: evidence is registered IN PLACE and only ever opened read-only.
The tool never writes to an evidence file.
"""
from __future__ import annotations

import json
from pathlib import Path

from .custody import CustodyLog, utc_now
from .hashing import hash_file


class EvidenceStore:
    def __init__(self, case_dir, custody: CustodyLog):
        self.path = Path(case_dir) / "evidence.json"
        self.custody = custody

    def all(self) -> list:
        if not self.path.exists():
            return []
        return json.loads(self.path.read_text(encoding="utf-8"))

    def _save(self, items: list) -> None:
        self.path.write_text(json.dumps(items, indent=2, ensure_ascii=False), encoding="utf-8")

    def add(self, path, note: str = "") -> dict:
        source = Path(path).expanduser().resolve()
        if not source.exists():
            raise FileNotFoundError(f"evidence not found: {source}")
        if not source.is_file():
            raise ValueError("Stage 0 accepts single files only (disks and folders come in later stages)")
        items = self.all()
        digests = hash_file(source)
        item = {
            "id": f"E{len(items) + 1:03d}",
            "path": str(source),
            "size": digests["size"],
            "sha256": digests["sha256"],
            "md5": digests["md5"],
            "added": utc_now(),
            "note": note,
            "type": "unidentified",  # the Evidence identifier arrives in a later stage
        }
        items.append(item)
        self._save(items)
        self.custody.record("evidence_added", {
            "evidence_id": item["id"], "path": item["path"], "size": item["size"],
            "sha256": item["sha256"], "md5": item["md5"], "note": note,
        })
        return item

    def verify(self) -> list:
        """Re-hash every evidence item and compare with the stored fingerprints."""
        results = []
        for item in self.all():
            result = {"evidence_id": item["id"], "path": item["path"]}
            try:
                now = hash_file(item["path"])
                result["ok"] = now["sha256"] == item["sha256"] and now["md5"] == item["md5"]
                result["sha256_now"] = now["sha256"]
            except OSError as exc:
                result["ok"] = False
                result["error"] = str(exc)
            results.append(result)
            self.custody.record("evidence_verified", {
                "evidence_id": item["id"], "ok": result["ok"], "error": result.get("error"),
            })
        return results
