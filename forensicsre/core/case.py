"""Case manager: a case is a folder holding evidence records, findings and the custody log."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from .. import TOOL_NAME, __version__
from . import packs
from .custody import CustodyLog, utc_now
from .evidence import EvidenceStore
from .findings import FindingStore

CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$")
AUTH_STATEMENT = (
    "I confirm that I am authorized to examine this evidence, and that I will use "
    "this tool only on systems and data I own or have written permission to examine."
)


def check_case_id(case_id) -> str:
    """3f3: a case id is a plain name (letters, numbers, - and _; 2 to 64 characters), checked with fullmatch so a
    trailing line break, a path such as "../x" or an absolute path is refused."""
    if not (isinstance(case_id, str) and CASE_ID_RE.fullmatch(case_id)):
        raise ValueError("case id may only use letters, numbers, - and _ (2 to 64 characters); paths are refused")
    return case_id


def is_link(path: Path) -> bool:
    """True for a symlink or a Windows junction (3f3). os.path.isjunction exists from Python 3.12."""
    isjunction = getattr(os.path, "isjunction", None)
    return path.is_symlink() or bool(isjunction and isjunction(path))


def refuse_link(path: Path, what: str) -> None:
    if is_link(path):
        raise ValueError(f"the {what} {path} is a link (symlink or junction); refused, because writes would go "
                         "somewhere else")


def _write_new_json(final: Path, data: dict) -> None:
    """Session 2026-12-13d: write a new JSON file atomically. <name>.partial is opened create-only ("xb": an existing
    file is never replaced), written, flushed and fsync'ed, then renamed to the final name. A crash leaves either no
    file or a .partial file, never a half-written final file; the .partial file is never deleted."""
    partial = final.with_name(final.name + ".partial")
    with open(partial, "xb") as handle:
        handle.write(json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8"))
        handle.flush()
        os.fsync(handle.fileno())
    os.rename(partial, final)


class Case:
    def __init__(self, root, case_id: str):
        check_case_id(case_id)
        self.root = Path(root)
        self.case_id = case_id
        self.dir = self.root / "cases" / case_id
        refuse_link(self.dir, "case folder")
        refuse_link(self.dir / "reports", "reports folder")
        if not (self.dir / "case.json").is_file():
            raise FileNotFoundError(f"case '{case_id}' not found in {self.root / 'cases'}")
        self.meta = json.loads((self.dir / "case.json").read_text(encoding="utf-8"))
        self.custody = CustodyLog(self.dir / "custody.jsonl", self.meta["examiner"],
                                  packs_snapshot=lambda: packs.snapshot(self.root))
        self.evidence = EvidenceStore(self.dir, self.custody)
        self.findings = FindingStore(self.dir / "findings.jsonl")

    def reports_dir(self) -> Path:
        """The reports folder, made if missing; refused if it is a link (checked again right before writing)."""
        reports = self.dir / "reports"
        refuse_link(reports, "reports folder")
        reports.mkdir(exist_ok=True)
        refuse_link(reports, "reports folder")
        return reports

    @classmethod
    def create(cls, root, case_id: str, examiner: str, title: str, authorized: bool, description: str = "") -> "Case":
        check_case_id(case_id)
        if not (examiner or "").strip():
            raise ValueError("examiner name is required")
        if not authorized:
            raise PermissionError("authorization was not confirmed, so no case was created")
        case_dir = Path(root) / "cases" / case_id
        if case_dir.exists():
            raise FileExistsError(f"case '{case_id}' already exists")
        for sub in ("work", "reports"):
            (case_dir / sub).mkdir(parents=True)
        meta = {
            "case_id": case_id, "title": title, "examiner": examiner.strip(),
            "created": utc_now(), "tool": {"name": TOOL_NAME, "version": __version__},
            "authorization": {"confirmed": True, "statement": AUTH_STATEMENT, "time": utc_now()},
        }
        if description:                     # GUI v2 New Case wizard (2026-12-23); left out when not given
            meta["description"] = description
        _write_new_json(case_dir / "case.json", meta)
        case = cls(root, case_id)
        case.custody.record("case_created", {"case_id": case_id, "title": title})
        case.custody.record("authorization_confirmed", {"statement": AUTH_STATEMENT})
        return case
