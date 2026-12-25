"""Build small hand-built CASES for tests (Stage 3b), like builders.py builds files.

Every case lives in a temporary folder. Times are fixed with `frozen_time()` so the files are the same on every run.
Nothing here is real evidence: the "evidence" files are tiny hand-built programs or plain bytes.
"""
from __future__ import annotations

import json
import shutil
import sys
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from builders import build_elf  # noqa: E402
from forensicsre.core import addons  # noqa: E402
from forensicsre.core.case import Case  # noqa: E402

FIXED = "2026-12-12T09:00:00+00:00"


@contextmanager
def frozen_time(value: str = FIXED):
    """Every module that stamps a time uses the same fixed value."""
    targets = ("forensicsre.core.custody.utc_now", "forensicsre.core.findings.utc_now",
               "forensicsre.core.case.utc_now", "forensicsre.core.evidence.utc_now")
    patches = [mock.patch(t, lambda: value) for t in targets]
    for p in patches:
        p.start()
    try:
        yield
    finally:
        for p in patches:
            p.stop()


def new_case(base: Path, case_id: str = "T3B", title: str = "hand-built test case") -> Case:
    # A real case folder sits inside a project folder that has packs/ (the custody log and the report read the pack
    # versions from there). Copy the project's packs so the hand-built case looks the same.
    if not (base / "packs").exists():
        shutil.copytree(ROOT / "packs", base / "packs")
    with frozen_time():
        return Case.create(base, case_id, "Test Examiner", title, True)


def add_evidence(case: Case, name: str, data: bytes, note: str = "") -> dict:
    folder = case.root / "evidence-files"
    folder.mkdir(exist_ok=True)
    path = folder / name
    path.write_bytes(data)
    with frozen_time():
        return case.evidence.add(path, note)


def analyze(case: Case, evidence_id: str, addon: str = "programs_malware") -> dict:
    module, manifest = addons.load_entry(ROOT, addon)
    with frozen_time():
        return module.run(case, evidence_id, root=ROOT, manifest=manifest)


def add_finding(case: Case, **kw):
    with frozen_time():
        f = case.findings.add(**kw)
        detail = {"finding_id": f.id, "severity": f.severity, "source": f.source, "title": f.title}
        if f.corrects:
            detail["corrects"] = f.corrects
        case.custody.record("finding_added", detail)
    return f


def analyzed_case(base: Path) -> Case:
    """One hand-built ELF program, analyzed, plus a manual finding and a correction."""
    case = new_case(base)
    ev = add_evidence(case, "tool.elf", build_elf(imports=("socket", "connect", "getaddrinfo", "execve", "dup2"),
                                                  text=b"\x90" * 16 + b"/bin/sh\x00"))
    analyze(case, ev["id"])
    first = add_finding(case, title="Manual note: seen on the desktop", severity="low", evidence_id=ev["id"],
                        source="manual")
    add_finding(case, title="Correction: seen in the Downloads folder", severity="low", evidence_id=ev["id"],
                source="manual", confidence="high", not_checked=["who copied it there"], corrects=first.id)
    return case


def damage_findings_line(case: Case, text: bytes = b'{"id": "F9999", "title": ') -> int:
    """Append a half line to findings.jsonl (like a power cut). Returns its line number."""
    path = case.findings.path
    with open(path, "ab") as fh:
        fh.write(text + b"\n")
    return len(path.read_bytes().splitlines())


def break_custody_line(case: Case, line: int, **changes) -> None:
    """Change one field of one custody line, without fixing its hash (a broken chain)."""
    path = case.custody.path
    lines = path.read_bytes().split(b"\n")
    entry = json.loads(lines[line - 1])
    entry.update(changes)
    lines[line - 1] = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    path.write_bytes(b"\n".join(lines))


def snapshot_tree(folder: Path) -> dict:
    """Every file under folder: bytes and modification time (to prove nothing was written)."""
    out = {}
    for p in sorted(folder.rglob("*")):
        if p.is_file():
            out[str(p.relative_to(folder))] = (p.read_bytes(), p.stat().st_mtime_ns)
    return out
