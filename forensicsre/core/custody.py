"""Chain of custody log.

Analogy: a diary where every page carries the fingerprint of the page before it.
If anyone edits, deletes or reorders a page, the chain breaks and verify() says so.

Honest note: this makes tampering EASY TO DETECT. It does not make tampering
impossible. Keep a copy of the final fingerprint in your report.

Stage 3a2 (gap G24, 2026-12-12): a damaged line (not UTF-8, not JSON, a half line after a power cut, not an object,
a missing field, an empty line, a missing final line break) never crashes the reader. verify() reports
"at line N: <reason>" for the FIRST damaged or broken line and never says "chain intact" while any line is damaged.
Nothing here skips, repairs or rewrites a line: reading and verifying never write to the file. A new entry written
after a half line starts on a fresh line, so the damaged bytes stay exactly as they were.

Stage 3f3 (2026-12-12): record() holds a lock on a separate empty file (custody.lock next to the log) while it reads
the last entry and appends the new one, so two ForensicsRE programs can never give two entries the same sequence
number or the same previous fingerprint. The lock is held by the operating system (released if the program dies);
after LOCK_TIMEOUT seconds record() raises TimeoutError (an OSError) and writes nothing. The entry format is unchanged.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from .. import TOOL_NAME, __version__
from .locking import file_lock

GENESIS = "0" * 64
REQUIRED = ("seq", "time", "actor", "action", "detail", "tool", "packs", "prev_hash", "entry_hash")
MAX_REASON = 200
LOCK_TIMEOUT = 30.0               # seconds a writer waits for another writer (3f3)


def _canonical(entry: dict) -> str:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _entry_hash(entry_without_hash: dict) -> str:
    return hashlib.sha256(_canonical(entry_without_hash).encode("utf-8")).hexdigest()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _short(text: str) -> str:
    return text if len(text) <= MAX_REASON else text[:MAX_REASON] + "..."


class CustodyLog:
    def __init__(self, path, actor: str, packs_snapshot=None):
        self.path = Path(path)
        self.actor = actor
        self._packs_snapshot = packs_snapshot or (lambda: {})

    # ----- reading (never writes) ----------------------------------------------------------------------------------
    def lines(self) -> list:
        """Every physical line, in order: {"line": N, "entry": dict or None, "reason": None or why it is unreadable}.

        Only reading problems are reported here (UTF-8, JSON, not an object, empty line, half line). Chain problems
        (missing field, sequence, links, changed content) are found by verify().
        """
        if not self.path.exists():
            return []
        data = self.path.read_bytes()
        if not data:
            return []
        pieces = data.split(b"\n")
        complete = data.endswith(b"\n")
        if complete:
            pieces = pieces[:-1]                     # the empty piece after the final line break
        out = []
        for number, raw in enumerate(pieces, start=1):
            last_unfinished = (number == len(pieces)) and not complete
            row = {"line": number, "entry": None, "reason": None}
            out.append(row)
            if not raw.strip():
                row["reason"] = "empty line (the log never writes empty lines)"
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                row["reason"] = "not valid UTF-8 text"
                continue
            try:
                entry = json.loads(text)
            except json.JSONDecodeError as exc:
                row["reason"] = _short(("half line: the write was probably cut off; " if last_unfinished else "")
                                       + f"not valid JSON ({exc.msg})")
                continue
            if not isinstance(entry, dict):
                row["reason"] = "not a JSON object"
                continue
            row["entry"] = entry
            if last_unfinished:
                row["reason"] = "the last line has no line break: the write may have been cut off"
        return out

    def entries(self) -> list:
        """The entries that can be read (damaged lines are not entries; verify() reports them)."""
        return [r["entry"] for r in self.lines() if r["entry"] is not None]

    def verify(self):
        """Return (ok, message, count). On failure the message is "at line N: <reason>" for the first problem.

        count is the number of lines in the log (damaged lines included).
        """
        rows = self.lines()
        prev = GENESIS
        for row in rows:
            n, entry = row["line"], row["entry"]
            if entry is None:
                return False, f"at line {n}: {row['reason']}", len(rows)
            missing = [k for k in REQUIRED if k not in entry]
            if missing:
                return False, f"at line {n}: missing field '{missing[0]}'", len(rows)
            if entry["seq"] != n:
                return False, (f"at line {n}: sequence number is {_short(repr(entry['seq']))}, expected {n} "
                               "(missing, added or reordered entry)"), len(rows)
            if entry["prev_hash"] != prev:
                return False, f"at line {n}: link to the previous entry is broken (prev_hash does not match)", len(rows)
            body = {k: v for k, v in entry.items() if k != "entry_hash"}
            if _entry_hash(body) != entry["entry_hash"]:
                return False, f"at line {n}: content was changed after it was written (entry_hash does not match)", len(rows)
            if row["reason"]:
                return False, f"at line {n}: {row['reason']}", len(rows)
            prev = entry["entry_hash"]
        return True, "chain intact", len(rows)

    def last_hash(self) -> str:
        """entry_hash of the last readable entry (GENESIS for an empty log). Meaningful only when verify() is OK."""
        for entry in reversed(self.entries()):
            if isinstance(entry.get("entry_hash"), str):
                return entry["entry_hash"]
        return GENESIS

    # ----- writing (append only) -----------------------------------------------------------------------------------
    def record(self, action: str, detail: dict | None = None) -> dict:
        # 3f3: reading the last entry and appending happen under one lock (custody.lock), never interleaved.
        with file_lock(self.path.with_suffix(".lock"), timeout=LOCK_TIMEOUT, what="custody log"):
            return self._append(action, detail)

    def _append(self, action: str, detail: dict | None) -> dict:
        rows = self.lines()
        entry = {
            # The line this entry will occupy. On a damaged log verify() still fails at the damaged line.
            "seq": len(rows) + 1,
            "time": utc_now(),
            "actor": self.actor,
            "action": action,
            "detail": detail or {},
            "tool": {"name": TOOL_NAME, "version": __version__},
            "packs": self._packs_snapshot(),
            "prev_hash": self.last_hash(),
        }
        entry["entry_hash"] = _entry_hash(entry)
        # A half line left by a power cut must not swallow the new entry: start on a fresh line.
        prefix = ""
        if rows and self.path.read_bytes()[-1:] != b"\n":
            prefix = "\n"
        with open(self.path, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(prefix + _canonical(entry) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        return entry
