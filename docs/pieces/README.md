# Pieces built on their own branches (2026-12-18 and later)

> **Note of 2026-12-19:** this text describes the state **before the merges of 2026-12-18**. It is kept as it was written. All four pieces are
> in `main` since then, some with changes. Today's state: `CLAUDE.md` section 14 and `docs/HISTORY.md`.

Each branch made from `main` writes its record into one file here, `docs/pieces/<branch>.md`, and does **not** change the
shared files (`CLAUDE.md`, `docs/HISTORY.md`, `docs/GAPS.md`, `docs/COVERAGE_BOARD.md`, the add-on version). Several
such branches made from the same `main` would otherwise all change the same lines and could not be merged one after the
other without conflicts. The file says exactly what to change in the shared files; that is done in one docs commit on
`main` right after the merge (version, gap text, Board, section 14), followed by the full tests.

While such a branch is not merged, its findings carry the add-on version of `main`: do not use a branch for a real case.
