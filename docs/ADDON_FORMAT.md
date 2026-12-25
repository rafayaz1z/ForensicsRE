# Add-on format (shared document 2 of 4)

An add-on is a folder in `addons/` with an `addon.json` file.

| Field | Meaning |
|---|---|
| id | Short name with underscores, same as the folder name |
| name | Name shown to the user |
| description | One sentence |
| short | Optional. One sentence of at most 140 characters for the chat helper, when the description is longer |
| level | 1, 2, 3 or 1-2 (see the master plan) |
| status | complete, partial, planned, reserved |
| stage | The build stage where it is planned |
| version | Add-on version |
| suggests_for | Evidence or finding types that should trigger the chat helper to suggest it |
| entry | Optional. The Python file with the add-on's code, inside its folder (for example `analyze.py`). Only add-ons with status partial or complete are loaded |
| note | Optional. Short honest note for the Coverage Board: what works and what does not yet |

An add-on's entry file provides `run(case, evidence_id, root, manifest)`. It reads the
evidence read-only, checks the evidence fingerprint first, writes findings and outputs in
the case folder, and records start and finish in the custody log.

Slots (`slot.json`) are empty places for plug-ins: memory capture, cloud connectors,
team workers, validators and model packs. Their status is open or reserved.

An add-on never changes the core. It reads evidence, returns findings in the findings
format, and says what it could not check.
