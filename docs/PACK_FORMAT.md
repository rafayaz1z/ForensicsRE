# Pack format (shared document 3 of 4)

A pack is a numbered update of knowledge. It is a folder with a `pack.json` file.

| Field | Meaning |
|---|---|
| id | Unique name |
| type | version, format, rule, guide or model |
| name | Name shown to the user |
| version | Like 1.2.0. Only newer versions can be installed over older ones |
| description | What it adds |

Where they live: `packs/version_packs`, `format_packs`, `rule_packs`, `guide_packs`, `models`.

Install with: `python run.py packs install <folder>`.

Rules: packs are tested against known answers before release, and every custody log entry
and every report records the version of each pack in use. The tool never changes its own
behavior silently.
