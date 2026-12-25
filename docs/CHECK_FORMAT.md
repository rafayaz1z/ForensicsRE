# Check packs (`forensicsre-checks/1`)

A check is a question about facts that the tool has read. It is data, not code: it cannot send or run anything. Packs live in `packs/check_packs/<id>/`
(`pack.json` with type `check`, and one or more JSON files with `{"format": "forensicsre-checks/1", "checks": [...]}`). `run.py vuln checks` lists them.

| Field | Meaning |
|---|---|
| `id`, `title`, `family` | `ssh.cipher-cbc`; a plain sentence; the group |
| `type` | `safe`: what the service says about itself; `active`: the tool asked a harmless question; `authenticated`: read with a login or on the system itself |
| `scope` | `service` (asked once per open port) or `host` (once per computer) |
| `severity`, `confidence` | info, low, medium, high, critical; low, medium, high |
| `requires` | lists of `service`, `ports`, `packages`, `facts`: the check is only asked where all of them fit |
| `when` | the condition, see below |
| `show` | facts that are shown as evidence |
| `cve`, `cis`, `cwe` | numbers (lists), optional |
| `source`, `fix`, `not_checked` | who advises this; what helps; what this check does NOT look at. None of them may be empty |

Conditions: `{"fact": "tls.certificate.days", "below": 0}` with one of `equals`, `in`, `matches`, `any_matches` (one entry of a list fits a pattern), `below`, `above`, `version_below`, `true`, `empty`;
groups `{"all": [...]}`, `{"any": [...]}`, `{"not": {...}}`.

**Three answers.** A condition is yes, no, or unknown when the fact was not read. Unknown becomes "not checked" in the report, with the names of the missing facts. It never becomes "not seen".

**Refused when loading:** unknown or missing fields, patterns with a repeated repeat, texts such as "is vulnerable" or "proves". A pack with one broken check is left out as a whole, and that is reported.
