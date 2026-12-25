# Rule format (forensicsre-rules/1)

Our own rule format. Read by `forensicsre/engines/rules/engine.py`. Standard library only.

Analogy: a rule is a "wanted poster". It lists clues and says how many must be seen.

## Where rules live

A **rule pack** is a folder with `pack.json` (`"type": "rule"`, see PACK_FORMAT.md) and a
`rules/` folder of `*.json` files:

```
packs/rule_packs/<pack-id>/
  pack.json
  rules/
    something.json
```

Each rule file:

```json
{
  "format": "forensicsre-rules/1",
  "rules": [ { ...rule... }, { ...rule... } ]
}
```

## One rule

| Field | Required | Meaning |
|---|---|---|
| id | yes | Unique name: letters, digits, `_`, `.`, `-` (max 100) |
| title | yes | Plain-language statement shown to the examiner, e.g. "Can inject code into other processes" |
| condition | yes | When the rule fires (see below) |
| description | no | Longer explanation |
| severity | no | info (default), low, medium, high, critical |
| confidence | no | low, medium (default), high |
| attack | no | MITRE ATT&CK technique IDs, e.g. `["T1055", "T1547.001"]` |
| scope | no | `["any"]` (default), or any of `"pe"`, `"elf"`, `"file"` (file = not a program) |
| strings | no | Named clues, see below |
| tags, references, not_checked | no | Lists of texts. `not_checked` is copied into findings |
| author | no | Text |
| notes | no | Text for the people who write rules: history, gap numbers, decisions. Never shown in a match or a finding. Added with rule pack 0.6.1 (an older tool version refuses a pack that uses it) |
| alone_is_enough | no | `true` or `false` (default). Only on high or critical rules. Marks a rule that already combines several clues, so it raises the overall attention level to HIGH on its own (see "Attention level" below). Added with rule pack 0.2.0 |

Unknown fields are refused, so typing mistakes are caught when the pack loads.

## Strings

```json
"strings": {
  "$cmd1": {"text": "vssadmin delete shadows", "nocase": true, "wide": true},
  "$mz":   {"hex": "4D 5A ?? 00 [2-4] (FF | EE 0?)"},
  "$url":  {"regex": "https?://[a-z0-9.-]+/", "nocase": true}
}
```

* **text**: exact text. Options: `nocase` (ignore upper/lower case, ASCII letters),
  `ascii` (default true), `wide` (also search the UTF-16LE form Windows uses, default false),
  `fullword` (default false, added in 6d-2): only a **whole word** counts. The bytes just before and just
  after the text must not be an ASCII letter or digit. Everything else is a boundary: space, `_`, `.`, `/`,
  `-`, other punctuation, a zero byte, a non-ASCII byte, or the start or end of the file. For the `wide`
  form the neighbour is one UTF-16 character (a letter or digit followed by a zero byte).
  Example: `{"text": "xmrig", "nocase": true, "fullword": true}` matches `xmrig.exe`, `XMRig/6.2`,
  `xmrig-cuda` and `xmrig_cuda`, but not `sxMRIgg` or `libxmrig`. Note that `_` is a boundary here, unlike
  `\b` in regular expressions. The search stays fast (plain-text search plus a check of the neighbours) and
  gives exactly the same matches as the equivalent regex (tests/test_g6d2_engine.py).
* **hex**: bytes. `??` any byte, `4?` or `?D` half-byte wildcard, `[n]` or `[n-m]` jump
  (max 1024), `( AA | BB CC )` alternatives. Needs at least one fixed or half-fixed byte
  (`?? ??` alone is refused because it matches everything).
* **regex**: a regular expression on bytes, read by our own reader (`forensicsre/engines/rules/regex.py`, since 2026-12-23) with the meaning Python's `re` gives it.
  Understood: characters, `.`, `[ ]`, `\d \w \s \D \W \S`, `\xHH`, groups, `|`, repeats and their lazy forms, look-ahead and look-behind, `^ $ \b \B \A \Z`.
  Refused with a reason: back-references, inline flags, named and atomic groups, possessive repeats, and look-around or `^ $ \b` in a pattern whose cost is not known. Options: `nocase`, `dotall`, and since 6d-2:
  * `wide` (default false): also search the UTF-16LE form. Allowed only for simple regexes: single
    characters, `[ ]` classes of characters and ranges, `.`, groups, alternatives, repetition and
    look-behind. `\d`, `\w`, `\s`, `\b`, `^`, `$`, look-ahead, inline flags and back-references are
    refused, so the conversion never guesses. With `wide`, `ascii: false` searches the UTF-16 form only.
  * `required` (a text): a **speed-up that never changes the result**. Every match must contain this
    text, so the engine first finds the text with the fast plain-text search, then runs the regex only in
    a small window around each hit. The rule pack is refused when loading unless the engine can prove it
    is safe: the text must appear as plain characters at the top level of the regex (not inside a group,
    alternative or repetition), the longest possible match must be known and at most 4096 bytes (use
    `{n,m}`, not `+` or `*`), and the regex must not look past the end of a match (no look-ahead, `\b`,
    `$`). With `nocase` the text is compared ignoring case; with `wide` the UTF-16 form of the text is
    searched too. Example (rule pack 0.3.0):
    `{"regex": "(?<![a-z2-7])(?:[a-z2-7]{56}|[a-z2-7]{16})\\.onion", "nocase": true, "wide": true, "required": ".onion"}`.
    tests/test_g6d2_engine.py checks that the window search finds exactly what the plain regex finds.
    Measured on a 21 MB file (lab/pattern_timing.py, 2026-12-11): 0.021 s instead of 2.8 s.

  Limits: max 1000 characters. Every pattern gets a cost: the most steps one try can take. Cheap patterns are searched by Python in small pieces; all others
  by our own matcher, which follows all possibilities at once and never goes back. So the time limit also holds in the middle of one pattern.

## Condition language

| Write | Means |
|---|---|
| `$a` | string `$a` was found |
| `$a at 0` | `$a` found at exactly offset 0 |
| `$a in (0..1024)` | `$a` found between offsets 0 and 1024 |
| `#a > 3` | `$a` found more than 3 times (counting stops at 1000) |
| `filesize < 5MB` | size test. Units KB, MB, GB. Numbers can be hex: `0x400` |
| `any of them`, `all of them`, `none of them` | over all strings of the rule |
| `2 of ($a, $b, $c)` | at least 2 of the list |
| `any of ($cmd*)` | every string whose name starts with `$cmd` |
| `import("VirtualAllocEx")` | feature check: is this value in the feature list "import"? |
| `import("Reg*Value*")` | feature check with wildcards `*` and `?` |
| `2 of (import("A"), import("B"), $s)` | features and strings can be mixed in a list |
| `section_wx > 0` | numeric feature (a number, or the size of a list) |
| `and`, `or`, `not`, `( )`, `true`, `false` | combine. `not` binds tightest, then `and`, then `or` |

Comparisons: `<  <=  >  >=  ==  !=`.

Feature values are compared in lower case. Features are supplied by the module that runs
the rules (for example the Programs and Malware add-on supplies `import`, `library`,
`section`, `string` and numbers such as `section_wx`). A feature that was **not supplied** is
false, and the match result lists it under `unavailable_features`, so a rule can never fire on
data that was not there, and the examiner can see what was not checked.

## What a match returns

```json
{
  "id": "...", "title": "...", "severity": "...", "confidence": "...", "attack": [...],
  "origin": "pack-id@1.0.0/file.json",
  "matched_strings": [{"id": "$a", "count": 2, "count_capped": false, "offsets": [64, 900], "preview": "vssadmin delete shadows"}],
  "matched_features": ["import(\"virtualallocex\")"]
}
```

`matched_strings` and `matched_features` are the "why it fired" evidence.

## Attention level (Programs and Malware summary)

Since rule pack 0.2.0 (G6 proposal P5, `forensicsre/engines/binary/summary.py`). The **kind** of an ability is the
second part of its rule id (`win.inject.apc` -> `inject`). The summary's attention level is:

* **HIGH** if (a) a critical ability, or (b) a rule marked `alone_is_enough` fired, or (c) high abilities of at
  least two different kinds, or (d) a high ability plus a sign of hiding or packing: structure anomalies
  `packer_section_name`, `writable_executable_section`, `entry_outside_sections`, `tiny_import_table`, or rules
  `win.evasion.packed`, `elf.evasion.packed`, `win.anti.vm`, `win.evasion.dynamic_api`, `win.evasion.self_delete`,
  `any.net.tor`.
* **MEDIUM** if one kind of high ability without such a sign (the finding itself keeps severity high), or a
  medium ability, or a medium or high structure anomaly.
* **LOW** for low abilities or other structure notes; otherwise **NONE FOUND** (which never means safe).

The summary says why ("Why this level: ...").

## Guards

* Only the first 64 MiB of a file is searched (`truncated: true` in the result if cut).
* At most 1000 offsets are kept per string.
* A time limit (default 10 s) stops matching; the result says it is partial.
* A broken rule pack is skipped with a warning in every result, never silently.
