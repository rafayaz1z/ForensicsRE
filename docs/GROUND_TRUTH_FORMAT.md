# Ground truth and found-list formats (Accuracy Scoring add-on)

Demo build item 3 (2026-12-14). Two small JSON formats let ForensicsRE score what it found against what was
planted in a test image, and compare its results with another tool's results on the same image. Both are read by
`addons/accuracy_scoring/analyze.py` (standard library only) and checked strictly: a file that breaks a rule is
refused whole, with the reason; nothing in it is guessed or repaired.

Analogy: the ground truth is the answer key a teacher writes before the exam; the found list is one student's
answer sheet. The add-on marks every answer sheet against the same key and also lays two sheets side by side.

## Ground truth: `forensicsre-groundtruth/1`

Written by the script that builds the test image (for example `lab/demo/c_build.py`), never by hand after the fact.

```json
{
  "format": "forensicsre-groundtruth/1",
  "image": {"name": "compare.img", "size": 2684354560, "sha256": "64 hex characters"},
  "built_by": "lab/demo/c_build.py (free text, optional)",
  "volumes": [{"id": "V1", "start": 1048576, "fs": "FAT32"}],
  "items": [
    {"id": "T001", "kind": "file", "volume": "V1", "path": "/Docs/report.txt", "size": 120, "sha256": "..."},
    {"id": "T002", "kind": "deleted_file", "volume": "V1", "path": "/Docs/gone.txt", "size": 50, "sha256": "..."},
    {"id": "T003", "kind": "carve", "offset": 2600000000, "size": 4410, "sha256": "..."}
  ]
}
```

- `image.sha256` must equal the fingerprint of the evidence being scored, so a key is never used for another image.
- `volumes[].start` is the byte offset of the volume in the image; `fs` is free text (FAT32, NTFS, ext4 ...).
- `kind` is `file` (allocated file), `deleted_file` (a file deleted after it was written) or `carve` (bytes written
  into space no filesystem uses; `offset` is required, `volume` and `path` are not used).
- Since Accuracy Scoring 0.2.0 (2026-12-14), `kind` may also be `indicator`: a planted action that a finding should
  report, `{"id": "I1", "kind": "indicator", "tag": "ntfs_si_fn_times", "mentions": ["plan.txt"], "label": "..."}`.
  `tag` is required; `mentions` (at most 20 texts) and `label` are optional; it has no volume, path, size or hash.
- `path` starts with `/`, uses `/` between folders, and holds no control characters.
- Limits: 4 MiB per file, 100,000 items, ids unique, no unknown fields.

## Found list: `forensicsre-found/1`

What one tool found on the image. ForensicsRE builds its own from the disk add-on's work files (checked against
their SHA-256 in the custody log). Another tool's list is made outside ForensicsRE (for Sleuth Kit:
`lab/tsk_compare.py`, a lab script; ForensicsRE never runs Sleuth Kit).

```json
{
  "format": "forensicsre-found/1",
  "tool": {"name": "The Sleuth Kit", "version": "4.12.1"},
  "image_sha256": "64 hex characters",
  "items": [
    {"volume_start": 1048576, "path": "/Docs/report.txt", "type": "file", "deleted": false, "size": 120,
     "sha256": "..."},
    {"volume_start": null, "path": null, "type": "carved", "deleted": false, "size": 4410, "sha256": "...",
     "offset": 2600000000}
  ]
}
```

- `type` is `file`, `folder` or `carved`; `sha256` and `size` may be `null` (not read).
- Limits: 256 MiB per file, 2,000,000 items, no unknown fields.

## How items are matched

| Ground truth kind | Matched by |
|---|---|
| `file` | same volume start and the same path, exactly (case included), among found items of type `file` that are not deleted |
| `deleted_file` | same volume and path among deleted items; on a FAT volume also the same folder and the same name except its first character (FAT overwrites the first character of a deleted name), counted separately as "first character lost" |
| `carve` | the same SHA-256 among carved items |
| `indicator` | all findings of the case except the scoring add-on's own: **found** if a finding with the tag names every text of `mentions` in its title or detail; **wrong** if findings with the tag exist but none names them all; **missed** if no finding has the tag. Found lists of other tools have no findings, so their column says "not compared" |

For a matched file the SHA-256 is compared when both sides have one ("hash compared", "hash equal"); a different
hash is listed as "content differs" (the "wrong" of found / missed / wrong). A planted item that was not matched is "missed". Items a tool found that were
not planted (system files, folders) are counted, never marked wrong. A tool with no carved items at all is shown as
"carving not attempted", not as zero found.

Agreement between two tools takes the other tool as the reference, only for the volumes ForensicsRE read: for every
reference file, folder and deleted item, is there one with the same path, and is the content hash equal where both
have one. It is a comparison of two tools, not a judgement of either: where they differ, neither is assumed right.
