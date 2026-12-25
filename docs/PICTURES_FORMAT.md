# Pictures add-on: what it reads, what it writes (Stage 2, version 0.1.0)

Plain words first: the Pictures add-on reads a picture file the way a careful clerk reads an envelope. It looks at
the labels (metadata: camera, software, dates, GPS), the packing (how the file is built) and anything stuck to the
outside (bytes after the end of the picture). It does **not** look at the picture itself (the pixels). So it never
says what a picture shows, and it never says a picture was or was not changed. It lists signs, with a weight for
each, and says what it did not check.

Command:

```
py -3.14 run.py analyze --case ID --evidence E001 --addon pictures      (python3 on Linux)
```

## 1. What is read

| Format | How it is recognised | What is read |
|---|---|---|
| JPEG | first bytes `FF D8 FF` | every segment: JFIF, EXIF (APP1), XMP and extended XMP, ICC, MPF, JUMBF/C2PA (APP11), Photoshop, Adobe, comments, quantization tables (DQT), Huffman tables (count), frame type (baseline, progressive, ...), restart markers, several start markers, data after the end marker, the EXIF thumbnail |
| PNG | `89 50 4E 47 0D 0A 1A 0A` | every chunk with its CRC checksum, chunk order, IHDR size, tEXt / zTXt / iTXt text (unpacking stops at 1 MB), tIME, eXIf, XMP in iTXt, unknown chunks, data after IEND |
| GIF | `GIF87a` / `GIF89a` | blocks, comments, application blocks (XMP), trailer, data after the trailer |
| BMP | `BM` with a sane header | size, declared file size, data after it |
| WebP | `RIFF....WEBP` | VP8 / VP8L / VP8X size, EXIF, XMP, ICC chunks, data after the RIFF size |
| TIFF | `II*\0` / `MM\0*` | IFD0, EXIF, GPS, IFD1 (thumbnail), Interop; both byte orders; typed values |
| HEIF / HEIC / AVIF | `ftyp` brand | recognised only; searched for XMP text (gap G38) |

The type always comes from the content, never from the name. If the name says one thing and the content another,
that is a finding.

## 2. Limits that protect the tool

Every reader stops at fixed limits and says so ("not finished: ... (time limit)" or "damaged data"):
10 seconds per file, 256 MiB per file, 1,000 entries per IFD, 64 IFDs, depth 4, 10,000 values per entry,
1 MB per text, 10,000 items. An IFD that points back to one already read is a loop: it is reported, not followed.
A damaged or cut-off file gives "could not read completely"; what was read before the damage is still shown.
Only the Python standard library is used (no picture library).

## 3. What is written

Only inside the case folder:

* `work/E001-pictures-NNN.json`: the full dump (everything the readers found, the checks, the summary);
* `work/E001-pictures-NNN-indicators.json`: file hashes, and URLs, e-mail addresses and IPv4 addresses found in
  comments, text chunks, XMP and EXIF text (nothing is looked up);
* findings in `findings.jsonl`;
* custody entries `analysis_started` and `analysis_finished` (with the SHA-256 of both work files).

The evidence file is read once, read only, and its fingerprint is checked first; if it changed, nothing is analyzed
(`analysis_refused`).

## 4. Findings and their weight

| Finding (tag) | Severity | Meaning |
|---|---|---|
| Picture summary (`summary`, `picture`, format, `attention:LEVEL`) | info | headline, counts, AI estimate level, attention |
| Camera named (`camera`) | info | EXIF Make / Model |
| Editing software named (`editing-software`, `image_edited`) | low | Software, XMP CreatorTool or History names an editor; saving in an editor writes this even without a change |
| Software named (`software`) | info | any other software name |
| Modified date later than original (`dates_modified_later`) | low | common after saving again |
| Original date later than modified (`dates_order`) | medium | a camera does not write this order |
| Original and digitized dates differ, GPS time disagrees, PNG time later (`dates_*`) | low | compare with the story |
| Thumbnail of another shape (`thumbnail_mismatch`) | medium | the picture may have been cropped or changed and the old thumbnail kept |
| Data after the end (`appended-data`, `appended:CATEGORY`) | high for a program, archive, script or document; medium for unknown data or text; info for padding or another picture | phones store extra pictures this way too |
| Name versus content (`name-mismatch`) | medium | the extension does not match the content |
| GPS position (`gps`, `privacy`) | info | personal data; can be wrong or added later |
| Several EXIF blocks (`several-exif`) | low | with the values that differ |
| JPEG quantization (`jpeg-quality`) | info | standard IJG table at quality N, or non-standard (common) |
| PNG checksum or order problem (`png-structure`) | low | damaged or changed after saving |
| No metadata (`metadata-stripped`) | info | common after sharing; not a sign of anything by itself |
| AI-image likelihood estimate (`ai-likelihood`, `image_generated` at moderate) | info, confidence low | see section 5 |
| Indicators extracted (`indicators`) | info | counts; nothing looked up |
| Could not read completely (`could-not-parse`) | info | the reason |

Attention is the highest severity among the indicators: high, medium, low, or "none found" (only info). "None found"
does not show that a picture is unchanged.

## 5. The AI-image likelihood estimate

One finding with a level: **no indicators found**, **weak** or **moderate**. It is built from metadata only
(rules since session 2026-12-13):

* **strong**: a C2PA / JUMBF block that names a generator (from the fixed list) or says `trainedAlgorithmicMedia`;
  XMP `DigitalSourceType` = `trainedAlgorithmicMedia`;
* **weak**: XMP `DigitalSourceType` = `compositeWithTrainedAlgorithmicMedia`, `algorithmicMedia` or
  `compositeSynthetic`; PNG text keys that generators write (`parameters`, `prompt`, `workflow`, ...); a generator
  name in Software, CreatorTool, History or PNG text;
* **notes only (never counted)**: no camera data; a C2PA block without a generator name; any other
  DigitalSourceType value.

Level: **moderate** = one strong indicator or weak indicators of two different kinds; **weak** = weak indicators of
one kind; otherwise **no indicators found**. Missing camera metadata alone never raises the level. The C2PA block is
searched as text (first 64 KiB), not read in full and not verified.

It always says: an estimate from metadata, not proof; a missing indicator does not mean the picture was not made
with AI; metadata can be copied, edited or removed; the pixels were not analyzed.

## 6. Wording rule

The add-on's own text never uses: fake, forged, authentic, genuine, tampered, real, safe, clean, malicious, proof
(only "not proof"). A test checks every finding. Text taken from the file (for example a Software value) is shown
coded and quoted in reports and on the screen, never as the tool's words.

## 7. Chat helper

A picture file (by content) suggests the Pictures add-on. After the analysis, findings with the tags above trigger
the guides `image-tampering` and `picture-hidden-data` (guide pack starter-guides 0.3.1; malware-triage no longer fires on pictures: it needs a `pe` or `elf` tag); the second suggests the
Programs and Malware add-on for a program found after the end of a picture.

## 8. Not done yet (docs/GAPS.md G38)

No pixel checks (error level analysis, noise, double compression, copy-move), no HEIF/AVIF reading, no recompression
tests, maker notes not decoded, appended bytes not extracted, no deleted-picture recovery, no GPS map.
