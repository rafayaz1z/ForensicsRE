"""Picture checks (Stage 2b): turn what the readers found into indicators with an honest severity, and a plain
summary with an attention level. Pure functions: no file is read or written here.

Analogy: a checklist read aloud. Each line says what is in the file's metadata ("editing software named in the
metadata", "a ZIP archive follows the end of the picture") and how much weight it carries, and every line says what
was not checked. Nothing here looks at the pixels, so nothing here says what the picture shows or whether it was
changed; metadata can be copied, edited or removed.

Wording rule (owner, session d): the module's own text never uses fake, forged, authentic, genuine, tampered, real,
safe, clean, malicious or proof (only the approved phrase "not proof"); see MODULE_FORBIDDEN and the tests.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta

from . import tiff, xmp
from .common import GENERATORS

MODULE_FORBIDDEN = ("fake", "forged", "authentic", "genuine", "tampered", "real", "safe", "clean", "malicious",
                    "proof")
NOT_CHECKED_ALWAYS = ["pixels were not analyzed (no error level analysis, noise or copy-move checks; gap G38)",
                      "metadata can be copied, edited or removed; it was not compared with any outside source",
                      "the file was not opened or displayed by a picture program"]
EDITORS = ("photoshop", "lightroom", "gimp", "affinity", "paint.net", "pixelmator", "snapseed", "picsart", "canva",
           "facetune", "faceapp", "capture one", "darktable", "krita", "photopea", "luminar", "meitu", "corel",
           "paintshop", "acdsee", "photoscape", "fotor", "polarr", "vsco", "remini", "photodirector")
GENERATOR_KEYS = ("parameters", "prompt", "workflow", "negative_prompt", "sd-metadata", "invokeai_metadata", "dream",
                  "comfyui", "generation_data", "novelai")
URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>]{1,500}", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b")
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
EXIF_DATE = re.compile(r"^(\d{4}):(\d{2}):(\d{2}) (\d{2}):(\d{2}):(\d{2})")
MAX_INDICATORS = 500

_NATURAL_LUMA = [16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56,
                 14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92,
                 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99]
_NATURAL_CHROMA = [17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99, 99,
                   47, 66, 99, 99, 99, 99, 99, 99] + [99] * 32
ZIGZAG = [0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7,
          14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46,
          53, 60, 61, 54, 47, 55, 62, 63]
STD_TABLES = {0: [_NATURAL_LUMA[z] for z in ZIGZAG], 1: [_NATURAL_CHROMA[z] for z in ZIGZAG]}


def scaled_table(std, quality):
    """The IJG (libjpeg) table for a quality from 1 to 100."""
    scale = 5000 // quality if quality < 50 else 200 - 2 * quality
    return [min(max((v * scale + 50) // 100, 1), 255) for v in std]


def estimate_quality(dqt) -> dict | None:
    """Compare the first 8-bit luminance table (id 0) with the standard IJG tables. None when there is none."""
    table = next((t for t in dqt if t["id"] == 0 and t["precision"] == 8 and len(t["values"]) == 64), None)
    if table is None:
        return None
    best = min(range(1, 101), key=lambda q: sum(abs(a - b) for a, b in zip(scaled_table(STD_TABLES[0], q),
                                                                          table["values"])))
    exact = scaled_table(STD_TABLES[0], best) == table["values"]
    return {"quality": best, "standard": exact}


def _exif_date(value):
    m = EXIF_DATE.match(value) if isinstance(value, str) else None
    if not m:
        return None
    try:
        return datetime(*(int(x) for x in m.groups()))
    except ValueError:
        return None


def _offset(value):
    m = re.fullmatch(r"([+-])(\d{2}):(\d{2})", value.strip()) if isinstance(value, str) else None
    if not m:
        return None
    delta = timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
    return delta if m.group(1) == "+" else -delta


def _clip(s, n=200):
    s = str(s)
    return s if len(s) <= n else s[:n] + " [shortened]"


def gather(parsed: dict) -> dict:
    """The metadata facts the checks use, from every EXIF copy, XMP packet, comment and text chunk."""
    exifs = parsed.get("exif") or []
    tags = {}
    for ex in exifs:
        for k, v in ex.get("tags", {}).items():
            tags.setdefault(k, v)
    xmps = [p["text"] for p in parsed.get("xmp") or []]
    texts = parsed.get("texts") or []
    software = []
    for key in ("IFD0.Software", "IFD0.ProcessingSoftware", "IFD0.HostComputer"):
        if isinstance(tags.get(key), str) and tags[key].strip():
            software.append(("EXIF " + key.split(".")[1], tags[key].strip()))
    for p in xmps:
        tool = xmp.value(p, "xmp:CreatorTool")
        if tool:
            software.append(("XMP CreatorTool", tool))
        for agent in xmp.history_agents(p):
            software.append(("XMP History", agent))
    for t in texts:
        if t["keyword"].lower() in ("software", "creator tool", "creatortool"):
            software.append((f"PNG {t['chunk']} {t['keyword']}", t["text"][:500]))
    return {"tags": tags, "exifs": exifs, "xmps": xmps, "texts": texts, "software": software,
            "comments": parsed.get("comments") or []}


def text_indicators(parsed: dict, facts: dict) -> list:
    """URLs, e-mail addresses and IPv4 addresses in comments, text chunks, XMP and EXIF text (nothing looked up)."""
    sources = [("comment", c["text"]) for c in facts["comments"]]
    sources += [(f"PNG {t['chunk']} {t['keyword'][:40]}", t["text"]) for t in facts["texts"]]
    sources += [("XMP", p) for p in facts["xmps"]]
    sources += [(f"EXIF {k}", v) for k, v in facts["tags"].items() if isinstance(v, str)]
    out, seen = [], set()
    for where, body in sources:
        for kind, rx in (("url", URL_RE), ("email", EMAIL_RE), ("ip", IP_RE)):
            for m in rx.finditer(body):
                v = m.group(0)
                if kind == "url" and "ns.adobe.com" in v or kind == "url" and "www.w3.org" in v \
                        or kind == "url" and "purl.org" in v or kind == "url" and "iptc.org" in v:
                    continue                      # XMP namespace names, not addresses anyone visited
                if (kind, v) not in seen and len(out) < MAX_INDICATORS:
                    seen.add((kind, v))
                    out.append({"type": kind, "value": v, "source": where})
    return out


DST_RE = re.compile(r"digitalsourcetype(?:/|\s*=\s*[\"']|\s*>)\s*([a-z]+)")
DST_STRONG = {"trainedalgorithmicmedia": "trainedAlgorithmicMedia"}
DST_WEAK = {"compositewithtrainedalgorithmicmedia": "compositeWithTrainedAlgorithmicMedia",
            "algorithmicmedia": "algorithmicMedia", "compositesynthetic": "compositeSynthetic"}
CAMERA_KEYS = ("IFD0.Make", "IFD0.Model", "EXIF.LensModel", "EXIF.BodySerialNumber")


def ai_estimate(parsed: dict, facts: dict) -> dict:
    """AI-image likelihood estimate from metadata indicators only. Levels: no indicators found, weak, moderate.

    Session 2026-12-13 (owner's rule): only POSITIVE indicators count. "weak" needs one weak indicator (a generator
    name in Software / CreatorTool / History / PNG text, PNG text keys that generators write, an XMP
    DigitalSourceType that names algorithmic or composite synthetic media); "moderate" needs two different weak
    indicators or one strong one (a C2PA / JUMBF block naming a generator or trainedAlgorithmicMedia, or the XMP
    DigitalSourceType trainedAlgorithmicMedia). Missing camera metadata, a C2PA block without such a name and other
    DigitalSourceType values are notes only and never raise the level."""
    found = []                                     # (strength, kind, text); strength strong / weak / note
    for c in parsed.get("c2pa") or []:
        labels = ", ".join(c.get("labels") or []) or "no readable labels"
        names = c.get("generator_names") or []
        what = (f"a C2PA / JUMBF provenance block ({labels}) names a picture generator ({', '.join(names[:5])})"
                if names else f"a C2PA / JUMBF provenance block ({labels}) names trainedAlgorithmicMedia")
        if names or c.get("trained_algorithmic_media"):
            found.append(("strong", "c2pa", what + "; found by a plain text search, the block was not read in full "
                                                 "or verified"))
        else:
            found.append(("note", "c2pa", f"a C2PA / JUMBF provenance block is present ({labels}) without a generator "
                                          "name in its first 64 KiB; cameras and editors write such blocks too, so it "
                                          "does not count"))
    values = []
    for p in facts["xmps"]:
        for m in DST_RE.finditer(p.lower()):
            if m.group(1) not in values and m.group(1) != "http":
                values.append(m.group(1))
    for v in values:
        if v in DST_STRONG:
            found.append(("strong", "xmp-dst", f"the XMP metadata names DigitalSourceType {DST_STRONG[v]} (the IPTC "
                                               "term for pictures made by a trained algorithm)"))
        elif v in DST_WEAK:
            found.append(("weak", "xmp-dst", f"the XMP metadata names DigitalSourceType {DST_WEAK[v]} (an IPTC term "
                                             "for algorithmic or composite synthetic media)"))
        else:
            found.append(("note", "xmp-dst", f"the XMP metadata names DigitalSourceType {_clip(v, 60)}; this value is "
                                             "not an AI indicator"))
    keys = sorted({t["keyword"] for t in facts["texts"] if t["keyword"].lower() in GENERATOR_KEYS})
    if keys:
        found.append(("weak", "png-keys", "PNG text chunks with keys that picture generators write: " + ", ".join(keys)))
    named = sorted({f"{where}: {_clip(val, 80)}" for where, val in facts["software"]
                    if any(g in val.lower() for g in GENERATORS)})
    if named:
        found.append(("weak", "generator-name", "a picture generator is named in the metadata ("
                      + "; ".join(named[:5]) + ")"))
    if not any(k in facts["tags"] for k in CAMERA_KEYS):
        found.append(("note", "no-camera", "no camera make or model is recorded; many shared, edited or screen "
                                           "pictures have none, so this does not count"))
    strong = [k for s, k, _ in found if s == "strong"]
    weak_kinds = {k for s, k, _ in found if s == "weak"}
    level = "moderate" if strong or len(weak_kinds) >= 2 else "weak" if weak_kinds else "no indicators found"
    return {"level": level, "indicators": [{"strength": s, "kind": k, "text": t} for s, k, t in found]}


def _sev_for_appended(category):
    return "high" if category in ("executable", "archive", "script", "document") else \
        "info" if category in ("padding", "image") else "medium"


def checks(parsed: dict, name: str | None = None) -> dict:
    """All indicators for one picture. Returns {"indicators", "text_indicators", "ai", "quality", "attention",
    "headline", "summary_lines", "not_checked"}; each indicator has id, title, severity, confidence, detail,
    not_checked and tags."""
    facts = gather(parsed)
    tags, ind = facts["tags"], []
    incomplete = parsed.get("incomplete_steps") or []

    def add(id_, title, severity, detail, tag_list, confidence="medium", not_checked=None):
        ind.append({"id": id_, "title": title, "severity": severity, "confidence": confidence, "detail": detail,
                    "tags": ["picture-indicator", id_] + tag_list,
                    "not_checked": list(not_checked or []) + NOT_CHECKED_ALWAYS})

    make, model = tags.get("IFD0.Make"), tags.get("IFD0.Model")
    if isinstance(make, str) or isinstance(model, str):
        add("camera", f"Camera named in the metadata: {_clip(make or '-', 80)} {_clip(model or '-', 80)}", "info",
            "The EXIF Make and Model fields name a camera or phone. They are text in the file and can be changed.",
            ["camera"], confidence="medium")
    for where, val in facts["software"]:
        editor = next((e for e in EDITORS if e in val.lower()), None)
        if editor:
            add("editing_software", f"Editing software named in the metadata: {_clip(val, 120)}", "low",
                f"{where} names editing software ({editor}). Saving a picture in such a program writes this, even "
                "without any change to what the picture shows; it is a sign to look into, not proof of a change.",
                ["image_edited", "editing-software"])
        else:
            add("software", f"Software named in the metadata: {_clip(val, 120)}", "info",
                f"{where} names this software. Cameras, phones and converters write it too.", ["software"],
                confidence="medium")
    _dates(parsed, tags, add)
    th = parsed.get("thumbnail")
    if th and th.get("width") and th.get("height") and parsed.get("width") and parsed.get("height"):
        main = parsed["width"] / parsed["height"]
        small = th["width"] / th["height"]
        if abs(main - small) / main > 0.05 and abs(main - 1 / small) / main > 0.05:
            add("thumbnail_mismatch", "The embedded thumbnail has a different shape than the main picture", "medium",
                f"Main picture {parsed['width']}x{parsed['height']}, thumbnail {th['width']}x{th['height']}. Some "
                "programs change the picture and keep the old thumbnail; cropping also does this. Look at the "
                "thumbnail and the picture side by side.", ["thumbnail"],
                not_checked=["the thumbnail and the picture were not compared pixel by pixel"])
    app = parsed.get("appended")
    if app and app.get("size"):
        cat = app.get("category")
        sev = _sev_for_appended(cat)
        what = {"executable": "a program", "archive": "an archive", "script": "a script", "document": "a document",
                "padding": "padding bytes (zeros or FF)", "image": "another picture"}.get(cat, "data of unknown type")
        add("appended_data", f"{app['size']} bytes after the end of the picture look like {what} ({app['type']})",
            sev, f"At offset {app['offset']}, after the picture's end marker, there are {app['size']} bytes whose "
            f"content looks like {app['type']}. Picture programs ignore such bytes, so they can carry hidden data; "
            "phones also store extra pictures this way." + (" Analyze the extracted bytes with the Programs and "
                                                             "Malware add-on." if sev == "high" else ""),
            ["appended-data", f"appended:{cat}"],
            not_checked=["the appended bytes were not extracted or analyzed"])
    nm = parsed.get("name_check")
    if nm:
        add("name_mismatch", f"The file name says {nm['name_says']} but the content is {nm['content_says']}",
            "medium", "The type was found from the file's first bytes, not from its name. A wrong extension can be "
            "an accident or a way to hide what a file is.", ["name-mismatch"])
    gps = (tags.get("GPS.GPSLatitude"), tags.get("GPS.GPSLatitudeRef"), tags.get("GPS.GPSLongitude"),
           tags.get("GPS.GPSLongitudeRef"))
    if gps[0] is not None or gps[2] is not None:
        lat = tiff.gps_degrees(gps[0], gps[1]) if isinstance(gps[0], list) else None
        lon = tiff.gps_degrees(gps[2], gps[3]) if isinstance(gps[2], list) else None
        add("gps", "GPS position recorded in the metadata" + (f" ({lat}, {lon})" if lat is not None and lon is not
                                                                 None else ""), "info",
            "The picture carries a GPS position. It can be wrong, copied or added later, and it is personal data.",
            ["gps", "privacy"], not_checked=["the position was not checked against any map or other source"])
    if len(facts["exifs"]) > 1:
        conflicts = []
        for key in ("IFD0.Make", "IFD0.Model", "EXIF.DateTimeOriginal", "IFD0.Software"):
            vals = {ex["tags"].get(key) for ex in facts["exifs"] if isinstance(ex["tags"].get(key), str)}
            if len(vals) > 1:
                conflicts.append(f"{key}: " + " / ".join(_clip(v, 60) for v in sorted(vals)))
        add("several_exif", f"{len(facts['exifs'])} EXIF blocks in one picture" + (" with different values" if
                                                                                    conflicts else ""), "low",
            "A picture normally has one EXIF block. " + ("Differences: " + "; ".join(conflicts) if conflicts else
                                                         "The values read agree."), ["several-exif"])
    quality = estimate_quality(parsed.get("dqt") or []) if parsed.get("format") == "jpeg" else None
    if quality:
        add("jpeg_quality", f"JPEG quantization: " + (f"standard table at quality {quality['quality']}" if
                                                      quality["standard"] else
                                                      f"non-standard table (closest standard quality "
                                                      f"{quality['quality']})"), "info",
            "Compared with the standard IJG tables. Many cameras and programs use their own tables, so a non-standard "
            "table is common and says little by itself.", ["jpeg-quality"], confidence="low")
    has_meta = bool(facts["exifs"] or facts["xmps"] or facts["texts"] or facts["comments"])
    if not has_meta and parsed.get("ok"):
        add("no_metadata", "No metadata found in the picture", "info",
            "No EXIF, XMP, comments or text chunks. This is common after sharing (many apps remove metadata); it is "
            "not a sign of anything by itself.", ["metadata-stripped"])
    if parsed.get("format") == "png":
        for c in parsed.get("crc_errors") or []:
            add("png_crc", f"PNG chunk {c['chunk']} at offset {c['offset']} fails its checksum", "low",
                "The chunk's CRC does not match its content: the file was damaged or changed after saving.",
                ["png-structure"])
        for p in parsed.get("order_problems") or []:
            add("png_order", f"PNG chunk order problem: {p}", "low", "The PNG standard fixes this order.",
                ["png-structure"])
    ai = ai_estimate(parsed, facts)
    texts = text_indicators(parsed, facts)
    sev_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    worst = max((sev_rank[i["severity"]] for i in ind), default=0)
    attention = "high" if worst >= 3 else "medium" if worst == 2 else "low" if worst == 1 else "none found"
    kind = parsed.get("format") or parsed.get("detected")
    size = f"{parsed['width']}x{parsed['height']}" if parsed.get("width") else "size not read"
    headline = f"{str(kind).upper()} picture, {size}" if parsed.get("ok") else \
        f"could not read as a picture ({parsed.get('error') or 'unknown reason'})"
    lines = [f"Picture summary: {headline}.",
             f"Metadata: {len(facts['exifs'])} EXIF block(s), {len(facts['xmps'])} XMP packet(s), "
             f"{len(facts['comments'])} comment(s), {len(facts['texts'])} text chunk(s).",
             f"Indicators: {len(ind)} ({sum(1 for i in ind if i['severity'] in ('medium', 'high'))} medium or high).",
             f"AI-image likelihood estimate: {ai['level']} (an estimate from metadata, not proof).",
             f"Attention: {attention}. These are signs in the metadata and structure to review, not proof of what "
             "happened to the picture." if attention != "none found" else
             "Attention: none found. No sign in the metadata or structure matched; this does not show that the "
             "picture is unchanged."]
    if incomplete:
        lines.append("Not finished: " + "; ".join(f"{s['step']} ({s['reason']})" for s in incomplete[:5])
                     + ". Checks that need these steps were not evaluated.")
    return {"indicators": ind, "text_indicators": texts, "ai": ai, "quality": quality, "attention": attention,
            "headline": headline, "summary_lines": lines, "facts_software": facts["software"],
            "not_checked": NOT_CHECKED_ALWAYS + [f"{s['step']}: not finished ({s['reason']})" for s in incomplete]}


def _dates(parsed, tags, add):
    original, digitized, modified = (_exif_date(tags.get(k)) for k in
                                     ("EXIF.DateTimeOriginal", "EXIF.DateTimeDigitized", "IFD0.DateTime"))
    if modified and original and modified > original:
        gap = modified - original
        add("dates_modified_later", "The metadata's modified date is later than the original date", "low",
            f"DateTime {tags.get('IFD0.DateTime')} is {gap} after DateTimeOriginal {tags.get('EXIF.DateTimeOriginal')}. "
            "Programs write a new DateTime when a picture is saved again; this is common and is a sign to compare "
            "with the story, not a sign of a change by itself.", ["dates"])
    if modified and original and original > modified + timedelta(seconds=2):
        add("dates_order", "The original date is later than the modified date", "medium",
            f"DateTimeOriginal {tags.get('EXIF.DateTimeOriginal')} comes after DateTime {tags.get('IFD0.DateTime')}. "
            "A camera does not write this order; a wrong clock or edited metadata can.", ["dates"])
    if original and digitized and abs(original - digitized) > timedelta(minutes=1):
        add("dates_digitized", "The original and digitized dates differ", "low",
            "Scanned pictures have a later digitized date; for a camera picture the two are normally equal.",
            ["dates"])
    gps_date, gps_time = tags.get("GPS.GPSDateStamp"), tags.get("GPS.GPSTimeStamp")
    off = _offset(tags.get("EXIF.OffsetTimeOriginal"))
    if original and off is not None and isinstance(gps_date, str) and isinstance(gps_time, list) and len(gps_time) == 3:
        try:
            h, m, s = (tiff.rational(x) for x in gps_time)
            d = datetime.strptime(gps_date.strip(), "%Y:%m:%d")
            gps_utc = d + timedelta(hours=h, minutes=m, seconds=s)
            local_utc = original - off
            if abs(gps_utc - local_utc) > timedelta(hours=1):
                add("dates_gps", "The GPS time and the original date do not agree", "low",
                    f"GPS time (UTC) {gps_utc.isoformat()} and DateTimeOriginal with its offset (UTC "
                    f"{local_utc.isoformat()}) differ by more than an hour.", ["dates", "gps"])
        except (TypeError, ValueError):
            pass
    for key in ("EXIF.DateTimeOriginal", "IFD0.DateTime"):
        v = tags.get(key)
        if isinstance(v, str) and v.strip() and _exif_date(v) is None:
            add("dates_unreadable", f"{key} is not a date in the EXIF format", "info",
                f"Value {_clip(v, 60)!r} could not be read as YYYY:MM:DD HH:MM:SS.", ["dates"], confidence="high")
    if parsed.get("time") and original:
        try:
            png_time = datetime.fromisoformat(parsed["time"])
            if png_time > original + timedelta(days=1):
                add("dates_png_time", "The PNG modification time is later than the original date", "low",
                    f"tIME {parsed['time']} (UTC by the standard) is more than a day after DateTimeOriginal.",
                    ["dates"])
        except ValueError:
            pass

