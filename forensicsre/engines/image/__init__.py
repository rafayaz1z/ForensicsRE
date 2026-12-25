"""Picture engines (Stage 2a): our own readers for picture containers. Standard library only; no image, pixel or
forensic library. Every reader has a time budget (common.TIME_LIMIT) and size limits, lists the steps it could not
finish (incomplete_steps, with the reason) and never raises on damaged data.

parse(data, name) detects the type by content (detect.py), runs the matching reader (jpeg, png, other, tiff) and
adds the name-versus-content check. HEIF and AVIF are recognised but not read deeply yet (gap G38).
"""
from __future__ import annotations

from . import detect, jpeg, other, png, tiff, xmp
from .common import MAX_FILE, TIME_LIMIT, Budget, new_result, run_step

READERS = {"jpeg": jpeg.parse, "png": png.parse, "gif": other.parse_gif, "bmp": other.parse_bmp,
           "webp": other.parse_webp}


def _tiff_file(data, budget):
    res = new_result("tiff")
    t = tiff.parse(data, budget, origin="TIFF file")
    res["exif"].append(t)
    res["incomplete_steps"] += t["incomplete_steps"]
    res["warnings"] += ["EXIF: " + w for w in t["warnings"]]
    w, h = t["tags"].get("IFD0.ImageWidth"), t["tags"].get("IFD0.ImageLength")
    res["width"] = w[0] if isinstance(w, list) and w else None
    res["height"] = h[0] if isinstance(h, list) and h else None
    res["xmp"] = [{"offset": None, "text": p, "extended": False} for p in xmp.packets(data[:MAX_FILE])]
    res["ok"] = t["ok"]
    if not t["ok"]:
        res["error"] = "could not parse: the TIFF structure could not be read"
    return res


def parse(data: bytes, name: str | None = None, time_limit: float = TIME_LIMIT) -> dict:
    """Read one picture file's bytes. Returns the reader's result plus "detected", "category" and "name_check"."""
    budget = Budget(time_limit)
    kind = detect.detect(data)
    if len(data) > MAX_FILE:
        res = new_result(kind)
        res["error"] = f"not parsed: larger than {MAX_FILE // (1024 * 1024)} MiB"
    elif kind in READERS:
        res = READERS[kind](data, budget)
    elif kind == "tiff":
        res = _tiff_file(data, budget)
    else:
        res = new_result(kind)
        if kind in ("heif", "avif"):
            res["error"] = f"recognised as {kind.upper()} but not read deeply yet (gap G38)"
            found = run_step(res, "XMP search", budget, xmp.packets, data[:MAX_FILE])
            res["xmp"] = [{"offset": None, "text": p, "extended": False} for p in (found or [])]
        else:
            res["error"] = f"not a picture: the content looks like {kind}"
    res["detected"] = kind
    res["category"] = detect.category(kind)
    res["name_check"] = detect.name_mismatch(name, kind)
    res["size"] = len(data)
    if not res.get("ok") and not res.get("error"):      # session d task 3a: a result that is not ok always says why
        step = (res.get("incomplete_steps") or [{}])[0]
        res["error"] = (f"could not read completely: {step['step']} not finished ({step['reason']})" if step
                        else "could not read completely: the picture's size was not found")
    return res


__all__ = ["parse", "detect", "jpeg", "png", "other", "tiff", "xmp", "MAX_FILE", "TIME_LIMIT"]
