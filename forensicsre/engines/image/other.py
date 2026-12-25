"""GIF, BMP and WebP readers (Stage 2a): structure only, no pixels. Standard library only; never raises.

GIF: header, screen size, blocks (image descriptors, graphic control, comments, application extensions such as
NETSCAPE2.0 or XMP), the trailer and data after it. BMP: header, size, the size the header claims versus the file.
WebP: RIFF chunks (VP8, VP8L, VP8X, EXIF, XMP, ICCP, ANIM, ANMF), the RIFF size versus the file.
"""
from __future__ import annotations

from . import tiff, xmp
from .common import MAX_TEXT, Budget, Damaged, add_item, i32, need, new_result, run_step, text, u16, u32
from .detect import appended_kind

MAX_BLOCKS = 100_000


# ----- GIF ------------------------------------------------------------------------------------------------------
def parse_gif(data: bytes, budget: Budget | None = None) -> dict:
    budget = budget or Budget()
    res = new_result("gif")
    res.update({"version": None, "frames": 0, "applications": [], "trailer_offset": None})
    if data[:6] not in (b"GIF87a", b"GIF89a"):
        res["error"] = "could not parse: no GIF header"
        return res
    res["version"] = data[3:6].decode("ascii")
    run_step(res, "GIF blocks", budget, _gif_walk, data, res, budget)
    end = res["trailer_offset"]
    if end is None:
        res["warnings"].append("no trailer (3B): the file is cut off or damaged")
    elif end < len(data):
        res["appended"] = {"offset": end, "size": len(data) - end, **appended_kind(data[end:end + 4096])}
    res["ok"] = res["width"] is not None and not any(s["step"] == "GIF blocks" for s in res["incomplete_steps"])
    return res


def _sub_blocks(data, pos, budget):
    """(joined bytes up to MAX_TEXT, position after the terminator)."""
    out, size = [], 0
    while True:
        budget.check()
        n = data[pos] if pos < len(data) else None
        if n is None:
            raise Damaged("the file ends inside a data sub-block")
        pos += 1
        if n == 0:
            return b"".join(out), pos
        chunk = need(data, pos, n)
        if size < MAX_TEXT:
            out.append(chunk)
            size += n
        pos += n


def _gif_walk(data, res, budget):
    res["width"], res["height"] = u16(data, 6, "<"), u16(data, 8, "<")
    flags = data[10] if len(data) > 10 else 0
    pos = 13 + (3 * (2 << (flags & 7)) if flags & 0x80 else 0)
    count = 0
    while True:
        budget.check()
        count += 1
        if count > MAX_BLOCKS:
            res["incomplete_steps"].append({"step": "GIF blocks", "reason": "block limit"})
            return
        b = need(data, pos, 1)[0]
        if b == 0x3B:
            res["trailer_offset"] = pos + 1
            add_item(res, {"block": "trailer", "offset": pos})
            return
        if b == 0x2C:
            fl = need(data, pos + 9, 1)[0]
            p = pos + 10 + (3 * (2 << (fl & 7)) if fl & 0x80 else 0) + 1
            _, p = _sub_blocks(data, p, budget)
            res["frames"] += 1
            add_item(res, {"block": "image", "offset": pos})
            pos = p
        elif b == 0x21:
            label = need(data, pos + 1, 1)[0]
            body, p = _sub_blocks(data, pos + 2, budget)
            if label == 0xFE:
                res["comments"].append({"offset": pos, "text": text(body), "bytes": len(body)})
            elif label == 0xFF:
                ident = body[:11].decode("latin-1")
                res["applications"].append({"offset": pos, "id": ident})
                if ident.startswith("XMP Data"):
                    res["xmp"] += [{"offset": pos, "text": t, "extended": False} for t in xmp.packets(body)]
            add_item(res, {"block": f"extension 0x{label:02X}", "offset": pos})
            pos = p
        else:
            raise Damaged(f"unknown block 0x{b:02X} at offset {pos}")


# ----- BMP ------------------------------------------------------------------------------------------------------
def parse_bmp(data: bytes, budget: Budget | None = None) -> dict:
    budget = budget or Budget()
    res = new_result("bmp")
    if data[:2] != b"BM":
        res["error"] = "could not parse: no BMP header"
        return res
    run_step(res, "BMP header", budget, _bmp, data, res)
    res["ok"] = res["width"] is not None
    return res


def _bmp(data, res):
    declared = u32(data, 2, "<")
    pixel_off = u32(data, 10, "<")
    dib = u32(data, 14, "<")
    if dib == 12:
        res["width"], res["height"] = u16(data, 18, "<"), u16(data, 20, "<")
        bpp = u16(data, 24, "<")
    else:
        res["width"], h = i32(data, 18), i32(data, 22)
        res["height"] = abs(h)
        bpp = u16(data, 28, "<")
    res["bmp"] = {"declared_size": declared, "pixel_offset": pixel_off, "header_size": dib, "bits_per_pixel": bpp}
    if pixel_off > len(data):
        res["warnings"].append(f"pixel data offset {pixel_off} is outside the file")
    if declared and declared < len(data):
        blob = data[declared:]
        res["appended"] = {"offset": declared, "size": len(blob), **appended_kind(blob[:4096])}
    elif declared > len(data):
        res["warnings"].append(f"the header says {declared} bytes but the file has {len(data)}: cut off")


# ----- WebP -----------------------------------------------------------------------------------------------------
def parse_webp(data: bytes, budget: Budget | None = None) -> dict:
    budget = budget or Budget()
    res = new_result("webp")
    res.update({"chunks": [], "animated": False, "icc": False})
    if not (data[:4] == b"RIFF" and data[8:12] == b"WEBP"):
        res["error"] = "could not parse: no RIFF WEBP header"
        return res
    run_step(res, "WebP chunks", budget, _webp, data, res, budget)
    res["ok"] = res["width"] is not None and not any(s["step"] == "WebP chunks" for s in res["incomplete_steps"])
    return res


def _webp(data, res, budget):
    riff_end = 8 + u32(data, 4, "<")
    if riff_end > len(data):
        res["warnings"].append(f"the RIFF size says {riff_end} bytes but the file has {len(data)}: cut off")
    elif riff_end < len(data):
        blob = data[riff_end:]
        res["appended"] = {"offset": riff_end, "size": len(blob), **appended_kind(blob[:4096])}
    pos, end = 12, min(riff_end, len(data))
    while pos + 8 <= end:
        budget.check()
        fourcc = data[pos:pos + 4]
        size = u32(data, pos + 4, "<")
        if pos + 8 + size > end:
            raise Damaged(f"chunk {fourcc!r} at offset {pos} claims {size} bytes past the end")
        body = data[pos + 8:pos + 8 + size]
        name = fourcc.decode("latin-1")
        res["chunks"].append(name)
        add_item(res, {"chunk": name, "offset": pos, "length": size})
        if fourcc == b"VP8X" and size >= 10:
            res["width"] = 1 + int.from_bytes(body[4:7], "little")
            res["height"] = 1 + int.from_bytes(body[7:10], "little")
            res["animated"] = bool(body[0] & 2)
        elif fourcc == b"VP8L" and size >= 5 and res["width"] is None:
            bits = int.from_bytes(body[1:5], "little")
            res["width"], res["height"] = (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
        elif fourcc == b"VP8 " and size >= 10 and res["width"] is None:
            res["width"] = u16(body, 6, "<") & 0x3FFF
            res["height"] = u16(body, 8, "<") & 0x3FFF
        elif fourcc == b"EXIF":
            block = body[6:] if body[:6] == b"Exif\x00\x00" else body
            ex = tiff.parse(block, budget, origin=f"EXIF chunk at offset {pos}")
            res["exif"].append(ex)
            res["incomplete_steps"] += ex["incomplete_steps"]
            res["warnings"] += ["EXIF: " + w for w in ex["warnings"]]
        elif fourcc == b"XMP ":
            res["xmp"].append({"offset": pos, "text": text(body), "extended": False})
        elif fourcc == b"ICCP":
            res["icc"] = True
        pos += 8 + size + (size & 1)
