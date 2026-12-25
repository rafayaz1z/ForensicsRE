"""PNG chunk walker (Stage 2a): signature, every chunk CRC checked, IHDR/PLTE/IDAT/IEND order, text chunks (tEXt,
zTXt, iTXt), tIME, eXIf, iCCP, C2PA (caBX), unknown chunks and data after IEND.

Analogy: a train of wagons, each with a length, a name, its cargo and a seal (CRC). We check every seal and the
order of the wagons, read the labelled cargo (text, dates, EXIF) and never unpack the picture itself (IDAT).
Compressed text is unpacked with a hard size limit. Standard library only; never raises.
"""
from __future__ import annotations

import zlib

from . import tiff
from .common import MAX_TEXT, Budget, Damaged, add_item, need, new_result, provenance_hits, run_step, u32
from .detect import appended_kind

SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_CHUNKS = 100_000
KNOWN = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"cHRM", b"gAMA", b"iCCP", b"sBIT", b"sRGB", b"cICP", b"mDCv",
         b"cLLi", b"tEXt", b"zTXt", b"iTXt", b"bKGD", b"hIST", b"pHYs", b"sPLT", b"eXIf", b"tIME", b"acTL", b"fcTL",
         b"fdAT", b"caBX"}


def _inflate(raw: bytes, limit: int = MAX_TEXT):
    """(bytes, cut) with at most `limit` bytes of output; a zip bomb cannot grow past it."""
    d = zlib.decompressobj()
    out = d.decompress(raw, limit)
    return out, bool(d.unconsumed_tail)


def parse(data: bytes, budget: Budget | None = None) -> dict:
    budget = budget or Budget()
    res = new_result("png")
    res.update({"ihdr": None, "chunk_counts": {}, "crc_errors": [], "order_problems": [], "unknown_chunks": [],
                "time": None, "iend_offset": None, "icc": False, "c2pa": [], "idat_bytes": 0})
    if data[:8] != SIGNATURE:
        res["error"] = "could not parse: no PNG signature"
        return res
    run_step(res, "PNG chunks", budget, _walk, data, res, budget)
    if res["iend_offset"] is None:
        res["warnings"].append("no IEND chunk: the file is cut off or damaged")
    elif res["iend_offset"] < len(data):
        blob = data[res["iend_offset"]:]
        res["appended"] = {"offset": res["iend_offset"], "size": len(blob), **appended_kind(blob[:4096])}
    res["ok"] = res["ihdr"] is not None and not any(s["step"] == "PNG chunks" for s in res["incomplete_steps"])
    if res["ihdr"] is None and not res["error"]:
        res["error"] = "could not parse: no IHDR chunk"
    return res


def _walk(data, res, budget):
    pos, n, seen, last = 8, len(data), [], None
    while pos < n:
        budget.check()
        if len(seen) >= MAX_CHUNKS:
            res["warnings"].append(f"more than {MAX_CHUNKS} chunks; the rest were not read")
            res["incomplete_steps"].append({"step": "PNG chunks", "reason": "chunk limit"})
            return
        length = u32(data, pos)
        ctype = need(data, pos + 4, 4)
        if length > 0x7FFFFFFF:
            raise Damaged(f"chunk at offset {pos} claims {length} bytes (more than the PNG limit of 2^31-1)")
        if pos + 12 + length > n:
            raise Damaged(f"chunk {ctype!r} at offset {pos} claims {length} bytes but only {n - pos - 12} remain")
        body = data[pos + 8:pos + 8 + length]
        crc = u32(data, pos + 8 + length)
        name = ctype.decode("latin-1")
        ok = (zlib.crc32(ctype + body) & 0xFFFFFFFF) == crc
        if not ok:
            res["crc_errors"].append({"chunk": name, "offset": pos})
        add_item(res, {"chunk": name, "offset": pos, "length": length, "crc_ok": ok})
        res["chunk_counts"][name] = res["chunk_counts"].get(name, 0) + 1
        _order(ctype, seen, last, pos, res)
        seen.append(ctype)
        last = ctype
        _chunk(ctype, body, pos, res, budget)
        pos += 12 + length
        if ctype == b"IEND":
            res["iend_offset"] = pos
            return


def _order(ctype, seen, last, pos, res):
    def problem(text):
        res["order_problems"].append(f"{text} (offset {pos})")
    if not seen and ctype != b"IHDR":
        problem("the first chunk is not IHDR")
    if ctype == b"IHDR" and seen:
        problem("a second IHDR chunk")
    if ctype == b"PLTE" and b"IDAT" in seen:
        problem("PLTE after IDAT")
    if ctype == b"IDAT" and b"IDAT" in seen and last != b"IDAT":
        problem("IDAT chunks are not consecutive")
    if ctype in (b"tIME",) and b"tIME" in seen:
        problem("a second tIME chunk")


def _text_item(res, kind, keyword, value, pos, cut=False, lang=None):
    res["texts"].append({"chunk": kind, "keyword": keyword[:80], "text": value[:MAX_TEXT], "offset": pos,
                         "truncated": cut or len(value) > MAX_TEXT, "language": lang})
    if keyword == "XML:com.adobe.xmp" and len(res["xmp"]) < 16:     # the standard place for XMP in a PNG (2b)
        res["xmp"].append({"offset": pos, "text": value[:MAX_TEXT], "extended": False})


def _chunk(ctype, body, pos, res, budget):
    if ctype == b"IHDR":
        if len(body) != 13:
            raise Damaged(f"IHDR has {len(body)} bytes, not 13")
        res["ihdr"] = {"width": u32(body, 0), "height": u32(body, 4), "bit_depth": body[8], "color_type": body[9],
                       "interlace": body[12]}
        res["width"], res["height"] = res["ihdr"]["width"], res["ihdr"]["height"]
    elif ctype == b"IDAT":
        res["idat_bytes"] += len(body)
    elif ctype == b"tEXt":
        key, _, val = body.partition(b"\x00")
        _text_item(res, "tEXt", key.decode("latin-1"), val.decode("latin-1"), pos)
    elif ctype == b"zTXt":
        key, _, rest = body.partition(b"\x00")
        try:
            raw, cut = _inflate(rest[1:])
            _text_item(res, "zTXt", key.decode("latin-1"), raw.decode("latin-1"), pos, cut)
        except zlib.error:
            res["warnings"].append(f"zTXt at offset {pos}: compressed text could not be unpacked")
    elif ctype == b"iTXt":
        key, _, rest = body.partition(b"\x00")
        if len(rest) < 2:
            raise Damaged(f"iTXt at offset {pos} is too short")
        flag, rest = rest[0], rest[2:]
        lang, _, rest = rest.partition(b"\x00")
        _tkey, _, val = rest.partition(b"\x00")
        cut = False
        if flag == 1:
            try:
                val, cut = _inflate(val)
            except zlib.error:
                res["warnings"].append(f"iTXt at offset {pos}: compressed text could not be unpacked")
                return
        _text_item(res, "iTXt", key.decode("latin-1"), val.decode("utf-8", errors="replace"), pos, cut,
                   lang.decode("latin-1", "replace"))
    elif ctype == b"tIME" and len(body) == 7:
        y = int.from_bytes(body[:2], "big")
        res["time"] = f"{y:04d}-{body[2]:02d}-{body[3]:02d}T{body[4]:02d}:{body[5]:02d}:{body[6]:02d}"
    elif ctype == b"eXIf":
        ex = tiff.parse(body, budget, origin=f"eXIf chunk at offset {pos}")
        res["exif"].append(ex)
        res["incomplete_steps"] += ex["incomplete_steps"]
        res["warnings"] += ["EXIF: " + w for w in ex["warnings"]]
    elif ctype == b"iCCP":
        res["icc"] = True
    elif ctype == b"caBX":
        res["c2pa"].append({"offset": pos, "bytes": len(body), **provenance_hits(body)})
    elif ctype not in KNOWN:
        critical = not (ctype[0] & 0x20)
        res["unknown_chunks"].append({"chunk": ctype.decode("latin-1", "replace"), "offset": pos,
                                      "critical": critical, "bytes": len(body)})
