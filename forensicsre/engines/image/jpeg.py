"""JPEG segment walker (Stage 2a): markers, APPn blocks (JFIF, Exif, XMP, ICC, MPF, Photoshop, Adobe, JUMBF/C2PA),
comments, quantization (DQT) and Huffman (DHT) tables, the frame type (baseline, extended, progressive, lossless,
arithmetic), restart markers, several SOI/EOI and data after the end (EOI).

Analogy: walking down a corridor of labelled doors. Each door (marker) says how long its room is; we step over the
compressed picture data without decoding a single pixel. A door that points outside the house stops the walk and is
reported. Standard library only; never decodes pixels; never raises.
"""
from __future__ import annotations

import re

from . import tiff, xmp
from .common import (MAX_TEXT, Budget, Damaged, add_item, need, new_result, provenance_hits, run_step, text, u8,
                     u16)
from .detect import appended_kind

SOF_KINDS = {0xC0: "baseline", 0xC1: "extended sequential", 0xC2: "progressive", 0xC3: "lossless",
             0xC5: "differential sequential", 0xC6: "differential progressive", 0xC7: "differential lossless",
             0xC9: "extended sequential, arithmetic", 0xCA: "progressive, arithmetic", 0xCB: "lossless, arithmetic",
             0xCD: "differential sequential, arithmetic", 0xCE: "differential progressive, arithmetic",
             0xCF: "differential lossless, arithmetic"}
MARKER_NAMES = {0xD8: "SOI", 0xD9: "EOI", 0xDA: "SOS", 0xDB: "DQT", 0xC4: "DHT", 0xDD: "DRI", 0xFE: "COM",
                0xCC: "DAC", 0xDC: "DNL", 0xDE: "DHP", 0xDF: "EXP", 0x01: "TEM"}
SCAN_END = re.compile(rb"\xff[^\x00\xd0-\xd7\xff]")   # the next marker after entropy-coded data
RST = re.compile(rb"\xff[\xd0-\xd7]")
XMP_ID = b"http://ns.adobe.com/xap/1.0/\x00"
XMP_EXT_ID = b"http://ns.adobe.com/xmp/extension/\x00"
MAX_SEGMENTS = 10_000


def marker_name(m: int) -> str:
    if m in SOF_KINDS:
        return f"SOF{m - 0xC0}"
    if 0xE0 <= m <= 0xEF:
        return f"APP{m - 0xE0}"
    if 0xD0 <= m <= 0xD7:
        return f"RST{m - 0xD0}"
    return MARKER_NAMES.get(m, f"0xFF{m:02X}")


def parse(data: bytes, budget: Budget | None = None, nested: bool = False) -> dict:
    """Walk a JPEG. nested=True (an embedded thumbnail) skips EXIF/XMP to avoid reading pictures inside pictures."""
    budget = budget or Budget()
    res = new_result("jpeg")
    res.update({"frame": None, "progressive": False, "components": None, "jfif": None, "icc": None, "mpf": False,
                "adobe": None, "photoshop": False, "c2pa": [], "dqt": [], "dht_count": 0, "restart_interval": None,
                "restart_markers": 0, "soi_count": 1, "eoi_offset": None, "scans": 0, "thumbnail": None,
                "app_segments": []})
    if data[:2] != b"\xff\xd8":
        res["error"] = "could not parse: no JPEG start marker (FF D8)"
        return res
    run_step(res, "JPEG segments", budget, _walk, data, res, budget, nested)
    eoi = res["eoi_offset"]
    if eoi is None:
        res["warnings"].append("no end marker (EOI) found: the file is cut off or damaged")
    elif eoi < len(data):
        blob = data[eoi:]
        kind = appended_kind(blob[:4096])
        res["appended"] = {"offset": eoi, "size": len(blob), **kind}
        if kind["type"] == "jpeg":
            res["appended"]["note"] = "another JPEG follows the end marker (multi-picture files and phones do this)"
    res["ok"] = res["frame"] is not None and not any(s["step"] == "JPEG segments" for s in res["incomplete_steps"])
    if res["frame"] is None and not res["error"]:
        res["error"] = "could not parse: no frame header (SOF) found"
    return res


def _walk(data, res, budget, nested):
    pos, n = 2, len(data)
    count = 0
    while pos < n:
        budget.check()
        count += 1
        if count > MAX_SEGMENTS:
            res["warnings"].append(f"more than {MAX_SEGMENTS} segments; the rest were not read")
            res["incomplete_steps"].append({"step": "JPEG segments", "reason": "segment limit"})
            return
        if data[pos] != 0xFF:
            nxt = data.find(b"\xff", pos)
            res["warnings"].append(f"{(nxt if nxt >= 0 else n) - pos} bytes that are not a marker at offset {pos}")
            if nxt < 0:
                return
            pos = nxt
            continue
        while pos + 1 < n and data[pos + 1] == 0xFF:      # fill bytes
            pos += 1
        if pos + 1 >= n:
            res["warnings"].append("the file ends inside a marker")
            return
        m = data[pos + 1]
        name = marker_name(m)
        if m == 0xD9:
            add_item(res, {"marker": "EOI", "offset": pos, "length": 0})
            res["eoi_offset"] = pos + 2
            return
        if m == 0xD8:
            res["soi_count"] += 1
            res["warnings"].append(f"a second start marker (SOI) at offset {pos}")
            add_item(res, {"marker": "SOI", "offset": pos, "length": 0})
            pos += 2
            continue
        if 0xD0 <= m <= 0xD7 or m == 0x01:
            res["restart_markers"] += 1
            pos += 2
            continue
        length = u16(data, pos + 2)
        if length < 2:
            raise Damaged(f"{name} at offset {pos} has an impossible length {length}")
        end = pos + 2 + length
        if end > n:
            raise Damaged(f"{name} at offset {pos} claims {length} bytes but only {n - pos - 2} remain")
        payload = data[pos + 4:end]
        add_item(res, {"marker": name, "offset": pos, "length": length})
        if 0xE0 <= m <= 0xEF:
            _app(m, payload, pos, res, budget, nested)
        elif m == 0xFE:
            res["comments"].append({"offset": pos, "text": text(payload), "bytes": len(payload),
                                    "truncated": len(payload) > MAX_TEXT})
        elif m == 0xDB:
            _dqt(payload, res)
        elif m == 0xC4:
            res["dht_count"] += 1
        elif m == 0xDD and len(payload) >= 2:
            res["restart_interval"] = u16(payload, 0)
        elif m in SOF_KINDS:
            if res["frame"] is not None:
                res["warnings"].append(f"a second frame header ({name}) at offset {pos}")
            else:
                res["frame"] = SOF_KINDS[m]
                res["progressive"] = m in (0xC2, 0xC6, 0xCA, 0xCE)
                res["precision"] = u8(payload, 0)
                res["height"], res["width"] = u16(payload, 1), u16(payload, 3)
                res["components"] = u8(payload, 5)
        if m == 0xDA:
            res["scans"] += 1
            nxt = SCAN_END.search(data, end)
            stop = nxt.start() if nxt else n
            res["restart_markers"] += len(RST.findall(data, end, stop))
            if not nxt:
                return
            pos = stop
            continue
        pos = end


def _app(m, payload, pos, res, budget, nested):
    kind = "unknown"
    if m == 0xE0 and payload[:5] == b"JFIF\x00" and len(payload) >= 12:
        kind = "JFIF"
        res["jfif"] = {"version": f"{payload[5]}.{payload[6]:02d}", "units": payload[7],
                       "x_density": u16(payload, 8), "y_density": u16(payload, 10),
                       "thumbnail": [payload[12], payload[13]] if len(payload) >= 14 else None}
    elif m == 0xE0 and payload[:5] == b"JFXX\x00":
        kind = "JFXX (JFIF thumbnail)"
    elif m == 0xE1 and payload[:6] == b"Exif\x00\x00":
        kind = "Exif"
        if not nested:
            block = payload[6:]
            ex = tiff.parse(block, budget, origin=f"Exif in APP1 at offset {pos}")
            res["exif"].append(ex)
            res["incomplete_steps"] += ex["incomplete_steps"]
            res["warnings"] += ["EXIF: " + w for w in ex["warnings"]]
            if ex.get("thumbnail") and ex["thumbnail"].get("inside"):
                raw = tiff.thumbnail_bytes(block, ex)
                th = parse(raw, budget, nested=True) if raw and raw[:2] == b"\xff\xd8" else None
                res["thumbnail"] = {"bytes": len(raw), "width": th["width"] if th else None,
                                    "height": th["height"] if th else None, "source": "EXIF IFD1"}
    elif m == 0xE1 and payload.startswith(XMP_ID):
        kind = "XMP"
        if not nested:
            res["xmp"].append({"offset": pos, "text": text(payload[len(XMP_ID):]), "extended": False})
    elif m == 0xE1 and payload.startswith(XMP_EXT_ID):
        kind = "XMP (extended)"
        if not nested:
            res["xmp"].append({"offset": pos, "text": text(payload[len(XMP_EXT_ID) + 40:]), "extended": True})
    elif m == 0xE2 and payload[:12] == b"ICC_PROFILE\x00":
        kind = "ICC profile"
        res["icc"] = (res["icc"] or 0) + len(payload) - 14
    elif m == 0xE2 and payload[:4] == b"MPF\x00":
        kind = "MPF (multi-picture)"
        res["mpf"] = True
    elif m == 0xEB and (payload[:2] == b"JP" or b"jumb" in payload[:64]):
        kind = "JUMBF"
        labels = re.findall(rb"c2pa[\w.:-]*", payload[:4096])
        res["c2pa"].append({"offset": pos, "bytes": len(payload),
                            "labels": sorted({lb.decode("ascii", "replace") for lb in labels})[:20],
                            **provenance_hits(payload)})
    elif m == 0xED and payload[:14] == b"Photoshop 3.0\x00":
        kind = "Photoshop IRB"
        res["photoshop"] = True
    elif m == 0xEE and payload[:5] == b"Adobe":
        kind = "Adobe"
        res["adobe"] = {"transform": payload[11] if len(payload) > 11 else None}
    res["app_segments"].append({"marker": marker_name(m), "offset": pos, "bytes": len(payload), "kind": kind})
    if not nested and kind == "unknown":
        found = xmp.packets(payload)
        for t in found:
            res["xmp"].append({"offset": pos, "text": t, "extended": False, "in": marker_name(m)})


def _dqt(payload, res):
    p = 0
    while p < len(payload):
        pq_tq = payload[p]
        precision, table_id = pq_tq >> 4, pq_tq & 15
        size = 128 if precision else 64
        vals = need(payload, p + 1, size)
        if precision:
            q = [int.from_bytes(vals[i:i + 2], "big") for i in range(0, 128, 2)]
        else:
            q = list(vals)
        res["dqt"].append({"id": table_id, "precision": 16 if precision else 8, "values": q})
        p += 1 + size
