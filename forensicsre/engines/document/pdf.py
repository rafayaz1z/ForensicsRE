"""PDF files: objects, JavaScript, actions that start by themselves, launch actions and embedded files (gap G8, re-09).

Analogy: a PDF is a box of numbered cards that point to each other. The index at the end may be wrong on purpose, so this
reader does not use it: it walks through the whole box and reads every card. An old card that a later one replaces is still
looked at. Nothing is run or shown.
"""
from __future__ import annotations

import base64
import binascii
import re
import time
import zlib

MAX_OBJECTS = 100000
MAX_STREAM = 32 * 1024 * 1024
MAX_TOTAL = 256 * 1024 * 1024
TIME_LIMIT = 20.0
OBJ = re.compile(rb"(?<![0-9])(\d{1,9})[\s\0]+(\d{1,5})[\s\0]+obj\b")
NAME = re.compile(rb"/([^\s\0/<>\[\](){}%]+)")
REF = rb"\s+(\d{1,9})\s+\d{1,5}\s+R\b"


def _plain(text: bytes) -> bytes:
    """Names may hide letters as #41: written out here."""
    return NAME.sub(lambda m: b"/" + re.sub(rb"#([0-9A-Fa-f]{2})", lambda h: bytes([int(h[1], 16)]), m[1]), text) if b"#" in text else text


def _string(d: bytes, p: int) -> bytes:
    """The text in (...) or <...> that starts at p."""
    if d[p:p + 1] == b"<":
        hexa = re.sub(rb"[^0-9A-Fa-f]", b"", d[p + 1:d.find(b">", p) if d.find(b">", p) > 0 else len(d)])
        return binascii.unhexlify(hexa + b"0" * (len(hexa) % 2))
    out, level, i = bytearray(), 0, p
    while i < len(d):
        c = d[i]
        if c == 92 and i + 1 < len(d):
            n = d[i + 1:i + 2]
            octal = re.match(rb"[0-7]{1,3}", d[i + 1:i + 4])
            if octal:
                out.append(int(octal[0], 8) & 255)
                i += 1 + len(octal[0])
                continue
            if n not in (b"\n", b"\r"):
                out += {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}.get(n, n)
            i += 2
            continue
        if c == 40:
            level += 1
            if level > 1:
                out.append(c)
        elif c == 41:
            level -= 1
            if not level:
                break
            out.append(c)
        else:
            out.append(c)
        i += 1
    return bytes(out)


def text_of(raw: bytes) -> str:
    if raw[:2] in (b"\xfe\xff", b"\xff\xfe"):
        return raw.decode("utf-16", "replace")
    return raw.decode("utf-8", "replace") if raw[:3] == b"\xef\xbb\xbf" else raw.decode("latin-1")


def _filters(head: bytes) -> list:
    m = re.search(rb"/(?:Filter|F)\s*(\[[^\]]*\]|/[^\s/<>\[\]()]+)", head)
    short = {b"Fl": b"FlateDecode", b"AHx": b"ASCIIHexDecode", b"A85": b"ASCII85Decode"}
    return [short.get(n, n) for n in NAME.findall(m[1])] if m else []


def _decode(head: bytes, raw: bytes) -> tuple:
    """(bytes or None, reason)"""
    for f in _filters(head):
        try:
            if f == b"FlateDecode":
                d = zlib.decompressobj()
                raw = d.decompress(raw, MAX_STREAM + 1)
                if len(raw) > MAX_STREAM:
                    return None, "larger than the limit"
            elif f == b"ASCIIHexDecode":
                hexa = re.sub(rb"[^0-9A-Fa-f]", b"", raw.split(b">")[0])
                raw = binascii.unhexlify(hexa + b"0" * (len(hexa) % 2))
            elif f == b"ASCII85Decode":
                raw = base64.a85decode(re.sub(rb"\s", b"", raw).removeprefix(b"<~").split(b"~>")[0])
            else:
                return None, f"filter {f.decode('latin-1')} is not read"
        except (zlib.error, ValueError, binascii.Error):
            return None, "its packed data are damaged"
    if re.search(rb"/Predictor\s+(?:[2-9]|1\d)", head):
        return None, "a predictor is not undone"
    return raw, None


def read(data: bytes) -> dict:
    """{"ok", "error", "version", "objects", "encrypted", "names", "scripts", "actions", "files", "links", "notes"}"""
    res = {"ok": False, "error": None, "version": None, "objects": 0, "object_streams": 0, "encrypted": False, "names": {}, "scripts": [],
           "actions": [], "files": [], "links": [], "notes": [], "updates": 0}
    at = data[:1024].find(b"%PDF-")
    if at < 0:
        res["error"] = "no PDF header"
        return res
    res["version"] = data[at + 5:at + 8].decode("latin-1")
    deadline, total, failed = time.monotonic() + TIME_LIMIT, 0, {}
    objects, streams, p = [], {}, 0
    while m := OBJ.search(data, p):
        if len(objects) >= MAX_OBJECTS or time.monotonic() > deadline:
            res["notes"].append("the limit of objects or time was reached: the rest was not read")
            break
        stop = data.find(b"endobj", m.end())
        start = re.compile(rb"stream\r?\n").search(data, m.end(), stop if stop > 0 else len(data))
        if start and not data[start.start() - 3:start.start()] == b"end":
            head = _plain(data[m.end():start.start()])
            length = re.search(rb"/Length\s+(\d+)(?!\s+\d+\s+R)", head)
            end = start.end() + int(length[1]) if length else -1
            if end < 0 or not re.match(rb"\s*endstream", data[end:end + 20]):
                end = data.find(b"endstream", start.end())
                end = len(data) if end < 0 else end
                if data[end - 2:end] == b"\r\n":
                    end -= 2
                elif data[end - 1:end] in (b"\n", b"\r"):
                    end -= 1
            streams[int(m[1])] = (head, start.end(), end)
            objects.append((int(m[1]), head))
            p = end
        else:
            objects.append((int(m[1]), _plain(data[m.end():stop if stop > 0 else len(data)])))
            p = stop if stop > 0 else len(data)
    res["encrypted"] = bool(re.search(rb"/Encrypt(?:\s+\d+\s+\d+\s+R|\s*<<)", data))
    if not objects:
        res["error"] = "no objects found"
        return res

    def content(number: int) -> tuple:
        nonlocal total
        if number not in streams:
            return None, "missing"
        if res["encrypted"]:
            return None, "encrypted"
        head, a, b = streams[number]
        out, why = _decode(head, data[a:b])
        total += len(out or b"")
        return (None, "the limit of unpacked bytes was reached") if total > MAX_TOTAL else (out, why)

    for number, head in list(objects):                                  # objects packed inside other objects
        if not re.search(rb"/Type\s*/ObjStm\b", head):
            continue
        res["object_streams"] += 1
        blob, why = content(number)
        n, first = re.search(rb"/N\s+(\d+)", head), re.search(rb"/First\s+(\d+)", head)
        if blob is None or not n or not first:
            failed[why or "damaged"] = failed.get(why or "damaged", 0) + 1
            continue
        index = [int(x) for x in re.findall(rb"\d+", blob[:int(first[1])])[:2 * min(int(n[1]), MAX_OBJECTS)]]
        places = list(zip(index[::2], index[1::2]))
        for k, (inner, offset) in enumerate(places):
            stop = int(first[1]) + places[k + 1][1] if k + 1 < len(places) else len(blob)
            objects.append((inner, _plain(blob[int(first[1]) + offset:stop])))
    for why, n in failed.items():
        res["notes"].append(f"{n} packed groups of objects could not be read: {why}")
    res["objects"], res["updates"] = len(objects), max(0, data.count(b"%%EOF") - 1)

    by_number = dict(objects)
    for number, body in objects:
        for name in set(NAME.findall(re.sub(rb"\((?:\\.|[^\\()])*\)", b"()", body))):
            key = name.decode("latin-1")
            if key in ("JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile", "RichMedia", "XFA", "SubmitForm", "GoToR",
                       "ImportData", "AcroForm", "URI"):
                res["names"][key] = res["names"].get(key, 0) + 1
        for m in re.finditer(rb"/JS\b(?:" + REF + rb"|\s*(?=[(<]))", body):
            if m[1]:
                blob, why = content(int(m[1]))
                if blob is None and why == "missing" and int(m[1]) in by_number:
                    inner = by_number[int(m[1])]
                    place = re.search(rb"[(<]", inner)
                    blob, why = (_string(inner, place.start()), None) if place else (None, "missing")
            else:
                blob, why = (None, "encrypted") if res["encrypted"] else (_string(body, m.end()), None)
            res["scripts"].append({"object": number, "code": None if blob is None else text_of(blob), "problem": why})
        if re.search(rb"/S\s*/Launch\b", body):
            target = re.search(rb"/(?:F|UF|P)\s*(?=[(<](?!<))", body)
            res["actions"].append({"object": number, "kind": "launch", "target": text_of(_string(body, target.end())) if target and not res["encrypted"] else None})
        for m in re.finditer(rb"/URI\s*(?=[(<](?!<))", body):
            if not res["encrypted"] and len(res["links"]) < 500:
                res["links"].append(text_of(_string(body, m.end())))
        for key in (b"OpenAction", b"AA"):
            m = re.search(rb"/" + key + rb"\b(" + REF + rb")?", body)
            if m:
                target = by_number.get(int(m[2]), b"") if m[1] else body[m.end():m.end() + 400]
                if key == b"AA":                                        # a list of events, each with its own action
                    target += b" ".join(by_number.get(int(r), b"") for r in re.findall(rb"/\w+" + REF, target)[:20])
                kind = re.search(rb"/S\s*/(\w+)", target)
                res["actions"].append({"object": number, "kind": "opens" if key == b"OpenAction" else "event",
                                       "target": kind[1].decode("latin-1") if kind else "go to a page"})
        if re.search(rb"/EF\b", body):
            m, name = re.search(rb"/EF\s*<<[^>]*?/(?:U?F)" + REF, body), None
            for key in (rb"/UF\s*(?=[(<](?!<))", rb"/F\s*(?=[(<](?!<))"):
                place = re.search(key, body)
                if place and not res["encrypted"]:
                    name = text_of(_string(body, place.end()))
                    break
            res["files"].append({"object": int(m[1]) if m else None, "name": name})
    named = {f["object"] for f in res["files"]}
    for number, (head, _a, _b) in streams.items():
        if number not in named and re.search(rb"/Type\s*/EmbeddedFile\b", head):
            res["files"].append({"object": number, "name": None})
    for f in res["files"]:
        blob, why = content(f["object"]) if f["object"] is not None else (None, "missing")
        f["data"], f["problem"], f["size"] = blob, why, None if blob is None else len(blob)
    res["ok"] = True
    return res
