"""File carving (session 2026-12-14b, Part B): possible files found by their own structure in raw bytes, read only.

Analogy: torn pages on a floor. A page that starts with a chapter heading and whose page numbers run without a break
to "The End" is probably one whole chapter; we pick it up and say how sure we are. A heading with no end in sight is
left where it is. Pages from two books mixed together (a fragmented file) are not sorted out: that is not handled.

Formats and how the end is found:
  JPEG  FF D8 FF ... marker segments, the scan data, then FF D9. No checksum: confidence at most medium.
  PNG   the 8-byte signature, chunks with their CRC32 up to IEND. Every CRC matches: confidence high.
  GIF   GIF87a/GIF89a, screen descriptor, colour tables, blocks and sub-blocks up to the trailer 3B. Medium at most.
  PDF   %PDF- up to the last %%EOF before the size cap or the next header. "startxref" pointing at "xref" or an
        object inside the carved bytes: medium; otherwise low.
  ZIP   local headers PK 03 04 up to the end-of-central-directory record. Central directory consistent and every
        member's CRC32 matches (stored or deflate, unpacked with a size cap): high; consistent without CRCs: medium.
Rules:
  * the source is read through the disk ImageReader only (read only, read and time budgets);
  * regions are scanned in order; a header inside a file already carved is not carved again (no double counting) and
    is counted as "nested";
  * a header whose structure does not reach an end inside the size cap is not carved; it is counted with the reason;
  * fragmented files are not handled: a file whose pieces are not next to each other is either not carved or carved
    with wrong content that its own checks (PNG and ZIP CRCs) usually reject;
  * the result says "possible file", never that a file was brought back.
"""
from __future__ import annotations

import hashlib
import re
import struct
import zlib

from ..disk.reader import Damaged, ReadLimit, TimeUp

CHUNK = 1 << 20
PAGE = 1 << 16
MAX_SIZE = {"jpeg": 32 << 20, "png": 32 << 20, "gif": 16 << 20, "pdf": 32 << 20, "zip": 64 << 20}
MAX_FILES = 500
MAX_CARVED_BYTES = 128 << 20
MAX_UNZIP = 64 << 20
MAX_ZIP_MEMBERS = 10_000
STOPS = (Damaged, ReadLimit, TimeUp)
EXT = {"jpeg": "jpg", "png": "png", "gif": "gif", "pdf": "pdf", "zip": "zip"}
HEADERS = re.compile(rb"\xff\xd8\xff|\x89PNG\r\n\x1a\n|GIF8[79]a|%PDF-|PK\x03\x04")


def _kind(sig: bytes) -> str:
    return {0xFF: "jpeg", 0x89: "png", ord("G"): "gif", ord("%"): "pdf", ord("P"): "zip"}[sig[0]]


class Source:
    """Byte access to one region [start, end) of the image, through the reader, with a small page cache."""

    def __init__(self, reader, start: int, end: int):
        self.r, self.start, self.end = reader, start, min(end, reader.size)
        self.cache = {}

    def get(self, off: int, n: int) -> bytes:
        """Up to n bytes at absolute offset off, clipped to the region (short at the region's end)."""
        n = max(0, min(n, self.end - off))
        if off < self.start or n == 0:
            return b""
        out = bytearray()
        while n:
            page = (off - self.start) // PAGE
            if page not in self.cache:
                if len(self.cache) > 512:
                    self.cache.clear()
                pstart = self.start + page * PAGE
                self.cache[page] = self.r.read(pstart, min(PAGE, self.end - pstart))
            data = self.cache[page]
            k = off - (self.start + page * PAGE)
            take = data[k:k + n]
            out += take
            off += len(take)
            n -= len(take)
            if not take:
                break
        return bytes(out)

    def find(self, pattern: bytes, off: int, stop: int) -> int:
        """First offset >= off of pattern ending before stop, or -1."""
        stop = min(stop, self.end)
        while off < stop:
            self.r.check_time()
            block = self.get(off, min(CHUNK, stop - off) + len(pattern) - 1)
            k = block.find(pattern)
            if k >= 0 and off + k + len(pattern) <= stop:
                return off + k
            off += CHUNK
        return -1


# ----- one walker per format: (length, confidence, how) or (None, reason) ---------------------------------------
def walk_jpeg(src: Source, s: int):
    cap = s + MAX_SIZE["jpeg"]
    o = s + 2
    seen_sof = seen_sos = False
    while o < cap:
        b = src.get(o, 4)
        if len(b) < 2 or b[0] != 0xFF:
            return None, "a marker was expected and not found"
        m = b[1]
        if m == 0xFF:
            o += 1
            continue
        if m == 0xD9:
            if not seen_sos:
                return None, "the end marker came before any image data"
            return o + 2 - s, ("medium" if seen_sof else "low"), "marker segments, scan data and the end marker"
        if m == 0x01 or 0xD0 <= m <= 0xD7:
            o += 2
            continue
        if len(b) < 4:
            return None, "the data ends inside a marker"
        ln = struct.unpack(">H", b[2:4])[0]
        if ln < 2:
            return None, f"segment length {ln} is impossible"
        if 0xC0 <= m <= 0xCF and m not in (0xC4, 0xC8, 0xCC):
            seen_sof = True
        o += 2 + ln
        if m == 0xDA:
            seen_sos = True
            while True:                                  # scan data: up to the next marker that is not 00 or RSTn
                k = src.find(b"\xff", o, cap)
                if k < 0:
                    return None, "no end marker inside the size cap"
                nb = src.get(k + 1, 1)
                if not nb:
                    return None, "the data ends inside the scan data"
                if nb[0] == 0x00 or 0xD0 <= nb[0] <= 0xD7 or nb[0] == 0xFF:
                    o = k + 1 if nb[0] == 0xFF else k + 2
                    continue
                o = k
                break
    return None, "no end marker inside the size cap"


def walk_png(src: Source, s: int):
    cap = s + MAX_SIZE["png"]
    o = s + 8
    first = True
    while o < cap:
        h = src.get(o, 8)
        if len(h) < 8:
            return None, "the data ends inside a chunk header"
        ln, typ = struct.unpack(">I4s", h)
        if ln > MAX_SIZE["png"] or not typ.isalpha():
            return None, f"chunk at +{o - s} has length {ln} or type {typ!r}, which is not possible"
        if first and typ != b"IHDR":
            return None, "the first chunk is not IHDR"
        first = False
        if o + 12 + ln > cap:
            return None, "a chunk runs past the size cap"
        body = src.get(o + 4, 4 + ln + 4)
        if len(body) < 8 + ln:
            return None, "the data ends inside a chunk"
        if zlib.crc32(body[:4 + ln]) != struct.unpack(">I", body[4 + ln:])[0]:
            return None, f"chunk {typ.decode('latin-1')} at +{o - s} fails its CRC32 (damaged or fragmented)"
        o += 12 + ln
        if typ == b"IEND":
            return o - s, "high", "every chunk CRC32 matches, up to IEND"
    return None, "no IEND chunk inside the size cap"


def walk_gif(src: Source, s: int):
    cap = s + MAX_SIZE["gif"]
    h = src.get(s, 13)
    if len(h) < 13:
        return None, "the data ends inside the screen descriptor"
    flags = h[10]
    o = s + 13 + (3 * (2 << (flags & 7)) if flags & 0x80 else 0)
    images = 0

    def sub_blocks(o):
        while o < cap:
            n = src.get(o, 1)
            if not n:
                return -1
            if n[0] == 0:
                return o + 1
            o += 1 + n[0]
        return -1

    while o < cap:
        b = src.get(o, 1)
        if not b:
            return None, "the data ends before the trailer"
        if b[0] == 0x3B:
            if not images:
                return None, "the trailer came before any image"
            return o + 1 - s, "medium", "screen descriptor, blocks and sub-blocks up to the trailer"
        if b[0] == 0x21:
            o = sub_blocks(o + 2)
        elif b[0] == 0x2C:
            d = src.get(o, 10)
            if len(d) < 10:
                return None, "the data ends inside an image descriptor"
            lf = d[9]
            o += 10 + (3 * (2 << (lf & 7)) if lf & 0x80 else 0) + 1      # + LZW minimum code size
            o = sub_blocks(o)
            images += 1
        else:
            return None, f"block type 0x{b[0]:02X} at +{o - s} is not a GIF block"
        if o < 0:
            return None, "a sub-block runs past the size cap or the data"
    return None, "no trailer inside the size cap"


def walk_pdf(src: Source, s: int, stop: int):
    cap = min(s + MAX_SIZE["pdf"], stop)
    o, last = s + 5, -1
    while True:
        k = src.find(b"%%EOF", o, cap)
        if k < 0:
            break
        last = k
        o = k + 5
    if last < 0:
        return None, "no %%EOF inside the size cap"
    end = last + 5
    nl = src.get(end, 2)
    end += 2 if nl[:2] == b"\r\n" else 1 if nl[:1] in (b"\r", b"\n") else 0
    tail = src.get(max(s, last - 64), last - max(s, last - 64))
    m = re.search(rb"startxref\s+(\d{1,12})\s*$", tail)
    if m and int(m.group(1)) < end - s:
        at = src.get(s + int(m.group(1)), 32)
        if at.startswith(b"xref") or re.match(rb"\d+\s+\d+\s+obj", at):
            return end - s, "medium", "from %PDF- to the last %%EOF; startxref points at a cross-reference"
    return end - s, "low", "from %PDF- to the last %%EOF; startxref does not point at a cross-reference"


def walk_zip(src: Source, s: int):
    cap = s + MAX_SIZE["zip"]
    k = src.find(b"PK\x05\x06", s, cap)
    if k < 0:
        return None, "no end-of-central-directory record inside the size cap"
    e = src.get(k, 22)
    if len(e) < 22:
        return None, "the data ends inside the end-of-central-directory record"
    _, disk, cd_disk, n_here, n_total, cd_size, cd_off, clen = struct.unpack("<IHHHHIIH", e)
    end = k + 22 + clen
    if disk or cd_disk or n_here != n_total or s + cd_off + cd_size != k or n_total > MAX_ZIP_MEMBERS:
        return None, "the end-of-central-directory record does not describe this archive (split, or not one file)"
    cd = src.get(s + cd_off, cd_size)
    o, crc_ok, members = 0, True, 0
    for _ in range(n_total):
        if cd[o:o + 4] != b"PK\x01\x02" or o + 46 > len(cd):
            return None, "a central directory entry is missing its signature"
        method, crc, csize, usize = struct.unpack_from("<HxxxxIII", cd, o + 10)
        nlen, xlen, clen2 = struct.unpack_from("<HHH", cd, o + 28)
        loff = struct.unpack_from("<I", cd, o + 42)[0]
        lh = src.get(s + loff, 30)
        if lh[:4] != b"PK\x03\x04":
            return None, "a central directory entry points at no local header"
        ln, lx = struct.unpack_from("<HH", lh, 26)
        data = src.get(s + loff + 30 + ln + lx, csize)
        if len(data) < csize:
            return None, "a member's data runs past the archive"
        if method == 0 and usize <= MAX_UNZIP:
            crc_ok &= zlib.crc32(data) == crc
        elif method == 8 and usize <= MAX_UNZIP:
            try:
                d = zlib.decompressobj(-15)
                out = d.decompress(data, MAX_UNZIP)
                crc_ok &= zlib.crc32(out) == crc and len(out) == usize
            except zlib.error:
                crc_ok = False
        else:
            crc_ok = False
        members += 1
        o += 46 + nlen + xlen + clen2
    if crc_ok:
        return end - s, "high", f"central directory consistent and the CRC32 of all {members} members matches"
    return end - s, "medium", "central directory consistent; not every member CRC32 could be checked or matched"


def carve(reader, regions, store=None, now=None) -> dict:
    """Carve possible files from regions [(where, start, end)] of the image. store(data, n, ext) -> stored name saves
    a carved file (None: nothing saved). Never raises for image content."""
    res = {"regions": [], "files": [], "skipped": [], "nested": 0, "incomplete_steps": [], "carved_bytes": 0,
           "headers_seen": 0}
    for where, start, end in regions:
        res["regions"].append({"where": where, "start": start, "end": end, "complete": False})
        src = Source(reader, start, end)
        covered = start
        try:
            off = start
            while off < src.end:
                reader.check_time()
                block = src.get(off, CHUNK + 7)
                hits = [m.start() + off for m in HEADERS.finditer(block) if m.start() < CHUNK or off + CHUNK >= src.end]
                for h in hits:
                    res["headers_seen"] += 1
                    if h < covered:
                        res["nested"] += 1
                        continue
                    kind = _kind(src.get(h, 1))
                    if kind == "pdf":
                        nxt = src.find(b"%PDF-", h + 5, h + MAX_SIZE["pdf"])
                        out = walk_pdf(src, h, nxt if nxt > 0 else src.end)
                    else:
                        out = {"jpeg": walk_jpeg, "png": walk_png, "gif": walk_gif, "zip": walk_zip}[kind](src, h)
                    if out[0] is None:
                        if len(res["skipped"]) < 200:
                            res["skipped"].append({"offset": h, "type": kind, "reason": out[1]})
                        continue
                    length, conf, how = out
                    if len(res["files"]) >= MAX_FILES or res["carved_bytes"] + length > MAX_CARVED_BYTES:
                        res["incomplete_steps"].append({"step": f"carving in {where}",
                                                        "reason": "file or byte limit reached"})
                        return res
                    data = src.get(h, length)

                    rec = {"offset": h, "length": length, "type": kind, "confidence": conf, "how": how,
                           "where": where, "sha256": hashlib.sha256(data).hexdigest()}
                    if store is not None:
                        rec["stored_as"] = store(data, len(res["files"]) + 1, EXT[kind])
                    res["files"].append(rec)
                    res["carved_bytes"] += length
                    covered = h + length
                off += CHUNK
            res["regions"][-1]["complete"] = True        # read to its end; a stop or a limit leaves it False
        except STOPS as exc:
            reason = ("time limit" if isinstance(exc, TimeUp) else "read limit" if isinstance(exc, ReadLimit)
                      else f"outside the image or damaged: {exc}")
            res["incomplete_steps"].append({"step": f"carving in {where}", "reason": reason})
    return res
