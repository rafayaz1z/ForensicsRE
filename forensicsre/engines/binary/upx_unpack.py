"""Own UPX decompressor (gap G4). Opens programs packed by UPX without running them, and only in memory.

Analogy: opening a vacuum-packed bag on the table and checking the weight on the label, instead of asking the bag to
open itself (which is what running the program would do).

UPX 3.94 to 5.1 were compared with "upx -d"; also Linux libraries, and files whose UPX label was changed or wiped.
Read: NRV2B, NRV2D, NRV2E (own code) and LZMA (the standard library's decoder); the call filters 0x26, 0x46, 0x49 (x86),
0x50 to 0x52 (ARM).
A result counts only when the checksums and sizes UPX stored in the file fit; where the label was wiped, the layout must fit, and the
finding says that no checksum was left. Everything else is "not unpacked" with
the reason. One exception (rx-22): 32-bit x86 libraries packed by UPX 3.95 to 4.0.2. There UPX itself wrote one loaded part over
another, so a few hundred bytes of the original are in the packed file no more ("upx -d" refuses these files). The rest is
rebuilt and checked; the lost bytes are zeros, and the result names them ("not_restored").
"""
from __future__ import annotations

import hashlib
import lzma
import re
import struct
import time
import zlib

MAX_OUTPUT = 128 * 1024 * 1024        # unpacked size
MAX_SECONDS = 60.0

# number in the header: (variant, bits read at a time)
NRV = {2: ("2B", 32), 3: ("2B", 8), 4: ("2B", 16), 5: ("2D", 32), 6: ("2D", 8), 7: ("2D", 16),
       8: ("2E", 32), 9: ("2E", 8), 10: ("2E", 16)}
LZMA = 14


class NotUnpacked(ValueError):
    """The reason why nothing was unpacked, in plain words."""


def decompress(method: int, src: bytes, size: int, *, big: bool = False, deadline: float | None = None) -> bytes:
    """Exactly `size` bytes, or NotUnpacked."""
    if size > MAX_OUTPUT:
        raise NotUnpacked(f"the unpacked size ({size} bytes) is over the limit of {MAX_OUTPUT // 1048576} MiB")
    if method == LZMA:
        return _lzma(src, size)
    if method not in NRV:
        raise NotUnpacked(f"compression method {method} is not supported")
    variant, width = NRV[method]
    try:
        out = _nrv(variant, width, src, size, "big" if big else "little",
                   time.monotonic() + MAX_SECONDS if deadline is None else deadline)
    except IndexError:
        raise NotUnpacked("the packed data end too early") from None
    if len(out) != size:
        raise NotUnpacked(f"{len(out)} bytes came out, the header says {size}")
    return bytes(out)


def _lzma(src: bytes, size: int) -> bytes:
    if len(src) < 7:
        raise NotUnpacked("the packed data end too early")
    pb, total, lp, lc = src[0] & 7, src[0] >> 3, src[1] >> 4, src[1] & 15
    if lc + lp != total or lc + lp > 4 or pb > 4:
        raise NotUnpacked("the LZMA settings in the file do not fit together")
    try:
        d = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[
            {"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb, "dict_size": max(4096, size)}])
        out = d.decompress(src[2:], max_length=size)
    except (lzma.LZMAError, ValueError) as exc:
        raise NotUnpacked(f"the LZMA data are damaged ({exc})") from None
    if len(out) != size:
        raise NotUnpacked(f"{len(out)} bytes came out, the header says {size}")
    return out


def _nrv(variant: str, width: int, src: bytes, size: int, order: str, deadline: float, used: list | None = None) -> bytearray:
    """Control bits and plain bytes share one stream: a word of control bits stands where its first bit is needed."""
    out = bytearray()
    step, pos, word, left = width // 8, 0, 0, 0
    last, far = 1, 0xD00 if variant == "2B" else 0x500

    def bit():
        nonlocal word, left, pos
        if not left:
            if pos + step > len(src):
                raise IndexError
            word, left, pos = int.from_bytes(src[pos:pos + step], order), width, pos + step
        left -= 1
        return word >> left & 1

    def prefix(m):
        while True:
            m = m * 2 + bit()
            if bit():
                return m
            if m > 0x4000000:
                raise NotUnpacked("the packed data are damaged (a length is too large)")

    turns = 0
    while True:
        turns += 1
        if not turns & 4095 and time.monotonic() > deadline:
            raise NotUnpacked("the time limit was reached")
        while True:                                      # plain bytes: one control bit 1 before each
            if left:
                left -= 1
                flag = word >> left & 1
            else:
                flag = bit()
            if not flag:
                break
            out.append(src[pos])
            pos += 1
            if len(out) > size:
                raise NotUnpacked("more bytes came out than the header says")
            if not len(out) & 8191 and time.monotonic() > deadline:
                raise NotUnpacked("the time limit was reached")
        if variant == "2B":
            off = prefix(1)
        else:
            off = 1
            while True:
                off = off * 2 + bit()
                if bit():
                    break
                off = (off - 1) * 2 + bit()
                if off > 0x4000000:
                    raise NotUnpacked("the packed data are damaged (a distance is too large)")
        low = 0
        if off == 2:
            off = last
            if variant != "2B":
                low = bit()
        else:
            off = (off - 3) * 256 + src[pos]
            pos += 1
            if off == 0xFFFFFFFF:
                break
            if variant != "2B":
                low = ~off & 1
                off >>= 1
            off += 1
            last = off
        if variant == "2B":
            n = bit() * 2
            n += bit()
            if not n:
                n = prefix(1) + 2
        elif variant == "2D":
            n = low * 2 + bit()
            if not n:
                n = prefix(1) + 2
        elif low:
            n = 1 + bit()
        elif bit():
            n = 3 + bit()
        else:
            n = prefix(1) + 3
        n += 2 if off > far else 1
        have = len(out)
        if off > have or have + n > size:
            raise NotUnpacked("the packed data are damaged (a copy points outside the data)")
        if off >= n:
            out += out[have - off:have - off + n]
        else:                                            # the copy runs into itself: a repeated pattern
            piece = out[have - off:]
            out += (piece * (n // off + 1))[:n]
    if used is not None:
        used.append(pos)
    return out


# 0x26 and 0x46: call and jmp. 0x49: also the long conditional jumps (0f 80 to 0f 8f).
FILTERS = {0x26: False, 0x46: False, 0x49: True}
# branch-and-link of ARM (0x50, big-endian 0x51), both branches of AArch64 (0x52): byte order, bits of the distance,
# which of the bits above count, and their value
WORD_FILTERS = {0x50: ("<", 24, 0x0F, 0x0B), 0x51: (">", 24, 0x0F, 0x0B), 0x52: ("<", 26, 0x1F, 0x05)}


def unfilter(number: int, data: bytes, cto: int, add: int) -> bytes:
    """Before packing, UPX writes jump targets as distances from the start (they repeat more often). This puts the
    original distances back."""
    if not number:
        return data
    if number in WORD_FILTERS:
        order, bits, look, top = WORD_FILTERS[number]
        n = len(data) // 4
        words, mask = list(struct.unpack_from(f"{order}{n}I", data)), (1 << bits) - 1
        for i, w in enumerate(words):
            if w >> bits & look == top:
                words[i] = w & ~mask | (w - i - add // 4) & mask
        return struct.pack(f"{order}{n}I", *words) + data[4 * n:]
    if number not in FILTERS:
        raise NotUnpacked(f"filter {number:#x} is not supported")
    mark = re.escape(bytes([cto]))
    look = re.compile(rb"[\xe8\xe9]" + mark + (rb"|(?<=\x0f)[\x80-\x8f]" + mark if FILTERS[number] else b""), re.S)
    out, at, last, end = bytearray(data), 0, -1, len(data) - 5
    while m := look.search(data, at):
        i = m.start()
        if i >= end:
            break
        if i == last and data[i] < 0xE8:                 # 0f is the last byte of a distance just put back
            at = i + 1
            continue
        target = struct.unpack_from(">I", data, i + 1)[0]
        struct.pack_into("<I", out, i + 1, target - i - 1 - add - (cto << 24) & 0xFFFFFFFF)
        at = last = i + 5
    return bytes(out)


# ---------------------------------------------------------------------------------------------- whole programs
def unpack(data: bytes, header: dict | None, *, seconds: float = MAX_SECONDS) -> dict:
    """header: the result of upx.find(). Returns {"status": "unpacked", "data": ..., ...} or
    {"status": "not_unpacked", "reason": ...}. Never raises for damaged input."""
    res = {"status": "not_unpacked", "reason": None, "checks": [], "notes": []}
    deadline = time.monotonic() + seconds
    try:
        if not header:
            out = _elf(data, None, deadline, res) if data[:4] == b"\x7fELF" else _pe_unlabelled(data, deadline, res)
            fmt = None
        else:
            fmt = header["format_number"]
        if not header:
            pass
        elif data[:4] == b"\x7fELF" and fmt in ELF_FORMATS:
            out = _elf(data, header, deadline, res)
        elif data[:2] == b"MZ" and fmt in PE_FORMATS:
            out = _pe(data, header, deadline, res)
        else:
            raise NotUnpacked(f"the header names the format {header['format']}, which does not fit this file or is "
                              "not supported")
    except NotUnpacked as exc:
        res["reason"] = str(exc)
        res["checks"] = []
    except (IndexError, struct.error, ValueError, OverflowError) as exc:
        res["reason"] = f"the packed file is damaged or not laid out as expected ({type(exc).__name__})"
        res["checks"] = []
    else:
        res.update(status="unpacked", data=out, size=len(out), sha256=hashlib.sha256(out).hexdigest())
    return res


ELF_FORMATS = {12: "linux/i386", 22: "linux/amd64", 23: "linux/arm", 30: "linux/mipsel", 39: "linux/ppc64le", 42: "linux/arm64",
               137: "linux/mips"}
PE_FORMATS = {9: 32, 36: 64}


def _adler(value: int, expected: str, what: str, res: dict) -> None:
    if f"{value:08x}" != expected:
        raise NotUnpacked(f"the checksum of the {what} does not fit the header: a fake, copied or changed UPX header, "
                          "or damaged data")
    res["checks"].append(f"checksum of the {what} fits")


def _elf(data: bytes, header: dict | None, deadline: float, res: dict) -> bytes:
    """Blocks of packed data: first the original headers (in a library: everything before the code), then each loaded part, then (after
    UPX's own loader) the gaps between them. All versions from 3.94 to 5.1 use this chain; only its place differs, so it is looked for."""
    wide, big = data[4] == 2, data[5] == 2
    e = ">" if big else "<"
    if header and big != (header["format_number"] >= 128):
        raise NotUnpacked("the byte order of the file does not fit the format in the header")
    try:
        pos, head = _first_block(data, e, deadline)
    except NotUnpacked:
        if not _old_library(data):
            raise
        return _elf_old_lib(data, header, deadline, res)
    size = header["original_size"] if header else struct.unpack_from(e + "I", data, pos - 8)[0]
    end, sums = header["offset"] if header else len(data), [1, 1]
    known = size >= len(head)
    if not known:
        if header:
            raise NotUnpacked("the size in the header is too small")
        size = MAX_OUTPUT                                                  # wiped: the end of the last block says it
    if size > MAX_OUTPUT:
        raise NotUnpacked(f"the unpacked size ({size} bytes) is over the limit of {MAX_OUTPUT // 1048576} MiB")

    def label(at):
        """(unpacked size, packed size, method, filter, filter value) of the block at this place, or None."""
        if at + 12 > end:
            return None
        unpacked, packed, method, flt, cto, zero = struct.unpack_from(e + "II4B", data, at)
        return (unpacked, packed, method, flt, cto) if 0 < packed <= unpacked <= size and at + 12 + packed <= end else None

    def block(limit):
        nonlocal pos
        row = label(pos)
        if not row:
            raise NotUnpacked("a block of packed data does not fit into the file")
        unpacked, packed, method, flt, cto = row
        if unpacked > limit:
            raise NotUnpacked("a block is longer than its place in the program")
        src = data[pos + 12:pos + 12 + packed]
        out = src if packed == unpacked else decompress(method, src, unpacked, deadline=deadline)
        out = unfilter(flt, out, cto, 0)
        sums[0], sums[1] = zlib.adler32(src, sums[0]), zlib.adler32(out, sums[1])
        pos += 12 + packed
        return out

    block_size, = struct.unpack_from(e + "I", data, pos - 4)
    before = pos - 24                                                      # in a library, names and tables before this place stay readable
    block(len(head))
    parts = _elf_loads(head, wide)
    if not parts or parts[0][0] != 0 or any(n < 0 or a + n > size for a, n in parts):
        raise NotUnpacked("the loaded parts of the original program do not fit its size")
    last_byte = max(a + n for a, n in parts)
    out = bytearray(size if known else last_byte)
    out[:len(head)] = head
    ready = len(head)
    if ready < before <= parts[0][1]:
        out[ready:before] = data[ready:before]
        ready = before
        res["notes"].append("a library: the names and tables at its start are not packed and have no checksum")

    def fill(start, stop):
        while start < stop:
            piece = block(stop - start)
            out[start:start + len(piece)] = piece
            start += len(piece)

    outside, raw = _elf_loads(data, wide, every=True), []
    for n, (start, length) in enumerate(parts):
        at, stop = max(start, ready), start + length
        if at >= stop:
            continue
        if n and _kept_as_is(label(pos), stop - at):
            # a part that UPX left as it was: the writable part of a library. It stands where the packed file's own table says
            place = next((o for o, size_there, address in outside if address == _address(head, wide, n) and size_there == length), None)
            if place is None or place + length > len(data):
                raise NotUnpacked("a part that is not packed was not found in the packed file")
            out[start:stop] = data[place:place + length]
            raw.append((start, stop))
            continue
        fill(at, stop)
    gaps, at = [], 0
    for start, length in sorted(parts):
        if start > at:
            gaps.append((at, start))
        at = max(at, start + length)
    if known and at < size:
        gaps.append((at, size))
    if gaps:
        room = gaps[0][1] - gaps[0][0]                                     # long gaps are cut into blocks; the block size was read before
        for want in dict.fromkeys((room, min(room, block_size), min(room, max(n for _, n in parts)))):
            spot = _next_block(data, pos, end, e, want) if want else None
            if spot is not None:
                break
        else:
            raise NotUnpacked("the second chain of packed blocks was not found")
        pos = spot
    for start, stop in gaps:
        fill(start, stop)
    if not known:                                                          # what follows the last part: one more chain, as far as it goes
        size = MAX_OUTPUT
        while (row := label(pos)) and row[2] in (*NRV, LZMA) and len(out) + row[0] <= MAX_OUTPUT:
            try:
                out += block(row[0])
            except NotUnpacked:
                break
        res["notes"].append("the original size was wiped from the file; what follows the last packed block could be missing")
    if raw:
        _first_function(data, out, wide, e, raw, res)
    if header:
        _adler(sums[0], header["packed_adler32"], "packed data", res)
        _adler(sums[1], header["unpacked_adler32"], "unpacked data", res)
    else:
        _loose_sums(data, sums, e, res)
    return bytes(out)


def _old_library(data: bytes) -> bool:
    """A 32-bit x86 library (little-endian ELF, shared object, machine 3): the kind UPX 3.95 to 4.0.2 packed in their own way."""
    return len(data) >= 52 and data[4:6] == b"\1\1" and struct.unpack_from("<HH", data, 16) == (3, 3)


def _old_code_block(data: bytes) -> bool:
    """Without a label: does a loaded part (not the first) begin with UPX's 24 bytes and then a block that unpacks?"""
    loads = [r for r in _elf_table(data, False) if r[0] == 1]
    for _, place, length, _ in loads[1:]:
        if not length or place + 36 > len(data):
            continue
        size = struct.unpack_from("<I", data, place + 16)[0] or MAX_OUTPUT
        unpacked, packed, method, flt, cto, zero = struct.unpack_from("<II4B", data, place + 24)
        if zero or method not in (*NRV, LZMA) or not 16 < packed < unpacked <= min(size, MAX_OUTPUT) or place + 36 + packed > len(data):
            continue
        try:
            decompress(method, data[place + 36:place + 36 + packed], unpacked, deadline=time.monotonic() + 5)
        except NotUnpacked:
            continue
        return True
    return False


TRAILER = 36                                                               # UPX's closing header and the place of its start


def _elf_old_lib(data: bytes, header: dict | None, deadline: float, res: dict) -> bytes:
    """UPX 3.95 to 4.0.2, 32-bit x86 libraries. The headers stay unpacked in place, with a few places changed; the code is the first
    block; the other loaded parts are moved forward in the file, unpacked; the gaps and the end of the file (with the section table)
    are packed behind UPX's loader. The section table gives back the old places. The moved parts can lie over each other: what one hid
    of another is lost, also for "upx -d"."""
    phs = [struct.unpack_from("<8I", data, struct.unpack_from("<I", data, 28)[0] + i * 32)
           for i in range(struct.unpack_from("<H", data, 44)[0])]
    loads = [p for p in phs if p[0] == 1]
    sums = [1, 1]

    def label(at, limit):
        if at + 12 > len(data):
            return None
        unpacked, packed, method, flt, cto, zero = struct.unpack_from("<II4B", data, at)
        return (unpacked, packed, method, flt, cto) if (0 < packed <= unpacked <= limit and at + 12 + packed <= len(data)
                                                        and method in (*NRV, LZMA) and not zero) else None

    def take(at, row, count=True):
        unpacked, packed, method, flt, cto = row
        src = data[at + 12:at + 12 + packed]
        out = src if packed == unpacked else decompress(method, src, unpacked, deadline=deadline)
        out = unfilter(flt, out, cto, 0)
        if count:
            sums[0], sums[1] = zlib.adler32(src, sums[0]), zlib.adler32(out, sums[1])
        return out
    code_n = next((n for n, p in enumerate(loads) if n and p[1] + 24 + 12 <= len(data) and p[7] and label(p[1] + 24, MAX_OUTPUT)), None)
    if code_n is None or loads[0][1] != 0:
        raise NotUnpacked("the first block, with the headers of the original program, was not found")
    place = loads[code_n][1]
    size, block_size = header["original_size"] if header else struct.unpack_from("<I", data, place + 16)[0], struct.unpack_from("<I", data, place + 20)[0]
    shoff, = struct.unpack_from("<I", data, 32)
    shnum, = struct.unpack_from("<H", data, 48)
    shentsize, = struct.unpack_from("<H", data, 46)
    if not size:                                                           # wiped: the section table is the last thing in such a library
        size = shoff + shnum * shentsize
        res["notes"].append("the original size was wiped from the file; it was taken from the end of the section table")
    if not 52 <= size <= MAX_OUTPUT:
        raise NotUnpacked(f"the unpacked size ({size} bytes) is not possible or over the limit of {MAX_OUTPUT // 1048576} MiB")
    row = label(place + 24, size)
    if not row:
        raise NotUnpacked("the first packed block does not fit into the file")
    code = take(place + 24, row)
    pos = place + 36 + row[1]
    # the end of the file: the last block; its section table must fit into it and show one old place for each loaded part
    if shentsize != 40 or not shnum or shoff + shnum * 40 > size:
        raise NotUnpacked("the original section table is not where the headers say; the old places cannot be given back")
    want = (header["unpacked_size"], header["packed_size"]) if header else None
    for at in range(pos, len(data) - 12):
        r = label(at, size)
        if not r or (want and r[:2] != want) or size - r[0] > shoff:
            continue
        try:
            tail = take(at, r, count=False)
        except NotUnpacked:
            continue
        tail_at = size - r[0]
        secs = [struct.unpack_from("<10I", tail, shoff - tail_at + i * 40) for i in range(shnum)]
        delta = _old_places(loads, secs, size)
        if delta:
            break
        if time.monotonic() > deadline:
            raise NotUnpacked("the time limit was reached")
    else:
        raise NotUnpacked("the packed end of the file, with an original section table that fits, was not found")
    if loads[code_n][4] != loads[code_n][5] or loads[code_n][2] + delta[code_n] != place:
        raise NotUnpacked("the packed code part is not laid out as UPX 3.95 to 4.0.2 do it")
    out = bytearray(size)
    head_len = place
    out[:head_len] = data[:head_len]
    table, = struct.unpack_from("<I", data, 28)
    for i, p in enumerate(phs):
        owner = next((n for n, q in enumerate(loads) if q[2] <= p[2] < q[2] + max(q[5], 1)), None)
        if owner is None:
            continue
        fields = list(p)
        fields[1] = p[2] + delta[owner]
        if p[0] == 1 and owner == code_n:
            fields[4] = fields[5] = len(code)
        struct.pack_into("<8I", out, table + i * 32, *fields)
    out[place:place + len(code)] = code
    new = [(p[2] + d, (len(code) if n == code_n else p[4])) for n, (p, d) in enumerate(zip(loads, delta))]
    # the parts that stand unpacked in the packed file; what a later one (or UPX's closing header) wrote over them is lost
    raw, lost, covers = [], [], []
    for n, p in enumerate(loads):
        if n in (0, code_n) or not p[4]:
            continue
        start = new[n][0]
        if start + p[4] > size:
            raise NotUnpacked("a part that is not packed does not fit into the original size")
        piece = data[p[1]:p[1] + p[4]]
        out[start:start + len(piece)] = piece
        raw.append((start, start + p[4]))
        covers.append((p[1], p[1] + p[4], start))
        if len(piece) < p[4]:
            lost.append((start + len(piece), start + p[4]))
    trailer = header["offset"] if header else covers[-1][1] if covers else len(data)  # wiped: it follows the part written last
    hiders = [(a, b) for a, b, _ in covers] + [(trailer, trailer + TRAILER)]
    for k, (a, b, start) in enumerate(covers):
        for j, (c, d) in enumerate(hiders):
            if j <= k:
                continue
            lo, hi = max(a, c), min(b, d)
            if lo < hi:
                lost.append((start + lo - a, start + hi - a))
    # the gaps, the end of the file included: the second chain, behind UPX's loader
    gaps, at = [], 0
    for start, length in sorted(new):
        if start > at:
            gaps.append((at, start))
        at = max(at, start + length)
    if at < size:
        gaps.append((at, size))
    if gaps:
        room = gaps[0][1] - gaps[0][0]
        for w in dict.fromkeys((room, min(room, block_size))):
            spot = _next_block(data, pos, len(data), "<", w) if w else None
            if spot is not None:
                break
        else:
            raise NotUnpacked("the second chain of packed blocks was not found")
        pos = spot
        for start, stop in gaps:
            while start < stop:
                r = label(pos, stop - start)
                if not r:
                    raise NotUnpacked("a block of packed data does not fit into the file")
                piece = take(pos, r)
                out[start:start + len(piece)] = piece
                start += len(piece)
                pos += 12 + r[1]
    if out[tail_at:] != tail:
        raise NotUnpacked("the end of the file came out twice, and differently")
    _first_function(data, out, False, "<", raw, res)
    if header:
        _adler(sums[0], header["packed_adler32"], "packed data", res)
        _adler(sums[1], header["unpacked_adler32"], "unpacked data", res)
    else:
        _loose_sums(data, sums, "<", res)
    lost = _merge(lost)
    for a, b in lost:
        out[a:b] = bytes(b - a)
    res["notes"].append("a 32-bit library packed by UPX 3.95 to 4.0.2: the headers were not packed; their old places were given back from "
                        "the original section table")
    if lost:
        res["not_restored"] = lost
        res["notes"].append(f"UPX itself wrote one part over another: {sum(b - a for a, b in lost)} bytes of the original are no longer in "
                            "the packed file (" + ", ".join(f"0x{a:x} to 0x{b:x}" for a, b in lost) + "); they are zeros in the "
                            "unpacked copy. The packed library was damaged by its packer and would not work right; \"upx -d\" refuses it")
    return bytes(out)


def _old_places(loads: list, secs: list, size: int) -> list | None:
    """The old place of each loaded part (its distance to the address), from the sections inside it; None when they do not agree."""
    if any(s[1] not in (0, 8) and s[4] + s[5] > size for s in secs):
        return None
    delta = []
    for n, p in enumerate(loads):
        ds = {s[4] - s[3] for s in secs if s[1] not in (0, 8) and s[3] and p[2] <= s[3] < p[2] + p[5]}
        if n == 0:
            ds.add(0)
        if len(ds) != 1:
            return None
        delta.append(ds.pop())
    return delta


def _merge(ranges: list) -> list:
    out = []
    for a, b in sorted(ranges):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def _kept_as_is(row: tuple | None, room: int) -> bool:
    """Is the next loaded part not in the chain? Then the chain has ended, or its next block does not fit here."""
    return not row or row[0] > room or row[2] not in (0, *NRV, LZMA) or row[2] == 0 and row[0] != row[1] or row[3] not in (0, *FILTERS, *WORD_FILTERS)


_BLOCK = re.compile(rb"(?s)(?=[\x02-\x0a\x0e]\0\0\0)")


def _first_block(data: bytes, e: str, deadline: float) -> tuple:
    """(place of the first block, what is in it). First behind the words "UPX!"; when those were wiped, everywhere near the start."""
    def look(at):
        if at % 4 or at + 12 > len(data):
            return None
        unpacked, packed, method, flt, cto, zero = struct.unpack_from(e + "II4B", data, at)
        if not (52 <= unpacked <= 1 << 26 and 16 < packed <= unpacked and at + 12 + packed <= len(data)) or (flt, cto, zero) != (0, 0, 0):
            return None
        src = data[at + 12:at + 12 + packed]
        if packed < unpacked and method in NRV and b"\x7f" not in src[:8]:
            return None
        try:
            head = src if packed == unpacked else decompress(method, src, unpacked, deadline=deadline)
        except NotUnpacked:
            return None
        return head if head[:6] == data[:6] and head[18:20] == data[18:20] else None
    start = -1
    while (start := data.find(b"UPX!", start + 1)) >= 0:
        if (head := look(start + 20)) is not None:
            return start + 20, head
    for m in _BLOCK.finditer(data, 0, 4 << 20):
        if (head := look(m.start() - 8)) is not None:
            return m.start() - 8, head
        if time.monotonic() > deadline:
            break
    raise NotUnpacked("the first block, with the headers of the original program, was not found")


def _next_block(data: bytes, pos: int, end: int, e: str, want: int) -> int | None:
    """The chain goes on behind UPX's loader. Its next block has a size that is known: the first gap."""
    raw = struct.pack(e + "I", want)
    at = pos - 1
    while (at := data.find(raw, at + 1, end)) >= 0:
        if at + 12 <= end:
            _, packed, method, flt, _cto, zero = struct.unpack_from(e + "II4B", data, at)
            if 0 < packed <= want and at + 12 + packed <= end and (method in NRV or method == LZMA) and not zero and (not flt or flt in FILTERS or flt in WORD_FILTERS):
                try:
                    if packed == want or decompress(method, data[at + 12:at + 12 + packed], want):
                        return at
                except NotUnpacked:
                    pass
    return None


def _address(head: bytes, wide: bool, n: int) -> int:
    return _elf_loads(head, wide, every=True, only=True)[n][2]


def _first_function(data: bytes, out: bytearray, wide: bool, e: str, raw: list, res: dict) -> None:
    """In a library UPX points the start function (DT_INIT) at its own loader. The old address stands 12 bytes before the loader's start."""
    form, step = (e + "QQ", 16) if wide else (e + "II", 8)
    for start, length in _elf_parts(bytes(out), wide, 2):
        if not any(a <= start and start + length <= b for a, b in raw):
            continue
        for at in range(start, start + length - step + 1, step):
            tag, value = struct.unpack_from(form, out, at)
            if tag == 12:
                spot = (value & ~1) - 12
                if not 0 <= spot <= len(data) - 4:
                    raise NotUnpacked("the address of the original start function was not found")
                struct.pack_into(form, out, at, tag, struct.unpack_from(e + "I", data, spot)[0])
                res["notes"].append("a library: its writable part is not packed and has no checksum; the address of the original start function was put back")
                return


def _loose_sums(data: bytes, sums: list, e: str, res: dict) -> None:
    """The label is gone or changed. Do the two checksums still stand side by side somewhere?"""
    if any(struct.pack(e + "II", *pair) in data for pair in (sums, sums[::-1])):
        res["checks"] += ["checksum of the packed data fits", "checksum of the unpacked data fits"]
        res["notes"].append("the UPX label was changed, but its checksums were still there")
    else:
        res["checks"].append("no checksum was left to compare; only the layout fits")
        res["notes"].append("the UPX label is missing: sizes and places were worked out from the starter code and the block table")


def _elf_parts(data: bytes, wide: bool, kind: int) -> list:
    """(place in the file, length) of the table entries of one kind."""
    return [r[1:3] for r in _elf_table(data, wide) if r[0] == kind]


def _elf_table(data: bytes, wide: bool) -> list:
    """(kind, place in the file, length in the file, address) of every entry of the program table."""
    e = ">" if data[5] == 2 else "<"
    table, = struct.unpack_from(e + ("Q" if wide else "I"), data, 32 if wide else 28)
    count, = struct.unpack_from(e + "H", data, 56 if wide else 44)
    out = []
    for i in range(count):
        if wide:
            kind, _, place, address, _, length, _, _ = struct.unpack_from(e + "IIQQQQQQ", data, table + i * 56)
        else:
            kind, place, address, _, length, _, _, _ = struct.unpack_from(e + "8I", data, table + i * 32)
        out.append((kind, place, length, address))
    return out


def _elf_loads(data: bytes, wide: bool, every: bool = False, only: bool = False) -> list:
    """(place in the file, length) of every loaded part; with every: the address too."""
    return [r[1:4] if every else r[1:3] for r in _elf_table(data, wide) if r[0] == 1]


class _Image:
    """The memory picture of the original program, addressed as in memory, with every access checked."""
    def __init__(self, data: bytes, start: int):
        self.b, self.start = bytearray(data), start

    def _at(self, address: int, n: int) -> int:
        i = address - self.start
        if i < 0 or n < 0 or i + n > len(self.b):
            raise NotUnpacked(f"an address ({address:#x}) points outside the unpacked program")
        return i

    def put(self, address: int, raw: bytes) -> None:
        i = self._at(address, len(raw))
        self.b[i:i + len(raw)] = raw

    def get(self, address: int, n: int) -> bytes:
        i = self._at(address, n)
        return bytes(self.b[i:i + n])


def _sections(raw: bytes, at: int, count: int) -> list:
    """(address, size in memory, size in file, place in file)"""
    out = []
    for i in range(count):
        vsize, vaddr, rsize, rptr = struct.unpack_from("<4I", raw, at + 40 * i + 8)
        out.append((vaddr, vsize, rsize, rptr))
    return out


def _cstr(raw: bytes, at: int) -> bytes:
    end = raw.index(b"\0", at) if 0 <= at < len(raw) else -1
    if end < 0:
        raise NotUnpacked("a name points outside the file")
    return raw[at:end]


def _pe(data: bytes, header: dict, deadline: float, res: dict) -> bytes:
    """UPX keeps at the end of the unpacked data: the original headers, the section table, and shortened notes for
    imports, relocations and resources. From them the original file is put together again."""
    bits = PE_FORMATS[header["format_number"]]
    start, packed = header["offset"] + 32, header["packed_size"]
    src = data[start:start + packed]
    if len(src) != packed:
        raise NotUnpacked("the packed data are longer than the file")
    _adler(zlib.adler32(src), header["packed_adler32"], "packed data", res)
    flat = decompress(header["method_number"], src, header["unpacked_size"], deadline=deadline)
    _adler(zlib.adler32(flat), header["unpacked_adler32"], "unpacked data", res)
    return _pe_rebuild(data, flat, bits, header["filter"], header["filter_cto"], res)


# the first instructions of UPX's starter code: where the packed data begin, and where the unpacked data go
_START32 = re.compile(rb"(?s)(?:\x80\x7c\x24\x08\x01\x0f\x85....)?\x60\xbe(....)\x8d\xbe....")
_START64 = re.compile(rb"(?s)(?:\x48\x89\x4c\x24\x08\x48\x89\x54\x24\x10\x4c\x89\x44\x24\x18\x80\xfa\x01\x0f\x85....)?\x53\x56\x57\x55\x48\x8d\x35(....)\x48\x8d\xbe....")


def _starter(data: bytes) -> tuple | None:
    """(bits, place of the packed data in the file, starter code) when the program begins the way UPX's starter code does."""
    if data[:2] != b"MZ" or len(data) < 256:
        return None
    pe_at, = struct.unpack_from("<I", data, 60)
    if data[pe_at:pe_at + 4] != b"PE\0\0" or pe_at + 0x108 > len(data):
        return None
    bits = {0x10B: 32, 0x20B: 64}.get(struct.unpack_from("<H", data, pe_at + 24)[0])
    if not bits:
        return None
    old = _Header(data, pe_at, bits)
    entry, = struct.unpack_from("<I", data, pe_at + 40)
    for vaddr, _vsize, rsize, rptr in _sections(data, pe_at + old.size, min(old.count, 96)):
        if vaddr <= entry < vaddr + rsize:
            at = rptr + entry - vaddr
            m = (_START32 if bits == 32 else _START64).match(data, at)
            if not m:
                return None
            number, = struct.unpack("<i", m[1])
            place = (number & 0xFFFFFFFF) - old.image_base if bits == 32 else entry + m.end(1) - at + number
            if vaddr <= place < entry:
                return bits, rptr + place - vaddr, data[at:at + 4096], at
    return None


def looks_packed(data: bytes) -> bool:
    """A file without a readable UPX label that is laid out as if UPX had made it: worth a try."""
    try:
        if data[:2] == b"MZ":
            return _starter(data) is not None
        if data[:4] != b"\x7fELF" or data[4:5] not in (b"\1", b"\2") or data[5:6] not in (b"\1", b"\2"):
            return False
        table = _elf_table(data, data[4] == 2)
        if not 2 <= len(table) <= 40 or len([r for r in table if r[0] in (0, 1)]) < 2:
            return False
        try:
            _first_block(data, ">" if data[5] == 2 else "<", time.monotonic() + 5)
        except NotUnpacked:
            return _old_library(data) and _old_code_block(data)
        return True
    except (NotUnpacked, struct.error, IndexError, ValueError, OverflowError):
        return False


def _pe_unlabelled(data: bytes, deadline: float, res: dict) -> bytes:
    """The label was wiped or changed. What the starter code needs, we can read there as well: the place of the packed data, and the call
    filter. The stream ends with a mark of its own; which of the packing methods it is, only one of them shows."""
    found = _starter(data)
    if not found:
        raise NotUnpacked("no UPX header was found, and the program does not begin like one that UPX packed")
    bits, start, code, entry = found
    flat, reason = None, ""
    for method in (2, 8, 5, LZMA):
        try:
            got, used = _open_end(method, data[start:entry], deadline)
            flat = _cut(got, bits, method == LZMA)
        except NotUnpacked as exc:
            reason = str(exc)
            continue
        break
    if flat is None:
        raise NotUnpacked(f"the packed data were found, but not read ({reason})")
    if bits == 64:
        cto = re.search(rb"(?s)\xb2(.)\x53\x57", code)
        flt = 0x49 if re.search(rb"(?s)\x3c\x80\x72.\x3c\x8f\x77", code) else 0x26
    else:
        cto, flt = re.search(rb"(?s)\x3c\x01\x77.\x80\x3f(.)\x75", code), 0x26
        if re.search(rb"(?s)\x3c\x80\x72.\x3c\x8f\x77", code):
            flt = 0x49
        cto = cto or re.search(rb"(?s)\x80\x3f(.)\x75", code)
    sums = [zlib.adler32(data[start:start + used]) if used else 0, zlib.adler32(flat)]
    near = data[max(0, start - 64):start]
    if struct.pack("<I", sums[1]) in near:
        res["checks"].append("checksum of the unpacked data fits")
        res["notes"].append("the UPX label was changed, but its checksum was still there")
    else:
        res["checks"].append("no checksum was left to compare; only the layout fits")
        res["notes"].append("the UPX label is missing: the places were read from UPX's starter code")
    return _pe_rebuild(data, flat, bits, flt if cto else 0, cto[1][0] if cto else 0, res)


def _open_end(method: int, src: bytes, deadline: float) -> tuple:
    """Unpacks without knowing the size: (bytes, length that was read; 0 when the method has no end mark)."""
    if method == LZMA:
        if len(src) < 7:
            raise NotUnpacked("the packed data end too early")
        pb, total, lp, lc = src[0] & 7, src[0] >> 3, src[1] >> 4, src[1] & 15
        if lc + lp != total or lc + lp > 4 or pb > 4:
            raise NotUnpacked("no packing method fits")
        d, out = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb, "dict_size": 1 << 26}]), bytearray()
        try:
            for i in range(2, len(src), 4096):                          # behind the end stand other bytes: what was read before them counts
                out += d.decompress(src[i:i + 4096], max_length=MAX_OUTPUT - len(out))
        except (lzma.LZMAError, ValueError, EOFError):
            pass
        return bytes(out), 0
    variant, width = NRV[method]
    used = []
    try:
        out = _nrv(variant, width, src, MAX_OUTPUT, "little", deadline, used)
    except IndexError:
        raise NotUnpacked("the packed data end too early") from None
    return bytes(out), used[0]


def _cut(flat: bytes, bits: int, search: bool) -> bytes:
    """The unpacked data end with the place of the original headers. With LZMA there is no end mark: the end is where that fits."""
    magic = b"PE\0\0"
    if not search:
        if len(flat) > 8 and flat[int.from_bytes(flat[-4:], "little"):][:4] == magic:
            return flat
        raise NotUnpacked("the unpacked data do not end the way UPX writes them")
    at = len(flat)
    while (at := flat.rfind(magic, 0, at)) >= 0:
        if flat[at + 24:at + 26] == (b"\x0b\x02" if bits == 64 else b"\x0b\x01"):
            end = flat.find(struct.pack("<I", at), at + 4)
            if end > 0:
                return flat[:end + 4]
    raise NotUnpacked("the headers of the original program were not found in the unpacked data")


def _pe_rebuild(data: bytes, flat: bytes, bits: int, flt: int, flt_cto: int, res: dict) -> bytes:
    # the packed program, as it stands in the file
    pe_at, = struct.unpack_from("<I", data, 60)
    old = _Header(data, pe_at, bits)
    packed_sections = _sections(data, pe_at + old.size, old.count)
    if len(packed_sections) < 3:
        raise NotUnpacked("the packed program does not have the three sections UPX makes")

    # the original headers
    at, = struct.unpack_from("<I", flat, len(flat) - 4)
    new = _Header(flat, at, bits)
    notes = at + new.size
    table = flat[notes:notes + 40 * new.count]
    sections = _sections(table, 0, new.count)
    notes += 40 * new.count
    if not sections:
        raise NotUnpacked("the original program has no sections")
    base = sections[0][0]
    if flt:
        code, length = new.code_base - base, new.code_size
        if code < 0 or code + length > len(flat):
            raise NotUnpacked("the code lies outside the unpacked data")
        flat = flat[:code] + unfilter(flt, flat[code:code + length], flt_cto, code) + flat[code + length:]
    image = _Image(flat, base)

    def last(address, n):
        """bytes of the packed file at an address of its last section (names, exports, icons)"""
        for vaddr, vsize, rsize, rptr in packed_sections:
            if rsize and vaddr <= address < vaddr + max(vsize, rsize):
                return data[rptr + address - vaddr:][:n]
        raise NotUnpacked("an address points outside the packed file")

    notes = _imports(flat, notes, image, new, old, last, bits)
    notes = _relocations(flat, notes, image, new, bits)
    _exports(image, new, old, last)
    _resources(flat, notes, image, new, old, last, packed_sections[-1][0])
    return _write_pe(data, pe_at, new, table, sections, image, packed_sections, res)


class _Header:
    """PE header: "PE", file header, optional header with 16 directories."""
    def __init__(self, raw: bytes, at: int, bits: int):
        self.size = 0x108 if bits == 64 else 0xF8
        self.raw = bytearray(raw[at:at + self.size])
        if at < 0 or len(self.raw) != self.size or self.raw[:4] != b"PE\0\0":
            raise NotUnpacked("the PE header was not found where it should be")
        if struct.unpack_from("<H", self.raw, 24)[0] != (0x20B if bits == 64 else 0x10B):
            raise NotUnpacked("the PE header is of another kind (32 or 64 bit)")
        self.dirs = 0x88 if bits == 64 else 0x78
        self.count, = struct.unpack_from("<H", self.raw, 6)
        self.flags, = struct.unpack_from("<H", self.raw, 22)
        self.code_size, = struct.unpack_from("<I", self.raw, 28)
        self.code_base, = struct.unpack_from("<I", self.raw, 44)
        self.image_base, = struct.unpack_from("<Q" if bits == 64 else "<I", self.raw, 48 if bits == 64 else 52)
        self.file_align, = struct.unpack_from("<I", self.raw, 60)

    def dir(self, n: int) -> tuple:
        return struct.unpack_from("<II", self.raw, self.dirs + 8 * n)

    def set_dir(self, n: int, address: int, size: int) -> None:
        struct.pack_into("<II", self.raw, self.dirs + 8 * n, address, size)


def _imports(flat, at, image, new, old, last, bits) -> int:
    address, size = new.dir(1)
    if not address or size <= 20:
        return at
    p, names = struct.unpack_from("<II", flat, at)
    at += 8
    low, length = old.dir(1)
    table = last(low, 1 << 24)
    wide, form = bits // 8, "<Q" if bits == 64 else "<I"
    libs = []                                                   # (library name, place of its address list, entries)
    while (name := struct.unpack_from("<I", flat, p)[0]):
        place, = struct.unpack_from("<I", flat, p + 4)
        p += 8
        entries = []
        while (mark := flat[p]):
            if mark == 1:
                text = _cstr(flat, p + 1)
                entries.append(text)
                p += len(text) + 2
            elif mark == 0xFF:
                entries.append(struct.unpack_from("<H", flat, p + 1)[0] | 1 << bits - 1)
                p += 3
            else:
                slot, = struct.unpack_from("<I", flat, p + 1)
                value, = struct.unpack_from(form, table, slot)
                entries.append(value)
                p += 5
        p += 1
        libs.append((_cstr(table, name), place, entries))
    dlls = names + image.start
    texts = first = dlls + (sum(len(n) + 1 for n, _, _ in libs) + 1 & ~1)
    for i, (name, place, entries) in enumerate(libs):
        row = address + 20 * i
        if names:
            image.put(dlls, name + b"\0")
            image.put(row + 12, struct.pack("<I", dlls))
            dlls += len(name) + 1
        else:
            image.put(struct.unpack("<I", image.get(row + 12, 4))[0], name + b"\0")
        image.put(row + 16, struct.pack("<I", place + image.start))
        slot = place + image.start
        for e in entries:
            if isinstance(e, int):
                image.put(slot, struct.pack(form, e))
            elif names:
                texts -= texts - first & 1
                image.put(texts + 2, e + b"\0")
                image.put(slot, struct.pack(form, texts))
                texts += 3 + len(e)
            else:
                image.put(struct.unpack(form, image.get(slot, wide))[0] + 2, e + b"\0")
            slot += wide
        image.put(slot, bytes(wide))
    return at


def _relocations(flat, at, image, new, bits) -> int:
    address, size = new.dir(5)
    if not address or not size or new.flags & 1:
        return at
    if size == 8:
        image.put(address, b"\0\0\0\0\x08\0\0\0")
        return at
    p, big = struct.unpack_from("<IB", flat, at)
    at += 5
    form, wide, kind = ("<Q", 8, 10) if bits == 64 else ("<I", 4, 3)
    where, spot = [], -4
    while (step := flat[p]):
        p += 1
        if step >= 0xF0:
            step = (step & 15) << 16 | flat[p] | flat[p + 1] << 8
            p += 2
            if not step:
                step, = struct.unpack_from("<I", flat, p)
                p += 4
        spot += step
        place = spot + image.start
        value = int.from_bytes(image.get(place, wide), "big") + new.image_base + image.start
        image.put(place, struct.pack(form, value & (1 << bits) - 1))
        where.append((place, kind))
    p += 1
    if big & 6:                                                 # 16-bit relocations: plain lists ending in 0
        for k in ((2, 1) if big & 6 == 6 else (2,) if big & 4 else (1,)):
            while (spot := struct.unpack_from("<I", flat, p)[0]):
                where.append((spot + image.start, k))
                p += 4
            p += 4
    raw, pages = bytearray(), {}
    for place, k in sorted(where):
        pages.setdefault(place & ~0xFFF, []).append(k << 12 | place & 0xFFF)
    for page, items in pages.items():
        items += [0] * (len(items) & 1)
        raw += struct.pack(f"<II{len(items)}H", page, 8 + 2 * len(items), *items)
    image.put(address, bytes(raw))
    new.set_dir(5, address, len(raw))
    return at


def _exports(image, new, old, last) -> None:
    address, size = new.dir(0)
    at, length = old.dir(0)
    if not size or address == at:
        return
    raw = last(at, 1 << 24)
    row = list(struct.unpack_from("<IIHHIIIIIII", raw, 0))
    name, _, count, names, funcs_at, names_at, ords_at = row[4:]
    if count > 65536 or names > 65536:
        raise NotUnpacked("the export table is damaged")

    def text(a):
        return _cstr(raw, a - at) + b"\0"
    funcs = struct.unpack_from(f"<{count}I", raw, funcs_at - at)
    f_at = address + 40
    n_at, o_at = f_at + 4 * count, f_at + 4 * count + 4 * names
    title = text(name)
    spot = o_at + 2 * names
    out_f, out_n, texts = [], [], title
    for n in struct.unpack_from(f"<{names}I", raw, names_at - at):
        out_n.append(spot + len(texts))
        texts += text(n)
    for f in funcs:
        if at <= f < at + length:                               # passed on to another library: a text, not an address
            out_f.append(spot + len(texts))
            texts += text(f)
        else:
            out_f.append(f)
    row[4], row[8], row[9], row[10] = spot, f_at, n_at, o_at
    image.put(address, struct.pack("<IIHHIIIIIII", *row) + struct.pack(f"<{count}I{names}I", *out_f, *out_n)
              + raw[ords_at - at:ords_at - at + 2 * names] + texts)


def _resources(flat, at, image, new, old, last, border) -> None:
    address, size = new.dir(2)
    old_at, old_size = old.dir(2)
    if not size or not old_size:
        return
    icons, = struct.unpack_from("<H", flat, at)
    count = 0

    def read(raw, place, level):
        nonlocal count
        count += 1
        if count > 20000 or level > 3:
            raise NotUnpacked("the resource table is damaged")
        if level == 3:
            return struct.unpack_from("<4I", raw, place)
        named, ids = struct.unpack_from("<HH", raw, place + 12)
        kids = []
        for i in range(named + ids):
            key, child = struct.unpack_from("<II", raw, place + 16 + 8 * i)
            label = None
            if key >> 31:
                n, = struct.unpack_from("<H", raw, key & 0x7FFFFFFF)
                label = raw[key & 0x7FFFFFFF:][:2 + 2 * n]
            if bool(child >> 31) != (level < 2):
                raise NotUnpacked("the resource table is not laid out as expected")
            kids.append((key if label is None else 0, label, read(raw, child & 0x7FFFFFFF, level + 1)))
        return raw[place:place + 16], kids

    def length(node, level):
        return (16, 0) if level == 3 else tuple(map(sum, zip(
            (16 + 8 * len(node[1]), sum(len(k[1] or b"") for k in node[1])), *(length(k[2], level + 1) for k in node[1]))))

    tree = read(last(old_at, 1 << 26), 0, 0)
    folders, labels = length(tree, 0)
    out, spot, text = bytearray(folders + labels + 3 & ~3), 0, folders

    def write(node, level, kind):
        nonlocal spot, text, icons
        here = spot
        if level == 3:
            place, n, page, zero = node
            if place > border:                                  # kept readable in the packed file (icon, version)
                body = last(place, n)
                home, = struct.unpack("<I", last(place - 4, 4))
                image.put(home, body)
                if kind == 14 and icons:
                    image.put(home + 4, struct.pack("<H", icons))
                    icons = 0
                place = home
            struct.pack_into("<4I", out, here, place, n, page, zero)
            spot += 16
            return
        out[here:here + 16] = node[0]
        spot += 16 + 8 * len(node[1])
        for i, (key, label, kid) in enumerate(node[1]):
            if label:
                out[text:text + len(label)] = label
                key, text = text | 1 << 31, text + len(label)
            struct.pack_into("<II", out, here + 16 + 8 * i, key, spot | (1 << 31 if level < 2 else 0))
            write(kid, level + 1, key if level == 0 else kind)

    write(tree, 0, 0)
    # UPX usually leaves the original table in the packed data: keep it when it says exactly the same.
    try:
        count = 0
        if read(image.get(address, size), 0, 0) == read(bytes(out), 0, 0):
            return
    except (NotUnpacked, struct.error, IndexError):
        pass
    image.put(address, bytes(out))


def _write_pe(data, pe_at, new, table, sections, image, packed_sections, res) -> bytes:
    for n in (6, 11, 12):                                       # debug, bound imports, import addresses: not kept by UPX
        new.set_dir(n, 0, 0)
    struct.pack_into("<I", new.raw, 88, 0)                      # checksum
    head = data[:pe_at] + bytes(new.raw) + table
    first = next((s[3] for s in sections if s[3]), len(head))
    if first < len(head):
        raise NotUnpacked("the original headers do not fit before the first section")
    out = bytearray(head + bytes(first - len(head)))
    align = max(new.file_align, 1)
    for vaddr, vsize, rsize, rptr in sections:
        if rptr:
            n = (rsize + align - 1) // align * align
            if n > MAX_OUTPUT or len(out) + n > 2 * MAX_OUTPUT:
                raise NotUnpacked("the original sections are larger than the limit")
            i = vaddr - image.start
            out += bytes(image.b[i:i + n]).ljust(n, b"\0")
    end = max((s[3] + s[2] for s in packed_sections), default=0)
    if end < len(data):
        out += data[end:]
        res["notes"].append(f"{len(data) - end} bytes after the packed program were copied as they are")
    return bytes(out)


# ---------------------------------------------------------------------------------------------- texts
NOT_CHECKED = [
    "did not run the file; the unpacked program was only read",
    "in a Windows program, the names of imported libraries, the export table and icons stand in the packed file without "
    "a checksum: if somebody changed them there, the unpacked copy shows the change",
    "a Windows program unpacked by any tool is not the original file byte for byte: UPX does not keep the header checksum, "
    "the debug entry and the fill bytes, and a signature of the original is lost",
    "UPX's own starting code in the packed file was not compared with the real one",
    "packing inside the unpacked program, and other packers",
]


def line(res: dict, inside: dict | None) -> str:
    """One paragraph for the command line."""
    if res["status"] != "unpacked":
        return f"UPX: not unpacked: {res['reason']}."
    lost = sum(b - a for a, b in res.get("not_restored", []))
    return (f"UPX: unpacked in memory ({res['size']} bytes, {'both UPX checksums fit' if len(res['checks']) > 1 else res['checks'][0]})"
            + (f"; {lost} bytes could not be restored (zeros)" if lost else "")
            + (f"; saved as work/{res['saved_as']}" if res.get("saved_as") else "")
            + f". Inside: {inside['summary']['headline']}\n"
              "The lines above describe the packed file; the unpacked program has its own finding.")


def no_label(res: dict) -> dict:
    """A program that begins the way UPX's starter code does, but without UPX's label."""
    return {"title": "UPX-packed program without a readable UPX label (possible)",
            "detail": "The program is laid out the way UPX packs programs, but the label that UPX writes into every packed file is missing or was changed. "
                      "Then UPX's own command to unpack refuses the file. Somebody may have done that on purpose, to make reading harder; some protection "
                      "tools do it too. Indicators, not proof.\n" + (f"Not unpacked: {res['reason']}." if res["status"] != "unpacked" else
                                                                    "It was unpacked all the same; see the finding about what is inside."),
            "severity": "medium", "confidence": "medium", "tags": ["packer", "upx", "upx-no-label"],
            "not_checked": ["who changed the label, and why", "whether the file was damaged by accident", "other packers"]}


def finding(res: dict, inside: dict) -> dict:
    parsed, caps, summ = inside["parsed"], inside["capabilities"]["capabilities"], inside["summary"]
    libs = [x for x in parsed.get("imports", []) if isinstance(x, dict) and "functions" in x]
    names = [(f.get("name") or f"number {f.get('ordinal')}") if isinstance(f, dict) else str(f)
             for x in libs for f in x["functions"]]
    order = ("info", "low", "medium", "high", "critical")
    lines = [f"Size {res['size']} bytes, SHA-256 {res['sha256']}.", "Checks: " + "; ".join(res["checks"]) + "."]
    lines += [f"Note: {n}." for n in res["notes"]]
    lines += ["", f"Inside: {summ['headline']}", "Abilities found by the rules inside:" if caps else
              "Abilities found by the rules inside: none matched."]
    lines += [f"  - {c['title']} [{c['severity']}] ({c['id']})" for c in caps]
    if names:
        lines += [f"Windows functions it asks for ({len(names)}): " + ", ".join(names[:40])
                  + (", ..." if len(names) > 40 else "")]
    lines += ["", f"Saved in the case as work/{res['saved_as']}." if res.get("saved_as") else
              "The unpacked copy was not saved; analyze again with --extract-unpacked to keep it.",
              "Packing is common, also in ordinary programs. Indicators, not proof."]
    return {"title": f"UPX-packed program unpacked in memory: {res['size']} bytes, "
                     f"{len(caps)} {'ability' if len(caps) == 1 else 'abilities'} found inside",
            "detail": "\n".join(lines), "confidence": "medium",
            "severity": max((c["severity"] for c in caps), key=order.index, default="info"),
            "tags": ["packer", "upx-unpacked"], "not_checked": ([] if len(res["checks"]) > 1 else ["whether every byte is right: no checksum was left in the file"])
            + (["the bytes that UPX itself wrote over (they are zeros in the unpacked copy)"] if res.get("not_restored") else []) + NOT_CHECKED + inside["capabilities"]["not_checked"]}
