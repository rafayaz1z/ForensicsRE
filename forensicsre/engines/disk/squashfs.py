"""Reads single files out of a squashfs 4 image (snap packages, live systems), read only, without mounting it (vx-05).

Analogy: a vacuum-packed suitcase with a table of contents: only the bag that holds the wanted shirt is opened.
Packed with gzip, xz, LZMA, LZO and LZ4 (own unpackers below) or, from Python 3.14 on, zstd. No extended attributes.
"""
from __future__ import annotations

import lzma
import struct
import zlib

KINDS = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}
MAX_FILE, MAX_LIST = 64 << 20, 200_000


class NotRead(ValueError):
    """Damaged, or a form that is not read."""


def lzo1x(data: bytes, limit: int) -> bytes:
    """LZO1X as the Linux kernel describes it (Documentation/staging/lzo.rst); written from that description."""
    out, at, state = bytearray(), 0, 0

    def more(base: int) -> int:
        nonlocal at
        while data[at] == 0:
            base += 255
            at += 1
        at += 1
        return base + data[at - 1]
    if data[0] > 17:
        count = data[0] - 17
        out += data[1:1 + count]
        at, state = 1 + count, count if count < 4 else 4
    while True:
        code = data[at]
        at += 1
        if code < 16:
            if state == 0:
                count = 3 + (code or more(15))
                if at + count > len(data):
                    raise NotRead("the packed data are cut short")
                out += data[at:at + count]
                at, state = at + count, 4
                continue
            back, count = (1 if state < 4 else 0x801) + (code >> 2) + (data[at] << 2), 2 if state < 4 else 3
            at, state = at + 1, code & 3
        elif code >= 64:
            back, count = 1 + (code >> 2 & 7) + (data[at] << 3), (code >> 5) + 1
            at, state = at + 1, code & 3
        else:
            wide = 31 if code >= 32 else 7
            count = 2 + (code & wide or more(wide))
            rest = data[at] | data[at + 1] << 8
            at, state = at + 2, rest & 3
            back = 1 + (rest >> 2)
            if code < 32:
                back = ((code & 8) << 11) + (rest >> 2)
                if not back:
                    return bytes(out)
                back += 0x4000
        if back > len(out) or len(out) + count > limit:
            raise NotRead("the packed data point outside")
        start = len(out) - back
        if back >= count:
            out += out[start:start + count]
        else:
            out += (bytes(out[start:]) * (count // back + 1))[:count]
        out += data[at:at + state]
        at += state


def lz4(data: bytes, limit: int) -> bytes:
    """One block of LZ4 (lz4_Block_format.md): letters as they are, then a copy of earlier output, and so on (reva-final-11)."""
    out, p, end = bytearray(), 0, len(data)
    while p < end:
        token, p = data[p], p + 1
        n = token >> 4
        while n >= 15:
            n, p = n + data[p], p + 1
            if data[p - 1] != 255:
                break
        if p + n > end or len(out) + n > limit:
            raise NotRead("damaged: a piece reaches past the end")
        out += data[p:p + n]
        p += n
        if p == end:
            return bytes(out)
        back, p = int.from_bytes(data[p:p + 2], "little"), p + 2
        n = token & 15
        while n >= 15:
            n, p = n + data[p], p + 1
            if data[p - 1] != 255:
                break
        n += 4
        if not 0 < back <= len(out) or len(out) + n > limit:
            raise NotRead("damaged: a copy from outside the block")
        start = len(out) - back
        out += (out[start:] * (n // back + 1))[:n] if back < n else out[start:start + n]
    raise NotRead("damaged: the block ends too early")


def _zstd(data: bytes, limit: int) -> bytes:
    try:
        from compression import zstd
    except ImportError:
        raise NotRead("packed with zstd, which needs Python 3.14 or newer") from None
    try:
        return zstd.ZstdDecompressor().decompress(data, limit)
    except zstd.ZstdError as exc:
        raise NotRead(f"damaged: {exc}") from None


class Image:
    """handle: any file opened for reading in binary."""

    def __init__(self, handle):
        self.handle, head = handle, self._at(handle, 0, 96)
        if head[:4] != b"hsqs" or len(head) < 96:
            raise NotRead("not a squashfs image")
        (self.block, _parts, kind, _log, _flags, _ids, major, _minor, self.root, self.used, _idt, _xattr, self.inodes, self.folders, self.ends, _export) = struct.unpack_from("<IIHHHHHHQQQQQQQQ", head, 12)
        if major != 4 or not 4096 <= self.block <= 1 << 20:
            raise NotRead("only squashfs 4 is read")
        self.kind, self.seen = KINDS.get(kind, str(kind)), {}
        if self.kind not in ("gzip", "xz", "lzo", "zstd", "lz4", "lzma"):
            raise NotRead(f"packed with {self.kind}, which is not read")

    @staticmethod
    def _at(handle, place: int, size: int) -> bytes:
        handle.seek(place)
        return handle.read(size)

    def _open(self, data: bytes, limit: int) -> bytes:
        try:
            if self.kind == "gzip":
                return zlib.decompressobj().decompress(data, limit)
            if self.kind == "xz":
                return lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=1 << 28).decompress(data, limit)
            if self.kind == "lzma":
                # the head names the size and the data has an end mark too, which xz's library refuses: read as "size unknown", cut to the size
                size = min(int.from_bytes(data[5:13], "little"), limit)
                return lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=1 << 28).decompress(data[:5] + b"\xff" * 8 + data[13:], size)
            if self.kind == "lz4":
                return lz4(data, limit)
            return lzo1x(data, limit) if self.kind == "lzo" else _zstd(data, limit)
        except (zlib.error, lzma.LZMAError, IndexError) as exc:
            raise NotRead(f"damaged: {exc}") from None

    def _meta(self, place: int) -> tuple:
        """(content of one block of the tables, place of the next one)"""
        if place not in self.seen:
            if not 96 <= place < self.used:
                raise NotRead("a table lies outside the image")
            size = int.from_bytes(self._at(self.handle, place, 2), "little")
            raw = self._at(self.handle, place + 2, size & 0x7FFF)
            if len(self.seen) > 2000:
                self.seen.clear()
            self.seen[place] = (raw if size & 0x8000 else self._open(raw, 8192), place + 2 + (size & 0x7FFF))
        return self.seen[place]

    def _table(self, place: int, offset: int, size: int) -> bytes:
        got = b""
        while len(got) < offset + size:
            part, place = self._meta(place)
            if not part:
                raise NotRead("an empty table block")
            got += part
        return got[offset:offset + size]

    def _inode(self, ref: int) -> dict:
        place, offset = self.inodes + (ref >> 16), ref & 0xFFFF
        kind = struct.unpack("<H", self._table(place, offset, 2))[0]
        if kind == 1:
            start, _, size, inside, _ = struct.unpack("<IIHHI", self._table(place, offset + 16, 16))
            return {"kind": "folder", "start": start, "inside": inside, "size": size}
        if kind == 8:
            _, size, start, _, _, inside, _ = struct.unpack("<IIIIHHI", self._table(place, offset + 16, 24))
            return {"kind": "folder", "start": start, "inside": inside, "size": size}
        if kind in (2, 9):
            if kind == 2:
                start, piece, inside, size = struct.unpack("<IIII", self._table(place, offset + 16, 16))
                behind = offset + 32
            else:
                start, size, _, _, piece, inside, _ = struct.unpack("<QQQIIII", self._table(place, offset + 16, 40))
                behind = offset + 56
            if size > MAX_FILE:
                raise NotRead(f"the file is larger than {MAX_FILE >> 20} MiB")
            count = size // self.block + (1 if size % self.block and piece == 0xFFFFFFFF else 0)
            return {"kind": "file", "start": start, "size": size, "piece": piece, "inside": inside, "blocks": struct.unpack(f"<{count}I", self._table(place, behind, 4 * count))}
        if kind in (3, 10):
            size = struct.unpack("<I", self._table(place, offset + 20, 4))[0]
            return {"kind": "link", "to": self._table(place, offset + 24, min(size, 4096)).decode("utf-8", "replace")}
        return {"kind": "other"}

    def names(self, folder: dict) -> dict:
        """{name: reference}"""
        if folder["size"] <= 3:
            return {}
        data, at, out = self._table(self.folders + folder["start"], folder["inside"], folder["size"] - 3), 0, {}
        while at + 12 <= len(data):
            count, start, _ = struct.unpack_from("<III", data, at)
            at += 12
            for _ in range(min(count + 1, 256)):
                if at + 8 > len(data) or len(out) > MAX_LIST:
                    raise NotRead("a folder is damaged")
                inside, _, _, length = struct.unpack_from("<HhHH", data, at)
                out[data[at + 8:at + 9 + length].decode("utf-8", "replace")] = start << 16 | inside
                at += 9 + length
        return out

    def find(self, path: str, hops: int = 0) -> dict | None:
        """The entry of a path; links inside the image are followed, at most 10."""
        parts, node, done = [p for p in path.split("/") if p and p != "."], self._inode(self.root), []
        for i, part in enumerate(parts):
            ref = self.names(node).get(part) if node["kind"] == "folder" else None
            if ref is None:
                return None
            node = self._inode(ref)
            if node["kind"] == "link":
                base = [] if node["to"].startswith("/") else list(done)
                for step in node["to"].split("/"):
                    base = base[:-1] if step == ".." else base + [step] if step not in ("", ".") else base
                return self.find("/".join(base + parts[i + 1:]), hops + 1) if hops < 10 else None
            done.append(part)
        return node

    def read(self, path: str) -> bytes | None:
        node = self.find(path)
        if not node or node["kind"] != "file":
            return None
        out, place = bytearray(), node["start"]
        for size in node["blocks"]:
            if size == 0:
                out += bytes(min(self.block, node["size"] - len(out)))    # a hole
                continue
            raw = self._at(self.handle, place, size & 0xFFFFFF)
            place += size & 0xFFFFFF
            out += raw if size & 1 << 24 else self._open(raw, self.block)
        if node["piece"] != 0xFFFFFFFF and len(out) < node["size"]:
            table = struct.unpack("<Q", self._at(self.handle, self.ends + node["piece"] // 512 * 8, 8))[0]
            start, size, _ = struct.unpack("<QII", self._table(table, node["piece"] % 512 * 16, 16))
            raw = self._at(self.handle, start, size & 0xFFFFFF)
            block = raw if size & 1 << 24 else self._open(raw, self.block)
            out += block[node["inside"]:node["inside"] + node["size"] - len(out)]
        if len(out) != node["size"]:
            raise NotRead("the file is cut short")
        return bytes(out)
