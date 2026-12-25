"""Hand-built FAT12 / FAT16 / FAT32 images for the Stage 4b tests, written from scratch (no outside tool).

    b = FatImage("16")
    b.add_dir("/DOCS")
    b.add_file("/DOCS/a long name.txt", b"hello", times={"created": (2020, 1, 2, 3, 4, 6)})
    b.add_file("/frag.bin", data, fragmented=True)
    b.delete("/DOCS/a long name.txt")             # entry 0xE5, clusters freed, data kept
    b.loop("/frag.bin"); b.crosslink("/a", "/b"); b.fat2_differs(); b.bad_lfn_checksum("/x")
    img = b.build()

Sizes: FAT12 4096 sectors (2 MiB), FAT16 8400 sectors (4.1 MiB), FAT32 70000 sectors (34 MiB); 512-byte sectors,
1 sector per cluster unless given. Times are (year, month, day, hour, minute, second) or {"date": int, "time": int}
raw values (to write impossible values).
"""
from __future__ import annotations

import struct

SS = 512
DEFAULT_SECTORS = {"12": 4096, "16": 8400, "32": 70000}


def lfn_checksum(short11: bytes) -> int:
    s = 0
    for c in short11:
        s = (((s & 1) << 7) + (s >> 1) + c) & 0xFF
    return s


def enc_date(t):
    if isinstance(t, dict):
        return t.get("date", 0), t.get("time", 0)
    y, mo, d, h, mi, s = t
    return ((y - 1980) << 9) | (mo << 5) | d, (h << 11) | (mi << 5) | (s // 2)


class Node:
    def __init__(self, name, is_dir, data=b"", times=None, fragmented=False, attr=None):
        self.name, self.is_dir, self.data = name, is_dir, data
        self.times = times or {}
        self.fragmented = fragmented
        self.attr = attr
        self.children = []
        self.deleted = False
        self.clusters = []
        self.short = None
        self.bad_checksum = False


class FatImage:
    def __init__(self, fat="12", total_sectors=None, spc=1, label="TESTVOL", serial=0x1234ABCD, root_entries=512,
                 fats=2, oem=b"MSWIN4.1"):
        self.fat_type, self.spc, self.label, self.serial, self.fats, self.oem = fat, spc, label, serial, fats, oem
        self.total = total_sectors or DEFAULT_SECTORS[fat]
        self.root_entries = 0 if fat == "32" else root_entries
        self.reserved = 32 if fat == "32" else 1
        self.root = Node("", True)
        self.damage = []
        self.bpb_over = {}
        self.extra_root_entries = []

    # tree ------------------------------------------------------------------------------------------------------
    def _find(self, path):
        node = self.root
        for part in [p for p in path.split("/") if p]:
            node = next(c for c in node.children if c.name == part and not c.deleted)
        return node

    def _parent(self, path):
        parts = [p for p in path.split("/") if p]
        return self._find("/" + "/".join(parts[:-1])), parts[-1]

    def add_dir(self, path, times=None):
        parent, name = self._parent(path)
        parent.children.append(Node(name, True, times=times))

    def add_file(self, path, data, times=None, fragmented=False, attr=None):
        parent, name = self._parent(path)
        parent.children.append(Node(name, False, data, times, fragmented, attr))

    def delete(self, path):
        self._find(path).deleted = True

    def loop(self, path):
        self.damage.append(("loop", path))

    def crosslink(self, a, b):
        self.damage.append(("crosslink", a, b))

    def fat2_differs(self, cluster=None):
        self.damage.append(("fat2", cluster))

    def bad_lfn_checksum(self, path):
        self._find(path).bad_checksum = True

    def bpb(self, **over):
        self.bpb_over.update(over)

    # layout ----------------------------------------------------------------------------------------------------
    def _fat_size(self):
        bits = {"12": 12, "16": 16, "32": 32}[self.fat_type]
        root_sectors = (self.root_entries * 32 + SS - 1) // SS
        fs = 1
        while True:
            data = self.total - self.reserved - self.fats * fs - root_sectors
            clusters = data // self.spc
            need = ((clusters + 2) * bits + 7) // 8
            if (need + SS - 1) // SS <= fs:
                return fs, clusters, root_sectors
            fs += 1

    def _short_names(self, node):
        used = set()
        for c in node.children:
            base, _, ext = c.name.rpartition(".") if "." in c.name else (c.name, "", "")
            ok = (c.name.upper() == c.name and 0 < len(base) <= 8 and len(ext) <= 3 and c.name.count(".") <= 1
                  and all(ch.isascii() and (ch.isalnum() or ch in "_-") for ch in base + ext))
            if ok:
                s = base.ljust(8).encode() + ext.ljust(3).encode()
                c.lfn = False
            else:
                clean = "".join(ch for ch in base.upper() if ch.isascii() and ch.isalnum())[:6] or "FILE"
                cext = "".join(ch for ch in ext.upper() if ch.isascii() and ch.isalnum())[:3]
                n = 1
                while True:
                    s = f"{clean}~{n}".ljust(8).encode() + cext.ljust(3).encode()
                    if s not in used:
                        break
                    n += 1
                c.lfn = True
            used.add(s)
            c.short = s

    def _entries(self, node, parent_cluster):
        """The 32-byte entries of a directory (with . and .. for subdirectories)."""
        out = []
        if node is not self.root:
            out.append(self._short_entry(b".          ", 0x10, node.clusters[0] if node.clusters else 0, 0, {}))
            out.append(self._short_entry(b"..         ", 0x10, parent_cluster, 0, {}))
        elif self.label and self.fat_type != "x":
            out.append(self._short_entry(self.label.upper().ljust(11)[:11].encode(), 0x08, 0, 0, {}))
        out += self.extra_root_entries if node is self.root else []
        self._short_names(node)
        for c in node.children:
            first = c.clusters[0] if c.clusters else 0
            short = self._short_entry(c.short, c.attr if c.attr is not None else (0x10 if c.is_dir else 0x20), first,
                                      0 if c.is_dir else len(c.data), c.times)
            lfns = self._lfn_entries(c.name, c.short, c.bad_checksum) if c.lfn else []
            if c.deleted:
                lfns = [b"\xe5" + e[1:] for e in lfns]
                short = b"\xe5" + short[1:]
            out += lfns + [short]
        return out

    def _short_entry(self, name11, attr, first, size, times):
        e = bytearray(32)
        e[0:11] = name11
        e[11] = attr
        cd, ct = enc_date(times["created"]) if "created" in times else (0, 0)
        md, mt = enc_date(times["modified"]) if "modified" in times else enc_date((2021, 6, 1, 12, 0, 0))
        ad, _ = enc_date(times["accessed"]) if "accessed" in times else (0, 0)
        struct.pack_into("<BHHHHHHHI", e, 13, 0, ct, cd, ad, (first >> 16) & 0xFFFF, mt, md, first & 0xFFFF, size)
        return bytes(e)

    def _lfn_entries(self, name, short11, bad):
        units = name.encode("utf-16-le")
        chars = [units[i:i + 2] for i in range(0, len(units), 2)]
        if len(chars) % 13:
            chars.append(b"\x00\x00")
        while len(chars) % 13:
            chars.append(b"\xff\xff")
        chk = lfn_checksum(short11) ^ (0x5A if bad else 0)
        parts = []
        n = len(chars) // 13
        for i in range(n):
            seq = i + 1
            c = chars[i * 13:(i + 1) * 13]
            e = bytearray(32)
            e[0] = seq | (0x40 if seq == n else 0)
            e[1:11] = b"".join(c[0:5])
            e[11], e[12], e[13] = 0x0F, 0, chk
            e[14:26] = b"".join(c[5:11])
            e[28:32] = b"".join(c[11:13])
            parts.append(bytes(e))
        return list(reversed(parts))

    def _all(self, node=None):
        node = node or self.root
        for c in node.children:
            yield c
            if c.is_dir:
                yield from self._all(c)

    def build(self) -> bytes:
        fs, clusters, root_sectors = self._fat_size()
        self.clusters = clusters
        cs = SS * self.spc
        first_data = self.reserved + self.fats * fs + root_sectors
        img = bytearray(self.total * SS)
        fat = {}
        free = iter(range(2 if self.fat_type != "32" else 3, clusters + 2))
        eoc = {"12": 0xFFF, "16": 0xFFFF, "32": 0x0FFFFFFF}[self.fat_type]

        def alloc(n, fragmented):
            got = []
            while len(got) < n:
                c = next(free)
                got.append(c)
                if fragmented:
                    next(free)                   # leave a gap
            return got

        # directories first need their sizes: count entries (two passes are not needed: 1 cluster per 16 entries)
        def entries_count(node):
            n = 2 if node is not self.root else 1 + len(self.extra_root_entries)
            for c in node.children:
                n += 1 + ((len(c.name.encode("utf-16-le")) // 2 + 12) // 13 + 1)
            return n

        if self.fat_type == "32":
            self.root.clusters = [2] + alloc(max(0, (entries_count(self.root) * 32 + cs - 1) // cs - 1), False)
        for node in self._all():
            if node.is_dir:
                node.clusters = alloc(max(1, (entries_count(node) * 32 + cs - 1) // cs), False)
            elif node.data:
                node.clusters = alloc((len(node.data) + cs - 1) // cs, node.fragmented)
        for node in [self.root] + list(self._all()):
            if node.clusters and not node.deleted:
                for a, b in zip(node.clusters, node.clusters[1:]):
                    fat[a] = b
                fat[node.clusters[-1]] = eoc
        for kind, *args in self.damage:
            if kind == "loop":
                n = self._find(args[0])
                fat[n.clusters[-1]] = n.clusters[0]
            elif kind == "crosslink":
                a, b = self._find(args[0]), self._find(args[1])
                fat[a.clusters[-1]] = b.clusters[0]

        def write_dir(node, parent_cluster):
            raw = b"".join(self._entries(node, parent_cluster))
            if node is self.root and self.fat_type != "32":
                assert len(raw) <= self.root_entries * 32, "root directory too small"
                off = (self.reserved + self.fats * fs) * SS
                img[off:off + len(raw)] = raw
            else:
                for i, c in enumerate(node.clusters):
                    chunk = raw[i * cs:(i + 1) * cs]
                    off = (first_data + (c - 2) * self.spc) * SS
                    img[off:off + len(chunk)] = chunk
            for c in node.children:
                if c.is_dir:
                    write_dir(c, 0 if node is self.root else node.clusters[0])     # '..' of a root child is 0

        write_dir(self.root, 0)
        for node in self._all():
            if not node.is_dir and node.data:
                for i, c in enumerate(node.clusters):
                    chunk = node.data[i * cs:(i + 1) * cs]
                    off = (first_data + (c - 2) * self.spc) * SS
                    img[off:off + len(chunk)] = chunk

        table = bytearray(fs * SS)
        media = 0xF8
        reserved = {"12": [0xF00 | media, 0xFFF], "16": [0xFF00 | media, 0xFFFF],
                    "32": [0x0FFFFF00 | media, 0x0FFFFFFF]}[self.fat_type]
        allv = {0: reserved[0], 1: reserved[1], **fat}
        for n, v in allv.items():
            if self.fat_type == "12":
                o = n + n // 2
                cur = struct.unpack_from("<H", table, o)[0]
                cur = (cur & 0x000F) | (v << 4) if n & 1 else (cur & 0xF000) | v
                struct.pack_into("<H", table, o, cur & 0xFFFF)
            elif self.fat_type == "16":
                struct.pack_into("<H", table, 2 * n, v)
            else:
                struct.pack_into("<I", table, 4 * n, v)
        for i in range(self.fats):
            off = (self.reserved + i * fs) * SS
            img[off:off + len(table)] = table
        for kind, *args in self.damage:
            if kind == "fat2" and self.fats > 1:
                c = args[0] if args[0] is not None else 100
                w = {"12": 1, "16": 2, "32": 4}[self.fat_type]
                off = (self.reserved + fs) * SS + (c * 3 // 2 if w == 1 else c * w)
                img[off] ^= 0x5A

        b = bytearray(SS)
        b[0:3] = b"\xeb\x58\x90" if self.fat_type == "32" else b"\xeb\x3c\x90"
        b[3:11] = self.oem
        struct.pack_into("<HBHBHHBHHHII", b, 11, SS, self.spc, self.reserved, self.fats, self.root_entries,
                         self.total if self.total < 65536 and self.fat_type != "32" else 0, media,
                         0 if self.fat_type == "32" else fs, 63, 255, 0,
                         self.total if self.total >= 65536 or self.fat_type == "32" else 0)
        if self.fat_type == "32":
            struct.pack_into("<IHHIHH", b, 36, fs, 0, 0, 2, 1, 6)
            o = 64
        else:
            o = 36
        b[o] = 0x80
        b[o + 2] = 0x29
        struct.pack_into("<I", b, o + 3, self.serial)
        b[o + 7:o + 18] = (self.label or "NO NAME").upper().ljust(11)[:11].encode()
        b[o + 18:o + 26] = {"12": b"FAT12   ", "16": b"FAT16   ", "32": b"FAT32   "}[self.fat_type]
        b[510:512] = b"\x55\xaa"
        for field, (off, fmt) in {"bytes_per_sector": (11, "<H"), "sectors_per_cluster": (13, "<B"),
                                  "reserved_sectors": (14, "<H"), "fats": (16, "<B"), "root_entries": (17, "<H"),
                                  "total_sectors_16": (19, "<H"), "total_sectors_32": (32, "<I"),
                                  "fat_size_16": (22, "<H"), "fat_size_32": (36, "<I")}.items():
            if field in self.bpb_over:
                struct.pack_into(fmt, b, off, self.bpb_over[field])
        if "jump" in self.bpb_over:
            b[0:3] = self.bpb_over["jump"]
        img[0:SS] = b
        if self.fat_type == "32":
            fsinfo = bytearray(SS)
            fsinfo[0:4] = b"RRaA"
            fsinfo[484:488] = b"rrAa"
            struct.pack_into("<II", fsinfo, 488, 0xFFFFFFFF, 0xFFFFFFFF)
            fsinfo[510:512] = b"\x55\xaa"
            img[SS:2 * SS] = fsinfo
            img[6 * SS:7 * SS] = b
            img[7 * SS:8 * SS] = fsinfo
        return bytes(img)


def sample(fat="16", **kw) -> FatImage:
    """A small tree used by several tests: dirs, LFN, a fragmented file, a deleted file with a long name."""
    b = FatImage(fat, **kw)
    b.add_dir("/DOCS", times={"created": (2020, 1, 1, 10, 0, 0), "modified": (2020, 1, 1, 10, 0, 0)})
    b.add_file("/README.TXT", b"read me\n", times={"created": (2021, 3, 4, 5, 6, 8), "modified": (2021, 3, 4, 5, 6, 8)})
    b.add_file("/DOCS/Quarterly report final.docx", b"Q" * 3000,
               times={"created": (2022, 2, 2, 2, 2, 2), "modified": (2022, 2, 3, 2, 2, 2)})
    b.add_file("/DOCS/frag.bin", bytes(range(256)) * 12, fragmented=True)
    b.add_file("/DOCS/secret plan.txt", b"S" * 1500,
               times={"created": (2023, 5, 5, 5, 5, 4), "modified": (2023, 5, 6, 5, 5, 4)})
    b.delete("/DOCS/secret plan.txt")
    return b
