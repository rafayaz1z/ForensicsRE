"""Hand-built ext2/ext3/ext4 images for the ext4 tests (session 2026-12-14b), written from scratch (no outside tool).

Ext(bs=1024, ...) builds one volume:
    b = Ext(bs=4096, bit64=True, csum=True)
    b.mkdir("/docs"); b.file("/docs/a.txt", b"hello"); b.symlink("/l", "docs/a.txt"); b.hardlink("/h", "/docs/a.txt")
    b.delete("/docs/a.txt")                                     # leaves a leftover entry in slack space
    img = b.build()
Options: 64-bit descriptors, metadata_csum (CRC32C on the superblock, descriptors and inodes), uninit_bg (CRC16),
extents or ext2/ext3 block maps, inline data, htree folders, fragmented files, an extent index level, holes and
unwritten extents. The checksum code here is written separately from the product's (bit by bit, not table driven).
"""
from __future__ import annotations

import struct

T0 = 1_700_000_000           # 2023-11-14 22:13:20 UTC


def crc32c_bits(crc: int, data: bytes) -> int:
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 & -(crc & 1))
    return crc & 0xFFFFFFFF


def crc16_bits(crc: int, data: bytes) -> int:
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0xA001 & -(crc & 1))
    return crc & 0xFFFF


S_DIR, S_REG, S_LNK = 0x4000, 0x8000, 0xA000
FT = {S_REG: 1, S_DIR: 2, S_LNK: 7}


class Ext:
    def __init__(self, bs=1024, blocks=256, groups=1, ipg=64, isz=256, bit64=False, csum=False, extents=True,
                 journal=True, inline=False, filetype=True, gdt_csum=False, label=b"testvol", times=T0):
        self.bs, self.blocks, self.ngroups, self.ipg, self.isz = bs, blocks, groups, ipg, isz
        self.bit64, self.csum, self.extents, self.journal = bit64, csum, extents, journal
        self.inline_feature, self.filetype, self.gdt_csum, self.label = inline, filetype, gdt_csum, label
        self.t = times
        self.fdb = 1 if bs == 1024 else 0
        self.bpg = (blocks - self.fdb + groups - 1) // groups
        self.ds = 64 if bit64 else 32
        self.uuid = bytes(range(0x10, 0x20))
        self.inodes = {}
        self.dirs = {}               # inode -> list of [name bytes, inode, type, deleted]
        self.paths = {"/": 2}
        self.next_ino = 12
        self.htree = set()
        self._inode(2, S_DIR | 0o755, links=2)
        self.dirs[2] = [[b".", 2, 2, False], [b"..", 2, 2, False]]
        self.mkdir("/lost+found", ino=11)

    # --- building blocks
    def _inode(self, n, mode, links=1, **kw):
        rec = {"mode": mode, "links": links, "data": b"", "size": 0, "flags": 0, "gen": 1000 + n,
               "times": (self.t, self.t + 1, self.t + 2, self.t - 100), "dtime": 0, "opts": {}}
        rec.update(kw)
        self.inodes[n] = rec
        return rec

    def _parent(self, path):
        head, _, name = path.rstrip("/").rpartition("/")
        return self.paths[head or "/"], (name.encode("utf-8") if isinstance(name, str) else name)

    def _new(self, ino=None):
        if ino is None:
            ino, self.next_ino = self.next_ino, self.next_ino + 1
        return ino

    def _link(self, path, ino, mode, name=None):
        parent, nm = self._parent(path)
        self.dirs[parent].append([name if name is not None else nm, ino, FT[mode & 0xF000], False])
        self.paths[path] = ino

    def mkdir(self, path, ino=None, htree=False):
        ino = self._new(ino)
        parent, _ = self._parent(path)
        self._inode(ino, S_DIR | 0o755, links=2)
        self.dirs[ino] = [[b".", ino, 2, False], [b"..", parent, 2, False]]
        self.inodes[parent]["links"] += 1
        self._link(path, ino, S_DIR)
        if htree:
            self.htree.add(ino)
        return ino

    def file(self, path, data=b"", name=None, size=None, holes=None, unwritten=(), frag=False, index=False,
             inline=None, mode=0o644, times=None):
        """holes: {logical block: bytes} for a sparse file of `size` bytes (data is then ignored)."""
        ino = self._new()
        self._inode(ino, S_REG | mode, data=data, size=len(data) if size is None else size,
                    opts={"holes": holes, "unwritten": set(unwritten), "frag": frag, "index": index,
                          "inline": inline})
        if times:
            self.inodes[ino]["times"] = times
        self._link(path, ino, S_REG, name)
        return ino

    def symlink(self, path, target):
        t = target.encode("utf-8") if isinstance(target, str) else target
        ino = self._new()
        self._inode(ino, S_LNK | 0o777, data=t, size=len(t), opts={"fast": len(t) < 60})
        self._link(path, ino, S_LNK)
        return ino

    def hardlink(self, path, existing):
        ino = self.paths[existing]
        self.inodes[ino]["links"] += 1
        self._link(path, ino, self.inodes[ino]["mode"])
        return ino

    def delete(self, path):
        """Remove a name the way ext4 does: the entry stays in the folder block as slack; the inode gets links 0, a
        deletion time, size 0 and an emptied block map."""
        parent, nm = self._parent(path)
        ino = self.paths.pop(path)
        live = [e for e in self.dirs[parent] if e[1] == ino and not e[3] and e[0] not in (b".", b"..")]
        target = next((e for e in live if e[0] == nm), live[0])
        target[3] = True
        rec = self.inodes[ino]
        rec["links"] = 0
        rec["dtime"] = self.t + 50
        rec["data"], rec["size"], rec["opts"] = b"", 0, {}

    # --- layout
    def _alloc(self, n=1):
        start = self.next_block
        self.next_block += n
        if self.next_block > self.blocks:
            raise ValueError("image too small")
        return start

    def _put(self, blk, data):
        self.img[blk * self.bs:blk * self.bs + len(data)] = data

    def _dir_bytes(self, ino):
        bs = self.bs
        tail = 12 if self.csum else 0
        entries = self.dirs[ino]
        blocks, cur = [], []

        def flush():
            blocks.append(cur[:])
            cur.clear()

        used = 0
        for e in entries:
            ln = (8 + len(e[0]) + 3) & ~3
            if used + ln > bs - tail:
                flush()
                used = 0
            cur.append(e)
            used += ln
        flush()
        out = []
        for blk in blocks:
            b = bytearray(bs)
            offs, o = [], 0
            for e in blk:
                offs.append(o)
                o += (8 + len(e[0]) + 3) & ~3
            live_idx = None
            for k, e in enumerate(blk):
                o = offs[k]
                end = offs[k + 1] if k + 1 < len(blk) else bs - tail
                nm = e[0]
                ftb = bytes([len(nm) & 0xFF, e[2]]) if self.filetype else struct.pack("<H", len(nm))
                b[o:o + 8] = struct.pack("<IH", e[1], end - o) + ftb
                b[o + 8:o + 8 + len(nm)] = nm
                if e[3]:
                    if live_idx is None:
                        b[o:o + 4] = b"\0\0\0\0"      # first entry in the block: inode set to 0
                        live_idx = k
                    else:
                        po = offs[live_idx]
                        struct.pack_into("<H", b, po + 4, end - po)
                else:
                    live_idx = k
            if tail:
                b[bs - 12:] = struct.pack("<IHBB", 0, 12, 0, 0xDE) + b"\0\0\0\0"
            out.append(bytes(b))
        if ino in self.htree:
            root = bytearray(bs)
            root[0:12] = struct.pack("<IHBB", ino, 12, 1, 2) + b".\0\0\0"
            parent = self.dirs[ino][1][1]
            root[12:24] = struct.pack("<IHBB", parent, bs - 12, 2, 2) + b"..\0\0"
            root[24:32] = struct.pack("<IBBBB", 0, 1, 8, 0, 0)
            limit = (bs - 32 - tail) // 8
            root[32:40] = struct.pack("<HHI", limit, len(out), 1)
            for k in range(1, len(out)):
                root[32 + 8 * k:40 + 8 * k] = struct.pack("<II", 0x10000000 * k, k + 1)
            out = [bytes(root)] + out
        return b"".join(out)

    def _map(self, rec, nblocks, chunks):
        """Allocate data blocks and build i_block. chunks: {logical block: bytes} (missing = hole)."""
        opts = rec["opts"]
        phys = {}
        for lb in sorted(chunks):
            if opts.get("frag") and phys:
                self._alloc()                                     # a gap block between pieces
            phys[lb] = self._alloc()
            self._put(phys[lb], chunks[lb])
        if self.extents:
            ext = []
            for lb in sorted(phys):
                un = lb in opts.get("unwritten", ())
                if ext and ext[-1][0] + ext[-1][2] == lb and ext[-1][1] + ext[-1][2] == phys[lb] and \
                        ext[-1][3] == un and ext[-1][2] < 32768:
                    ext[-1][2] += 1
                else:
                    ext.append([lb, phys[lb], 1, un])
            rec["flags"] |= 0x80000
            leaf = b"".join(struct.pack("<IHHI", lb, n + (32768 if un else 0), p >> 32, p & 0xFFFFFFFF)
                            for lb, p, n, un in ext)
            if opts.get("index") or len(ext) > 4:
                blk = self._alloc()
                cap = (self.bs - 12) // 12
                node = struct.pack("<HHHHI", 0xF30A, len(ext), cap, 0, 0) + leaf
                self._put(blk, node)
                rec["leaf_block"] = blk
                root = struct.pack("<HHHHI", 0xF30A, 1, 4, 1, 0) + struct.pack("<IIHH", 0, blk & 0xFFFFFFFF,
                                                                                blk >> 32, 0)
            else:
                root = struct.pack("<HHHHI", 0xF30A, len(ext), 4, 0, 0) + leaf
            rec["iblock"] = root.ljust(60, b"\0")
            return
        per = self.bs // 4
        ptrs = [0] * 15
        for lb, p in phys.items():
            if lb < 12:
                ptrs[lb] = p
        single = {lb - 12: p for lb, p in phys.items() if 12 <= lb < 12 + per}
        if single:
            ptrs[12] = self._alloc()
            vals = [0] * per
            for k, p in single.items():
                vals[k] = p
            self._put(ptrs[12], struct.pack(f"<{per}I", *vals))
        double = {lb - 12 - per: p for lb, p in phys.items() if 12 + per <= lb < 12 + per + per * per}
        if double:
            ptrs[13] = self._alloc()
            top = [0] * per
            for k in sorted({x // per for x in double}):
                top[k] = self._alloc()
                vals = [0] * per
                for x, p in double.items():
                    if x // per == k:
                        vals[x % per] = p
                self._put(top[k], struct.pack(f"<{per}I", *vals))
            self._put(ptrs[13], struct.pack(f"<{per}I", *top))
        rec["iblock"] = struct.pack("<15I", *ptrs)

    def _content(self, n, rec):
        bs = self.bs
        mode = rec["mode"] & 0xF000
        opts = rec["opts"]
        if mode == S_DIR:
            data = self._dir_bytes(n)
            rec["size"] = len(data)
            if n in self.htree:
                rec["flags"] |= 0x1000
        else:
            data = rec["data"]
        if mode == S_LNK and opts.get("fast"):
            rec["iblock"] = data.ljust(60, b"\0")
            return
        use_inline = opts.get("inline") if opts.get("inline") is not None else False
        if use_inline:
            rec["flags"] |= 0x10000000
            rec["iblock"] = data[:60].ljust(60, b"\0")
            rec["inline_rest"] = data[60:]
            return
        if opts.get("holes") is not None:
            chunks = {lb: d.ljust(bs, b"\0")[:bs] for lb, d in opts["holes"].items()}
        else:
            chunks = {k: data[k * bs:(k + 1) * bs].ljust(bs, b"\0") for k in range(-(-len(data) // bs))}
        self._map(rec, -(-rec["size"] // bs), chunks)
        rec["blocks512"] = (len(chunks) + (1 if rec.get("leaf_block") else 0)) * (bs // 512)

    def _inode_bytes(self, n, rec):
        b = bytearray(self.isz)
        at, ct, mt, cr = rec["times"]
        size = rec["size"]
        struct.pack_into("<HHIIIIIHHII", b, 0, rec["mode"], 1000, size & 0xFFFFFFFF, at, ct, mt, rec["dtime"],
                         1000, rec["links"], rec.get("blocks512", 0), rec["flags"])
        b[0x28:0x64] = rec.get("iblock", bytes(60))
        struct.pack_into("<I", b, 0x64, rec["gen"])
        struct.pack_into("<I", b, 0x6C, size >> 32)
        if self.isz > 128:
            struct.pack_into("<HH", b, 0x80, 32, 0)
            struct.pack_into("<IIIII", b, 0x84, 4, 8, 12, cr, 16)       # extra: nanoseconds << 2
            if "inline_rest" in rec:
                area = 128 + 32
                rest = rec["inline_rest"]
                voff = self.isz - area - 4 - ((len(rest) + 3) & ~3)
                b[area:area + 4] = struct.pack("<I", 0xEA020000)
                b[area + 4:area + 20] = struct.pack("<BBHIII", 4, 7, voff, 0, len(rest), 0)
                b[area + 20:area + 24] = b"data"
                b[area + 4 + voff:area + 4 + voff + len(rest)] = rest
        if self.csum:
            crc = crc32c_bits(crc32c_bits(crc32c_bits(self.seed, struct.pack("<I", n)),
                                          struct.pack("<I", rec["gen"])), bytes(b))
            struct.pack_into("<H", b, 0x7C, crc & 0xFFFF)
            if self.isz > 128:
                struct.pack_into("<H", b, 0x82, crc >> 16)
        return bytes(b)

    def build(self) -> bytes:
        bs = self.bs
        self.img = bytearray(self.blocks * bs)
        self.seed = crc32c_bits(0xFFFFFFFF, self.uuid)
        gdt_blocks = -(-self.ngroups * self.ds // bs)
        self.next_block = self.fdb + 1 + gdt_blocks
        self.itable = []
        itb = -(-self.ipg * self.isz // bs)
        self.bitmaps = []
        for _ in range(self.ngroups):
            self.bitmaps.append((self._alloc(), self._alloc()))
            self.itable.append(self._alloc(itb))
        for n in sorted(self.inodes):
            self._content(n, self.inodes[n])
        for n, rec in self.inodes.items():
            g, i = divmod(n - 1, self.ipg)
            off = self.itable[g] * bs + i * self.isz
            self.img[off:off + self.isz] = self._inode_bytes(n, rec)
        # superblock
        sb = bytearray(1024)
        compat = (0x4 if self.journal else 0) | 0x8 | 0x20
        incompat = (0x2 if self.filetype else 0) | (0x40 if self.extents else 0) | (0x80 if self.bit64 else 0) | \
                   (0x8000 if self.inline_feature else 0)
        ro = 0x1 | 0x2 | (0x400 if self.csum else 0) | (0x10 if self.gdt_csum else 0) | (0x40 if self.extents else 0)
        struct.pack_into("<IIIIIIIIIIIIIHHHHHHIIII", sb, 0, self.ipg * self.ngroups, self.blocks & 0xFFFFFFFF, 0,
                         10, 5, self.fdb, bs.bit_length() - 11, bs.bit_length() - 11, self.bpg, self.bpg, self.ipg,
                         self.t, self.t, 3, 0xFFFF, 0xEF53, 1, 1, 0, self.t, 0, 0, 1)
        struct.pack_into("<IHH", sb, 0x54, 11, self.isz, 0)
        struct.pack_into("<III", sb, 0x5C, compat, incompat, ro)
        sb[0x68:0x78] = self.uuid
        sb[0x78:0x88] = self.label[:16].ljust(16, b"\0")
        struct.pack_into("<I", sb, 0xE0, 8 if self.journal else 0)
        struct.pack_into("<H", sb, 0xFE, self.ds if self.bit64 else 0)
        struct.pack_into("<I", sb, 0x108, self.t)
        struct.pack_into("<I", sb, 0x150, self.blocks >> 32 if self.bit64 else 0)
        struct.pack_into("<HH", sb, 0x15C, 32, 32)
        sb[0x175] = 1 if self.csum else 0
        if self.csum:
            struct.pack_into("<I", sb, 0x3FC, crc32c_bits(0xFFFFFFFF, bytes(sb[:0x3FC])))
        self.img[1024:2048] = sb
        # group descriptors
        gdt = bytearray(gdt_blocks * bs)
        for g in range(self.ngroups):
            d = bytearray(self.ds)
            bb, ib = self.bitmaps[g]
            struct.pack_into("<IIIHHHH", d, 0, bb, ib, self.itable[g] & 0xFFFFFFFF, 1, 1, 1 if g == 0 else 0, 0)
            if self.bit64:
                struct.pack_into("<III", d, 0x20, bb >> 32, ib >> 32, self.itable[g] >> 32)
            le = struct.pack("<I", g)
            if self.csum:
                struct.pack_into("<H", d, 0x1E, crc32c_bits(crc32c_bits(self.seed, le), bytes(d)) & 0xFFFF)
            elif self.gdt_csum:
                c = crc16_bits(crc16_bits(crc16_bits(0xFFFF, self.uuid), le), bytes(d[:0x1E]))
                if self.bit64:
                    c = crc16_bits(c, bytes(d[0x20:]))
                struct.pack_into("<H", d, 0x1E, c)
            gdt[g * self.ds:(g + 1) * self.ds] = d
        self._put(self.fdb + 1, gdt)
        return bytes(self.img)

    def inode_offset(self, n):
        g, i = divmod(n - 1, self.ipg)
        return self.itable[g] * self.bs + i * self.isz


def sample(**kw) -> Ext:
    """A small volume with one of each kind of thing the reader handles."""
    b = Ext(**kw)
    b.mkdir("/docs")
    b.file("/docs/hello.txt", b"hello world\n")
    b.file("/empty", b"")
    b.file("/one", b"x")
    b.file("/multi.bin", bytes(range(256)) * 12)          # 3 KiB: several blocks at 1 KiB
    b.symlink("/link", "docs/hello.txt")
    b.symlink("/longlink", "d/" * 40 + "target")
    b.hardlink("/docs/hard", "/docs/hello.txt")
    b.mkdir("/docs/deep")
    b.file("/docs/deep/inner.txt", b"inner")
    return b
