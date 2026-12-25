"""ext2, ext3 and ext4 reader (session 2026-12-14b), standard library, read only.

Analogy: the volume is a block of flats. The superblock at byte 1,024 is the building plan; the group descriptors say
where each floor keeps its room list (the inode table); an inode is one room card (type, size, times, and where the
contents are kept: an extent tree in ext4, a list of block numbers in ext2 and ext3, or the card itself for tiny
"inline" files); a directory is a list of (name, room number) lines. We read the plan, the cards and the lists; we
never write, and we never fill a gap with a guess.

What is read:
  * the superblock (32- and 64-bit, block sizes 1 KiB to 64 KiB, features by name, magic, metadata_csum CRC32C check)
    and the group descriptors (CRC32C or CRC16 check, "matches" / "does not match");
  * inodes (with the CRC32C check when metadata_csum is on), extent trees of any depth up to MAX_EXTENT_DEPTH with a
    loop guard, ext2/ext3 direct and indirect block maps, inline data (in the inode and its system.data attribute),
    sparse files (holes and unwritten extents read as zeros, and said so);
  * directories as linear lists (an htree directory is read the same way: its index blocks are skipped), fast and
    slow symbolic links, hard links (one inode, several names);
  * leftover directory entries in the slack space of directory blocks: listed only, confidence low. ext4 clears the
    block map of a deleted inode, so no content is recovered.
Not read: the journal (never replayed), extended attributes other than inline data, ACLs, bitmaps (not compared),
encrypted names and contents, the orphan file.
Limits: MAX_GROUPS group descriptors, MAX_ENTRIES directory entries, MAX_DEPTH folder depth, MAX_EXTENTS extents per
file, MAX_DIR_BYTES per directory, the reader's read and time budgets. A step that does not finish is listed in
incomplete_steps; nothing after it is guessed.
"""
from __future__ import annotations

import hashlib
import struct
from datetime import datetime, timedelta, timezone

from .reader import Damaged, ReadLimit, TimeUp

SB_OFFSET = 1024
MAGIC = 0xEF53
EXTENT_MAGIC = 0xF30A
MAX_GROUPS = 65_536
MAX_ENTRIES = 100_000
MAX_DEPTH = 32
MAX_EXTENT_DEPTH = 5
MAX_EXTENTS = 65_536
MAX_DIR_BYTES = 16 * 1024 * 1024
MAX_LIST = 200
MAX_EXTRACT_FILES = 500
MAX_EXTRACT_BYTES = 64 * 1024 * 1024
MAX_EXTRACT_FILE = 32 * 1024 * 1024
ZERO_CHUNK = 1 << 20
STOPS = (Damaged, ReadLimit, TimeUp)
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

COMPAT = {0x1: "dir_prealloc", 0x2: "imagic_inodes", 0x4: "has_journal", 0x8: "ext_attr", 0x10: "resize_inode",
          0x20: "dir_index", 0x40: "lazy_bg", 0x100: "exclude_bitmap", 0x200: "sparse_super2", 0x400: "fast_commit",
          0x800: "stable_inodes", 0x1000: "orphan_file"}
INCOMPAT = {0x1: "compression", 0x2: "filetype", 0x4: "needs_recovery", 0x8: "journal_dev", 0x10: "meta_bg",
            0x40: "extent", 0x80: "64bit", 0x100: "mmp", 0x200: "flex_bg", 0x400: "ea_inode", 0x1000: "dirdata",
            0x2000: "metadata_csum_seed", 0x4000: "large_dir", 0x8000: "inline_data", 0x10000: "encrypt",
            0x20000: "casefold"}
RO_COMPAT = {0x1: "sparse_super", 0x2: "large_file", 0x4: "btree_dir", 0x8: "huge_file", 0x10: "uninit_bg",
             0x20: "dir_nlink", 0x40: "extra_isize", 0x80: "snapshot", 0x100: "quota", 0x200: "bigalloc",
             0x400: "metadata_csum", 0x800: "replica", 0x1000: "read-only", 0x2000: "project",
             0x4000: "shared_blocks", 0x8000: "verity", 0x10000: "orphan_present"}
# INCOMPAT features that change how files or folders are laid out in a way this reader does not know: with any of
# them (or an unknown bit) only the superblock and group descriptors are read.
INCOMPAT_STOP = {0x1, 0x8, 0x1000}
TYPES = {0x1000: "fifo", 0x2000: "character device", 0x4000: "folder", 0x6000: "block device", 0x8000: "file",
         0xA000: "symbolic link", 0xC000: "socket"}
DIRENT_TYPES = {1: "file", 2: "folder", 3: "character device", 4: "block device", 5: "fifo", 6: "socket",
                7: "symbolic link"}
FL_INDEX, FL_HUGE, FL_EXTENTS, FL_ENCRYPT, FL_INLINE = 0x1000, 0x40000, 0x80000, 0x800, 0x10000000


# ----- checksums (own code) -----------------------------------------------------------------------------------------
def _table(poly: int) -> list:
    out = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ poly if c & 1 else c >> 1
        out.append(c)
    return out


_CRC32C = _table(0x82F63B78)
_CRC16 = _table(0xA001)


def crc32c_raw(crc: int, data: bytes) -> int:
    """CRC32C (Castagnoli) without the final inversion, as ext4 stores it. The usual CRC32C of data is
    crc32c_raw(0xFFFFFFFF, data) ^ 0xFFFFFFFF."""
    t = _CRC32C
    for b in data:
        crc = t[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc


def crc16(crc: int, data: bytes) -> int:
    """The CRC16 (polynomial 0x8005, reflected) used for group descriptors without metadata_csum."""
    t = _CRC16
    for b in data:
        crc = (crc >> 8) ^ t[(crc ^ b) & 0xFF]
    return crc


def _reason(exc) -> str:
    if isinstance(exc, TimeUp):
        return "time limit"
    if isinstance(exc, ReadLimit):
        return "read limit"
    return f"outside the image or damaged: {exc}"


def _names(value: int, table: dict) -> tuple[list, int]:
    names = [n for bit, n in sorted(table.items()) if value & bit]
    unknown = value & ~sum(table)
    return names, unknown


def ext_time(seconds: int, extra: int | None = None) -> dict:
    """An inode time: signed 32-bit seconds since 1970 plus, in large inodes, 2 epoch bits and nanoseconds."""
    s = struct.unpack("<i", struct.pack("<I", seconds & 0xFFFFFFFF))[0]
    ns = 0
    if extra is not None:
        s += (extra & 3) << 32
        ns = extra >> 2
    if seconds == 0 and not extra:
        return {"text": "not set", "value": None, "raw": 0}
    if ns > 999_999_999:
        return {"text": f"impossible value (nanoseconds {ns})", "value": None, "raw": seconds}
    try:
        t = EPOCH + timedelta(seconds=s, microseconds=ns // 1000)
    except OverflowError:
        return {"text": f"out of range (raw {s})", "value": None, "raw": seconds}
    return {"text": t.strftime("%Y-%m-%d %H:%M:%S") + (f".{ns:09d}" if extra is not None else "") + " UTC",
            "value": t, "raw": s}


# ----- superblock ---------------------------------------------------------------------------------------------------
def looks_like_ext(sb: bytes) -> bool:
    """True when the 1,024 bytes at byte 1,024 of a volume carry the ext2/3/4 magic and a sane block size."""
    return len(sb) >= 1024 and struct.unpack_from("<H", sb, 0x38)[0] == MAGIC and \
        struct.unpack_from("<I", sb, 0x18)[0] <= 6


def parse_superblock(b: bytes) -> dict:
    """The superblock fields, feature names, checksum result and problems. "usable" is False when files cannot be
    read from it."""
    u16 = lambda o: struct.unpack_from("<H", b, o)[0]        # noqa: E731
    u32 = lambda o: struct.unpack_from("<I", b, o)[0]        # noqa: E731
    sb = {"magic_ok": u16(0x38) == MAGIC, "problems": [], "notes": [], "usable": False}
    p = sb["problems"]
    if not sb["magic_ok"]:
        p.append(f"the magic number is 0x{u16(0x38):04X}, not 0xEF53")
        return sb
    compat, incompat, ro = u32(0x5C), u32(0x60), u32(0x64)
    cn, cu = _names(compat, COMPAT)
    inn, iu = _names(incompat, INCOMPAT)
    rn, ru = _names(ro, RO_COMPAT)
    sb.update({
        "inodes_count": u32(0x00), "blocks_count_lo": u32(0x04), "free_blocks_lo": u32(0x0C),
        "free_inodes": u32(0x10), "first_data_block": u32(0x14), "log_block_size": u32(0x18),
        "log_cluster_size": u32(0x1C), "blocks_per_group": u32(0x20), "clusters_per_group": u32(0x24),
        "inodes_per_group": u32(0x28), "mount_time": ext_time(u32(0x2C)), "write_time": ext_time(u32(0x30)),
        "mount_count": u16(0x34), "state_raw": u16(0x3A), "errors_policy": u16(0x3C), "last_check": ext_time(u32(0x40)),
        "creator_os": u32(0x48), "rev_level": u32(0x4C), "first_ino": u32(0x54) if u32(0x4C) else 11,
        "inode_size": u16(0x58) if u32(0x4C) else 128, "compat": compat, "incompat": incompat, "ro_compat": ro,
        "features": cn + inn + rn, "unknown_compat": cu, "unknown_incompat": iu, "unknown_ro_compat": ru,
        "uuid": b[0x68:0x78].hex(), "uuid_raw": bytes(b[0x68:0x78]),
        "label": b[0x78:0x88].split(b"\0")[0].decode("utf-8", "replace"),
        "last_mounted": b[0x88:0xC8].split(b"\0")[0].decode("utf-8", "replace"),
        "journal_inode": u32(0xE0), "last_orphan": u32(0xE8), "hash_version": b[0xFC], "desc_size_raw": u16(0xFE),
        "first_meta_bg": u32(0x104), "mkfs_time": ext_time(u32(0x108)), "blocks_count_hi": u32(0x150),
        "checksum_type": b[0x175], "checksum_seed": u32(0x270), "checksum_stored": u32(0x3FC),
        "backup_bgs": (u32(0x24C), u32(0x250))})
    sb["is_64bit"] = bool(incompat & 0x80)
    sb["blocks_count"] = sb["blocks_count_lo"] | ((sb["blocks_count_hi"] << 32) if sb["is_64bit"] else 0)
    sb["metadata_csum"] = bool(ro & 0x400)
    sb["gdt_csum"] = bool(ro & 0x10) and not sb["metadata_csum"]
    sb["filetype"] = bool(incompat & 0x2)
    sb["state"] = ", ".join(([("cleanly unmounted" if sb["state_raw"] & 1 else "not cleanly unmounted")]) +
                            (["errors detected"] if sb["state_raw"] & 2 else []) +
                            (["orphans being recovered"] if sb["state_raw"] & 4 else []))
    sb["kind"] = ("ext4" if incompat & (0x40 | 0x80 | 0x200 | 0x8000) or ro & (0x8 | 0x200 | 0x400 | 0x40)
                  else "ext3" if compat & 0x4 else "ext2")
    if sb["metadata_csum"]:
        calc = crc32c_raw(0xFFFFFFFF, b[:0x3FC])
        sb["checksum_calculated"] = calc
        sb["checksum"] = "matches" if calc == sb["checksum_stored"] else "does not match"
        if sb["checksum_type"] != 1:
            sb["notes"].append(f"checksum type {sb['checksum_type']} is not 1 (CRC32C)")
        sb["csum_seed"] = sb["checksum_seed"] if incompat & 0x2000 else crc32c_raw(0xFFFFFFFF, sb["uuid_raw"])
    else:
        sb["checksum"] = "not used (metadata_csum is off)"
    if sb["log_block_size"] > 6:
        p.append(f"block size code {sb['log_block_size']} is above 6 (64 KiB)")
        return sb
    bs = 1024 << sb["log_block_size"]
    sb["block_size"] = bs
    if sb["rev_level"] and (sb["inode_size"] < 128 or sb["inode_size"] & (sb["inode_size"] - 1)
                            or sb["inode_size"] > bs):
        p.append(f"inode size {sb['inode_size']} is not a power of two between 128 and the block size")
        return sb
    if sb["is_64bit"]:
        ds = sb["desc_size_raw"]
        if ds < 64 or ds > 1024 or ds & (ds - 1):
            p.append(f"group descriptor size {ds} is not a power of two between 64 and 1,024")
            return sb
        sb["desc_size"] = ds
    else:
        sb["desc_size"] = 32
    if sb["first_data_block"] != (1 if bs == 1024 else 0):
        sb["notes"].append(f"first data block is {sb['first_data_block']} (usually {1 if bs == 1024 else 0} for "
                           f"{bs}-byte blocks)")
    bpg, ipg = sb["blocks_per_group"], sb["inodes_per_group"]
    if bpg == 0 or ipg == 0:
        p.append(f"blocks per group ({bpg}) or inodes per group ({ipg}) is zero")
        return sb
    if ipg > bs * 8 or (not ro & 0x200 and bpg > bs * 8):
        p.append(f"blocks per group ({bpg}) or inodes per group ({ipg}) is larger than one bitmap block can hold "
                 f"({bs * 8})")
        return sb
    if sb["blocks_count"] <= sb["first_data_block"]:
        p.append(f"block count {sb['blocks_count']} leaves no room for any group")
        return sb
    from_blocks = -(-(sb["blocks_count"] - sb["first_data_block"]) // bpg)
    from_inodes = -(-sb["inodes_count"] // ipg) if sb["inodes_count"] else 0
    sb["groups_from_blocks"], sb["groups_from_inodes"] = from_blocks, from_inodes
    if from_blocks != from_inodes:
        p.append(f"the group count from the block count ({from_blocks}) and from the inode count ({from_inodes}) "
                 f"differ; only {min(from_blocks, from_inodes)} groups are read")
    sb["groups"] = min(from_blocks, from_inodes)
    if sb["groups"] == 0:
        p.append("the inode count is zero")
        return sb
    if iu or incompat & sum(INCOMPAT_STOP):
        names = [INCOMPAT[x] for x in sorted(INCOMPAT_STOP) if incompat & x]
        sb["stop_reason"] = ("feature" + ("s " if len(names) + bool(iu) > 1 else " ")
                             + ", ".join(names + ([f"unknown bits 0x{iu:X}"] if iu else []))
                             + " change the layout in a way this reader does not know, so no files or folders were "
                               "read (nothing is guessed)")
    if cu:
        sb["notes"].append(f"unknown compatible feature bits 0x{cu:X} (reading is not affected)")
    if ru:
        sb["notes"].append(f"unknown read-only feature bits 0x{ru:X} (reading is still possible)")
    if incompat & 0x4:
        sb["notes"].append("the journal holds changes not yet written to their final place (needs_recovery); the "
                           "journal was not replayed, so recent changes may be missing from what was read")
    if incompat & 0x10000:
        sb["notes"].append("the encrypt feature is on: encrypted names and contents are not readable here")
    if sb["last_orphan"]:
        sb["notes"].append(f"the orphan list starts at inode {sb['last_orphan']} (files deleted while open)")
    sb["usable"] = True
    return sb


def _has_super(sb: dict, group: int) -> bool:
    if group == 0:
        return True
    if sb["compat"] & 0x200:
        return group in sb["backup_bgs"]
    if not sb["ro_compat"] & 0x1 or group == 1:
        return True
    for base in (3, 5, 7):
        n = base
        while n < group:
            n *= base
        if n == group:
            return True
    return False


# ----- the volume ---------------------------------------------------------------------------------------------------
class Stop(Exception):
    """A structure problem that ends the current item (the item is listed with the reason)."""


class Volume:
    def __init__(self, reader, base: int, now, extract_to):
        self.r, self.base, self.extract_to = reader, base, extract_to
        self.now = now or datetime.now(timezone.utc)
        self.res = {"base": base, "sb": None, "ok": False, "error": None, "incomplete_steps": [], "groups_read": 0,
                    "group_checksums": {"matches": 0, "does not match": 0}, "group_mismatches": [],
                    "group_problems": [], "inode_checksums": {"matches": 0, "does not match": 0},
                    "inode_mismatches": [], "entries": [], "deleted": [], "problems": [], "type_mismatches": [],
                    "future_times": [], "extracted": [], "kind": None, "sparse_files": 0, "loops": []}
        self.inode_cache = {}
        self.groups = []
        self.sb = {}
        self.content_cache = {}
        self.extracted_bytes = 0

    # --- low level
    def step(self, name, exc):
        self.res["incomplete_steps"].append({"step": name, "reason": _reason(exc)})

    def problem(self, text):
        if len(self.res["problems"]) < MAX_LIST:
            self.res["problems"].append(text)

    def read(self, off: int, n: int) -> bytes:
        return self.r.read(self.base + off, n)

    def block(self, n: int, count: int = 1) -> bytes:
        if n < 0 or n + count > self.sb["blocks_count"]:
            raise Stop(f"block {n} is outside the volume ({self.sb['blocks_count']} blocks)")
        return self.read(n * self.bs, count * self.bs)

    # --- superblock and groups
    def load(self) -> str | None:
        """Read the superblock and the group descriptors (no folders). Returns the error, or None. Used by run() and
        by recovery (engines/disk/recover.py)."""
        try:
            raw = self.read(SB_OFFSET, 1024)
        except STOPS as exc:
            self.step("ext superblock", exc)
            self.res["error"] = "the superblock could not be read"
            return self.res["error"]
        sb = parse_superblock(raw)
        self.res["sb"] = {k: v for k, v in sb.items() if k != "uuid_raw"}
        self.sb = sb
        if not sb["usable"]:
            self.res["error"] = "the superblock is not usable: " + "; ".join(sb["problems"])
            return self.res["error"]
        self.bs, self.isz = sb["block_size"], sb["inode_size"]
        self.res["kind"] = sb["kind"]
        try:
            self.read_groups()
        except STOPS as exc:
            self.step("group descriptors", exc)
        if "stop_reason" in sb:
            self.res["error"] = sb["stop_reason"]
            return self.res["error"]
        if not self.groups:
            self.res["error"] = "no group descriptor could be read"
            return self.res["error"]
        return None

    def run(self) -> dict:
        if self.load():
            return self.res
        try:
            self.walk()
        except STOPS as exc:
            self.step("folders", exc)
        try:
            self.contents()
        except STOPS as exc:
            self.step("file contents", exc)
        return self.res

    def read_groups(self):
        sb, ds, bs = self.sb, self.sb["desc_size"], self.bs
        count = sb["groups"]
        if count > MAX_GROUPS:
            self.res["incomplete_steps"].append({"step": "group descriptors",
                                                 "reason": f"{count} groups, only the first {MAX_GROUPS} read"})
            count = MAX_GROUPS
        per_block = bs // ds
        gdt = sb["first_data_block"] + 1
        meta = bool(sb["incompat"] & 0x10)
        self.groups = []
        cache = {}
        for g in range(count):
            if g % 1024 == 0:
                self.r.check_time()
            if meta and g >= sb["first_meta_bg"] * per_block:
                first = (g // per_block) * per_block
                blk = sb["first_data_block"] + first * sb["blocks_per_group"] + (1 if _has_super(sb, first) else 0)
            else:
                blk = gdt + g // per_block
            if blk not in cache:
                if blk >= sb["blocks_count"]:
                    self.res["group_problems"].append(f"the descriptor block {blk} of group {g} is outside the volume")
                    break
                cache = {blk: self.read(blk * bs, bs)}
            d = cache[blk][(g % per_block) * ds:(g % per_block) * ds + ds]
            self.groups.append(self.parse_group(g, d))
        self.res["groups_read"] = len(self.groups)

    def parse_group(self, g: int, d: bytes) -> dict:
        sb = self.sb
        u32 = lambda o: struct.unpack_from("<I", d, o)[0]        # noqa: E731
        hi = sb["is_64bit"] and len(d) >= 64
        table = u32(0x08) | ((u32(0x28) << 32) if hi else 0)
        bbm = u32(0x00) | ((u32(0x20) << 32) if hi else 0)
        grp = {"group": g, "inode_table": table, "flags": struct.unpack_from("<H", d, 0x12)[0],
               "block_bitmap": bbm if 0 < bbm < sb["blocks_count"] else None,
               "checksum_stored": struct.unpack_from("<H", d, 0x1E)[0]}
        le = struct.pack("<I", g)
        if sb["metadata_csum"]:
            z = d[:0x1E] + b"\0\0" + d[0x20:]
            calc = crc32c_raw(crc32c_raw(sb["csum_seed"], le), z) & 0xFFFF
        elif sb["gdt_csum"]:
            calc = crc16(crc16(crc16(0xFFFF, sb["uuid_raw"]), le), d[:0x1E])
            if sb["is_64bit"] and len(d) > 0x20:
                calc = crc16(calc, d[0x20:])
        else:
            calc = None
        if calc is not None:
            state = "matches" if calc == grp["checksum_stored"] else "does not match"
            grp["checksum"] = state
            self.res["group_checksums"][state] += 1
            if state != "matches" and len(self.res["group_mismatches"]) < MAX_LIST:
                self.res["group_mismatches"].append({"group": g, "stored": f"0x{grp['checksum_stored']:04X}",
                                                     "calculated": f"0x{calc:04X}"})
        if not 0 < table < sb["blocks_count"]:
            grp["inode_table"] = None
            if len(self.res["group_problems"]) < MAX_LIST:
                self.res["group_problems"].append(f"group {g}: inode table block {table} is outside the volume")
        return grp

    # --- inodes
    def inode(self, n: int) -> dict:
        if n in self.inode_cache:
            return self.inode_cache[n]
        sb = self.sb
        if not 1 <= n <= sb["inodes_count"]:
            raise Stop(f"inode {n} is outside the inode count ({sb['inodes_count']})")
        g, i = divmod(n - 1, sb["inodes_per_group"])
        if g >= len(self.groups) or self.groups[g]["inode_table"] is None:
            raise Stop(f"inode {n} is in group {g}, whose inode table was not read")
        off = self.groups[g]["inode_table"] * self.bs + i * self.isz
        if off + self.isz > sb["blocks_count"] * self.bs:
            raise Stop(f"inode {n} lies outside the volume")
        raw = self.read(off, self.isz)
        ino = self.parse_inode(n, raw)
        if len(self.inode_cache) < 20_000:
            self.inode_cache[n] = ino
        return ino

    def parse_inode(self, n: int, raw: bytes) -> dict:
        u16 = lambda o: struct.unpack_from("<H", raw, o)[0]      # noqa: E731
        u32 = lambda o: struct.unpack_from("<I", raw, o)[0]      # noqa: E731
        mode = u16(0)
        extra = u16(0x80) if self.isz > 128 else 0
        ino = {"inode": n, "mode": mode, "type": TYPES.get(mode & 0xF000, f"unknown type 0o{mode >> 12:o}"),
               "permissions": f"{mode & 0o7777:04o}", "uid": u16(2) | (u16(0x78) << 16),
               "gid": u16(0x18) | (u16(0x7A) << 16), "size": u32(4) | (u32(0x6C) << 32), "links": u16(0x1A),
               "flags": u32(0x20), "generation": u32(0x64), "block": raw[0x28:0x64], "file_acl": u32(0x68),
               "blocks_512": u32(0x1C) | (u16(0x74) << 32), "extra_isize": extra, "problems": []}
        has_extra = self.isz > 128 and 128 + extra <= self.isz and extra % 4 == 0
        if self.isz > 128 and not has_extra:
            ino["problems"].append(f"extra inode size {extra} does not fit the {self.isz}-byte inode")
        ex = lambda o: u32(o) if has_extra and o + 4 <= 128 + extra else None     # noqa: E731
        ino["times"] = {"modified": ext_time(u32(0x10), ex(0x88)), "accessed": ext_time(u32(0x08), ex(0x8C)),
                        "changed": ext_time(u32(0x0C), ex(0x84))}
        if has_extra and 0x98 <= 128 + extra:
            ino["times"]["created"] = ext_time(u32(0x90), ex(0x94))
        ino["times"]["deleted"] = ext_time(u32(0x14))
        if self.sb["metadata_csum"]:
            hi = has_extra and extra >= 4
            z = bytearray(raw)
            z[0x7C:0x7E] = b"\0\0"
            if hi:
                z[0x82:0x84] = b"\0\0"
            calc = crc32c_raw(crc32c_raw(crc32c_raw(self.sb["csum_seed"], struct.pack("<I", n)),
                                         struct.pack("<I", ino["generation"])), bytes(z))
            stored = u16(0x7C) | ((u16(0x82) << 16) if hi else 0)
            if not hi:
                calc &= 0xFFFF
            ino["checksum"] = "matches" if calc == stored else "does not match"
        ino["xattr_area"] = raw[128 + extra:] if has_extra else b""
        return ino

    def note_inode(self, ino: dict, path: str):
        st = ino.get("checksum")
        if st and not ino.get("_counted"):
            ino["_counted"] = True
            self.res["inode_checksums"][st] += 1
            if st != "matches" and len(self.res["inode_mismatches"]) < MAX_LIST:
                self.res["inode_mismatches"].append({"inode": ino["inode"], "path": path})

    # --- block maps
    def block_runs(self, ino: dict) -> list:
        """[(logical, physical or None for unwritten, count)] for the blocks below the file size. Raises Stop."""
        nblocks = -(-ino["size"] // self.bs)
        if ino["flags"] & FL_EXTENTS:
            runs = []
            self.extent_node(ino["block"], None, runs, set(), root=True)
            return [r for r in runs if r[0] < nblocks]
        return self.indirect_runs(ino["block"], nblocks)

    def extent_node(self, node: bytes, depth_expected, runs, seen, root=False):
        magic, entries, emax, depth = struct.unpack_from("<HHHH", node, 0)
        if magic != EXTENT_MAGIC:
            raise Stop(f"extent header magic 0x{magic:04X} is not 0xF30A")
        cap = (len(node) - 12) // 12
        if entries > emax or emax > cap or entries > cap:
            raise Stop(f"extent node claims {entries} entries (maximum {emax}) but has room for {cap}")
        if depth > MAX_EXTENT_DEPTH or (depth_expected is not None and depth != depth_expected):
            raise Stop(f"extent tree depth {depth} is not allowed here (limit {MAX_EXTENT_DEPTH})")
        for k in range(entries):
            o = 12 + 12 * k
            if depth == 0:
                lblk, ln, shi, slo = struct.unpack_from("<IHHI", node, o)
                unwritten = ln > 32768
                count = ln - 32768 if unwritten else ln
                start = (shi << 32) | slo
                if count == 0 or start + count > self.sb["blocks_count"]:
                    raise Stop(f"extent at logical block {lblk} (blocks {start} to {start + count - 1}) is outside "
                               "the volume or empty")
                runs.append((lblk, None if unwritten else start, count))
                if len(runs) > MAX_EXTENTS:
                    raise Stop(f"more than {MAX_EXTENTS} extents")
            else:
                lblk, lo, hi = struct.unpack_from("<IIH", node, o)
                child = (hi << 32) | lo
                if child in seen:
                    raise Stop(f"the extent tree visits block {child} twice (a loop)")
                seen.add(child)
                if len(seen) > MAX_EXTENTS:
                    raise Stop(f"more than {MAX_EXTENTS} extent tree blocks")
                self.extent_node(self.block(child), depth - 1, runs, seen)

    def indirect_runs(self, iblock: bytes, nblocks: int) -> list:
        ptrs = struct.unpack("<15I", iblock)
        per = self.bs // 4
        runs = []

        def add(lb, pb):
            if pb == 0:
                return
            if pb >= self.sb["blocks_count"]:
                raise Stop(f"block pointer {pb} for logical block {lb} is outside the volume")
            if runs and runs[-1][0] + runs[-1][2] == lb and runs[-1][1] + runs[-1][2] == pb:
                runs[-1] = (runs[-1][0], runs[-1][1], runs[-1][2] + 1)
            else:
                runs.append((lb, pb, 1))
                if len(runs) > MAX_EXTENTS:
                    raise Stop(f"more than {MAX_EXTENTS} separate block runs")

        def walk(pb, level, first):
            span = per ** (level - 1)
            if pb == 0 or first >= nblocks:
                return
            if pb >= self.sb["blocks_count"]:
                raise Stop(f"indirect block {pb} is outside the volume")
            vals = struct.unpack(f"<{per}I", self.block(pb))
            for k, v in enumerate(vals):
                lb = first + k * span
                if lb >= nblocks:
                    break
                if level == 1:
                    add(lb, v)
                else:
                    walk(v, level - 1, lb)

        for k in range(min(12, nblocks)):
            add(k, ptrs[k])
        walk(ptrs[12], 1, 12)
        walk(ptrs[13], 2, 12 + per)
        walk(ptrs[14], 3, 12 + per + per * per)
        return runs

    def inline_data(self, ino: dict) -> bytes:
        """i_block plus the system.data attribute in the inode's extra space."""
        area, extra = ino["xattr_area"], b""
        if len(area) >= 4 and struct.unpack_from("<I", area, 0)[0] == 0xEA020000:
            o = 4
            while o + 16 <= len(area):
                nlen, idx, voff, vino, vsize = struct.unpack_from("<BBHII", area, o)
                if nlen == 0 and idx == 0 and voff == 0:
                    break
                name = area[o + 16:o + 16 + nlen]
                if idx == 7 and name == b"data":
                    if vino or 4 + voff + vsize > len(area):
                        raise Stop("the inline data attribute does not fit the inode")
                    extra = area[4 + voff:4 + voff + vsize]
                    break
                o += (16 + nlen + 3) & ~3
        return ino["block"] + extra

    def read_content(self, ino: dict, limit: int):
        """Yield the bytes of an inode's content (holes and unwritten extents as zeros), at most `limit` bytes.
        Sets ino["sparse"] when zeros were filled in. Raises Stop for structure problems."""
        size = min(ino["size"], limit)
        if ino["flags"] & FL_INLINE:
            data = self.inline_data(ino)
            if ino["size"] > len(data):
                raise Stop(f"inline data holds {len(data)} bytes but the size is {ino['size']}")
            yield data[:size]
            return
        runs = sorted(self.block_runs(ino))
        pos = 0                          # logical block
        done = 0
        bs = self.bs
        for lb, pb, cnt in runs:
            if done >= size:
                break
            if lb < pos:
                raise Stop(f"two block runs cover logical block {lb}")
            if lb > pos:
                gap = min((lb - pos) * bs, size - done)
                ino["sparse"] = True
                done += gap
                while gap:
                    n = min(gap, ZERO_CHUNK)
                    self.r.check_time()
                    yield bytes(n)
                    gap -= n
                pos = lb
            take = min(cnt * bs, size - done)
            if pb is None:
                ino["sparse"] = True
                rem = take
                while rem:
                    n = min(rem, ZERO_CHUNK)
                    self.r.check_time()
                    yield bytes(n)
                    rem -= n
            else:
                off = 0
                while off < take:
                    n = min(take - off, 8 * bs)
                    yield self.read(pb * bs + off, n)
                    off += n
            done += take
            pos = lb + cnt
        if done < size:
            ino["sparse"] = True
            rem = size - done
            while rem:
                n = min(rem, ZERO_CHUNK)
                self.r.check_time()
                yield bytes(n)
                rem -= n

    # --- directories
    def rec_len(self, v: int) -> int:
        if self.bs < 65536:
            return v
        return 65536 if v in (0, 65535) else (v & 65532) | ((v & 3) << 16)

    def dir_entries(self, ino: dict, path: str):
        """Live entries [(name bytes, inode, dirent type)] and leftovers found in slack space."""
        if ino["flags"] & FL_INLINE:
            data = self.inline_data(ino)
            parent = struct.unpack_from("<I", data, 0)[0]
            live = [(b".", ino["inode"], 2), (b"..", parent, 2)]
            leftovers = []
            self.parse_block(data[4:60], live, leftovers, path, 0, False)
            if len(data) > 60:
                self.parse_block(data[60:ino["size"]], live, leftovers, path, 1, False)
            return live, leftovers
        if ino["size"] > MAX_DIR_BYTES:
            raise Stop(f"the folder is {ino['size']} bytes, above the {MAX_DIR_BYTES}-byte limit")
        data = b"".join(self.read_content(ino, MAX_DIR_BYTES))
        live, leftovers = [], []
        htree = bool(ino["flags"] & FL_INDEX)
        for k in range(0, len(data) - self.bs + 1, self.bs):
            self.parse_block(data[k:k + self.bs], live, leftovers, path, k // self.bs, htree)
        return live, leftovers

    def parse_block(self, blk: bytes, live, leftovers, path, number, htree):
        o, n = 0, len(blk)
        ft = self.sb["filetype"]
        while o + 8 <= n:
            inum, rl = struct.unpack_from("<IH", blk, o)
            rl = self.rec_len(rl)
            nl = blk[o + 6] if ft else struct.unpack_from("<H", blk, o + 6)[0]
            typ = blk[o + 7] if ft else 0
            if rl < 8 or rl % 4 or o + rl > n or 8 + nl > rl:
                self.problem(f"folder {path or '/'} block {number}: entry at offset {o} has record length {rl} and "
                             f"name length {nl}, which do not fit; the rest of the block was not read")
                return
            if inum == 0 and rl == 12 and nl == 0 and typ == 0xDE:
                o += rl                                      # checksum tail
                continue
            name = bytes(blk[o + 8:o + 8 + nl])
            index_node = htree and inum == 0 and rl == n and o == 0
            if inum and nl:
                live.append((name, inum, typ))
            elif nl and not index_node:
                self.leftover(leftovers, path, number, o, name, None, typ, "entry with inode 0")
            real = (8 + nl + 3) & ~3
            skip_slack = index_node or (htree and number == 0 and name == b"..")
            if not skip_slack and rl - real >= 12:
                self.scan_slack(blk, o + real, o + rl, leftovers, path, number)
            o += rl

    def scan_slack(self, blk, start, end, leftovers, path, number):
        ft = self.sb["filetype"]
        o = start
        while o + 8 <= end:
            inum, rl = struct.unpack_from("<IH", blk, o)
            nl = blk[o + 6] if ft else struct.unpack_from("<H", blk, o + 6)[0]
            typ = blk[o + 7] if ft else 0
            name = bytes(blk[o + 8:o + 8 + nl])
            if (0 < inum <= self.sb["inodes_count"] and 0 < nl and o + 8 + nl <= end and rl >= 8 + nl and rl % 4 == 0
                    and (not ft or 1 <= typ <= 7) and b"/" not in name and b"\0" not in name):
                self.leftover(leftovers, path, number, o, name, inum, typ, "slack space")
                o += (8 + nl + 3) & ~3
            else:
                o += 4

    def leftover(self, leftovers, path, number, off, name, inum, typ, where):
        if len(leftovers) < MAX_LIST:
            leftovers.append({"folder": path or "/", "name": name, "inode": inum, "dirent_type":
                              DIRENT_TYPES.get(typ, "unknown"), "block": number, "offset": off, "found_in": where})

    def walk(self):
        res = self.res
        root = self.inode(2)
        if root["type"] != "folder":
            raise Stop("inode 2 (the root folder) is not a folder")
        self.note_inode(root, "/")
        res["entries"].append(self.entry(root, "/", None))
        visited = {2}
        stack = [(root, "", 0)]
        while stack:
            ino, path, depth = stack.pop()
            self.r.check_time()
            try:
                live, leftovers = self.dir_entries(ino, path)
            except Stop as exc:
                self.problem(f"folder {path or '/'} (inode {ino['inode']}): {exc}")
                continue
            for lo in leftovers:
                self.check_leftover(lo)
            children = []
            for name, inum, typ in live:
                if name in (b".", b".."):
                    continue
                if len(res["entries"]) >= MAX_ENTRIES:
                    res["incomplete_steps"].append({"step": "folders", "reason": f"more than {MAX_ENTRIES} entries"})
                    return
                full = f"{path}/{name.decode('utf-8', 'replace')}"
                try:
                    child = self.inode(inum)
                except Stop as exc:
                    self.problem(f"{full}: {exc}")
                    continue
                self.note_inode(child, full)
                rec = self.entry(child, full, typ, name)
                res["entries"].append(rec)
                if child["type"] == "folder":
                    if inum in visited:
                        if len(res["loops"]) < MAX_LIST:
                            res["loops"].append({"path": full, "inode": inum})
                        continue
                    if depth + 1 > MAX_DEPTH:
                        res["incomplete_steps"].append({"step": f"folder {full}", "reason": f"deeper than {MAX_DEPTH}"})
                        continue
                    visited.add(inum)
                    children.append((child, full, depth + 1))
            stack.extend(reversed(children))

    def check_leftover(self, lo):
        state = "inode number zeroed"
        if lo["inode"]:
            try:
                ino = self.inode(lo["inode"])
                state = ("inode marked deleted" if ino["links"] == 0 or ino["times"]["deleted"]["value"]
                         else "inode in use (a rename or a reused inode)")
            except Stop:
                state = "inode not readable"
        lo["inode_state"] = state
        lo["name_bytes_hex"] = lo["name"].hex()
        lo["name"] = lo["name"].decode("utf-8", "replace")
        self.res["deleted"].append(lo)

    def entry(self, ino, path, dtype, raw_name=b"/") -> dict:
        rec = {"path": path, "inode": ino["inode"], "type": ino["type"], "size": ino["size"], "links": ino["links"],
               "permissions": ino["permissions"], "uid": ino["uid"], "gid": ino["gid"],
               "times": {k: v["text"] for k, v in ino["times"].items()},
               "storage": ("inline" if ino["flags"] & FL_INLINE else "extents" if ino["flags"] & FL_EXTENTS
                           else "block map"), "name_bytes_hex": raw_name.hex()}
        if "checksum" in ino:
            rec["inode_checksum"] = ino["checksum"]
        if ino["problems"]:
            rec["problems"] = list(ino["problems"])
        if dtype is not None and self.sb["filetype"]:
            dt = DIRENT_TYPES.get(dtype, f"unknown ({dtype})")
            if dt != ino["type"]:
                rec["dirent_type"] = dt
                if len(self.res["type_mismatches"]) < MAX_LIST:
                    self.res["type_mismatches"].append({"path": path, "inode": ino["inode"], "entry_says": dt,
                                                        "inode_says": ino["type"]})
        fut = [k for k, v in ino["times"].items() if v["value"] and v["value"] > self.now]
        if fut and len(self.res["future_times"]) < MAX_LIST:
            self.res["future_times"].append({"path": path, "inode": ino["inode"], "fields": fut})
        if ino["flags"] & FL_ENCRYPT:
            rec["encrypted"] = True
        if ino["type"] == "symbolic link":
            rec["target"] = self.link_target(ino, rec)
        rec["_ino"] = ino
        return rec

    def link_target(self, ino, rec):
        try:
            if ino["flags"] & FL_ENCRYPT:
                return None
            ea_blocks = self.bs // 512 if ino["file_acl"] else 0
            if (not ino["flags"] & (FL_EXTENTS | FL_INLINE) and ino["size"] < 60
                    and ino["blocks_512"] - ea_blocks == 0):
                raw = ino["block"][:ino["size"]]
                rec["link_kind"] = "fast"
            else:
                raw = b"".join(self.read_content(ino, 4096))
                rec["link_kind"] = "inline" if ino["flags"] & FL_INLINE else "slow"
            rec["target_bytes_hex"] = raw.hex()
            return raw.decode("utf-8", "replace")
        except Stop as exc:
            rec.setdefault("problems", []).append(f"link target not read: {exc}")
            return None

    # --- second pass: contents
    def contents(self):
        for rec in self.res["entries"]:
            ino = rec["_ino"]
            if ino["type"] != "file":
                continue
            if rec.get("encrypted"):
                rec["content"] = "not read (encrypted)"
                continue
            n = ino["inode"]
            if n in self.content_cache:
                rec.update(self.content_cache[n])
                continue
            h = hashlib.sha256()
            keep = (self.extract_to is not None and ino["size"] <= MAX_EXTRACT_FILE
                    and len(self.res["extracted"]) < MAX_EXTRACT_FILES
                    and self.extracted_bytes + ino["size"] <= MAX_EXTRACT_BYTES)
            buf = bytearray() if keep else None
            try:
                for chunk in self.read_content(ino, ino["size"]):
                    h.update(chunk)
                    if keep:
                        buf += chunk
            except Stop as exc:
                out = {"content": f"not read: {exc}"}
                self.problem(f"{rec['path']}: content not read: {exc}")
                self.content_cache[n] = out
                rec.update(out)
                continue
            out = {"sha256": h.hexdigest(), "content": "read"}
            if ino.get("sparse"):
                out["sparse"] = "holes or unwritten extents were read as zeros"
                self.res["sparse_files"] += 1
            if keep:
                stored = self.extract_to(bytes(buf), len(self.res["extracted"]) + 1)
                self.extracted_bytes += ino["size"]
                out["extracted"] = stored
                self.res["extracted"].append({"path": rec["path"], "inode": n, "stored_as": stored,
                                              "size": ino["size"], "sha256": out["sha256"]})
            elif self.extract_to is not None:
                out["extracted"] = "not extracted (extraction limit reached)"
            self.content_cache[n] = out
            rec.update(out)


def read_volume(reader, base: int = 0, extract_to=None, now=None) -> dict:
    """Read one ext2/3/4 volume. `extract_to(data, n) -> stored name` saves an extracted file (None: no extraction).
    Never raises for image content."""
    vol = Volume(reader, base, now, extract_to)
    try:
        res = vol.run()
    except Stop as exc:
        vol.problem(str(exc))
        res = vol.res
        if not res["error"]:
            res["error"] = str(exc)
    except STOPS as exc:
        vol.step("ext volume", exc)
        res = vol.res
    for e in res["entries"]:
        e.pop("_ino", None)
    files = [e for e in res["entries"] if e["type"] == "file"]
    res["counts"] = {"entries": len(res["entries"]), "files": len(files),
                     "folders": sum(e["type"] == "folder" for e in res["entries"]),
                     "links": sum(e["type"] == "symbolic link" for e in res["entries"]),
                     "deleted_leftovers": len(res["deleted"])}
    if res["sb"] and res["sb"].get("usable") and not res["error"]:
        res["ok"] = not res["incomplete_steps"]
        if not res["ok"]:
            res["error"] = "not every step finished: " + "; ".join(f"{s['step']} ({s['reason']})"
                                                                    for s in res["incomplete_steps"])
    return res
