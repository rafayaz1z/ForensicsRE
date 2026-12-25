"""FAT12 / FAT16 / FAT32 reader (Stage 4b), our own code, standard library only, read only.

Analogy: a library card catalogue (directories) and a chain of "continued on page N" notes (the FAT). We read the
catalogue, follow every chain with a list of pages already visited (a chain that comes back to a page is a loop; two
chains that use the same page are cross-linked), and read the cards of removed books too (first byte 0xE5). For a
removed book we only say where its pages probably were, and how sure that guess is.

Rules (as for the partition tables):
  * every read goes through ImageReader (rb only, bounds, read budget, time budget); the image is never written;
  * fixed limits: FAT bytes read per copy, entries per volume, directory depth, chain length, extracted bytes;
  * a step that does not finish (time, read limit, outside the image, a limit) is listed in incomplete_steps, and
    everything that needs it is "not evaluated"; nothing is guessed after a stop;
  * the wording states what the structure shows, never a cause.
"""
from __future__ import annotations

import hashlib
import struct
from datetime import datetime

from .reader import Damaged, ReadLimit, TimeUp

MAX_FAT_BYTES = 16 * 1024 * 1024        # bytes read per FAT copy
MAX_ENTRIES = 100_000                    # directory entries per volume
MAX_DEPTH = 32                           # directory nesting
MAX_DIR_BYTES = 4 * 1024 * 1024          # bytes of one directory
MAX_EXTRACT_FILES = 500
MAX_EXTRACT_BYTES = 64 * 1024 * 1024     # bytes extracted per volume
MAX_FREE_RUNS = 10_000                   # runs of free clusters listed for carving (2026-12-14b)
MAX_LIST = 200                           # items listed per finding
FAT_TYPES = {0x01, 0x04, 0x06, 0x0B, 0x0C, 0x0E, 0x11, 0x14, 0x16, 0x1B, 0x1C, 0x1E}
ATTR_RO, ATTR_HIDDEN, ATTR_SYSTEM, ATTR_VOLUME, ATTR_DIR, ATTR_ARCHIVE, ATTR_LFN = 1, 2, 4, 8, 16, 32, 0x0F
STOPS = (Damaged, ReadLimit, TimeUp)


def _reason(exc) -> str:
    if isinstance(exc, TimeUp):
        return "time limit"
    if isinstance(exc, ReadLimit):
        return "read limit"
    return f"outside the image or damaged: {exc}"


# ----- boot sector ----------------------------------------------------------------------------------------------
def parse_boot(b: bytes) -> dict:
    """BPB fields and problems of a FAT boot sector (512 bytes). Never raises for content."""
    u8 = lambda o: b[o]                                    # noqa: E731
    u16 = lambda o: struct.unpack_from("<H", b, o)[0]      # noqa: E731
    u32 = lambda o: struct.unpack_from("<I", b, o)[0]      # noqa: E731
    bpb = {"jump": b[0:3].hex(), "oem": b[3:11].decode("latin-1"), "bytes_per_sector": u16(11),
           "sectors_per_cluster": u8(13), "reserved_sectors": u16(14), "fats": u8(16), "root_entries": u16(17),
           "total_sectors_16": u16(19), "media": f"0x{u8(21):02X}", "fat_size_16": u16(22),
           "hidden_sectors": u32(28), "total_sectors_32": u32(32), "signature_ok": b[510:512] == b"\x55\xaa",
           "problems": [], "notes": []}
    p = bpb["problems"]
    if not ((b[0] == 0xEB and b[2] == 0x90) or b[0] == 0xE9):
        p.append(f"no jump instruction at the start (bytes {b[0:3].hex(' ')})")
    if not bpb["signature_ok"]:
        p.append("no 55 AA signature at the end of the boot sector")
    bps, spc = bpb["bytes_per_sector"], bpb["sectors_per_cluster"]
    if bps not in (512, 1024, 2048, 4096):
        p.append(f"bytes per sector {bps} is not 512, 1024, 2048 or 4096")
    if spc == 0 or spc & (spc - 1) or spc > 128:
        p.append(f"sectors per cluster {spc} is not a power of two from 1 to 128")
    if bpb["reserved_sectors"] == 0:
        p.append("reserved sector count is 0")
    if not 1 <= bpb["fats"] <= 4:
        p.append(f"number of FATs {bpb['fats']} is not 1 to 4")
    fat32 = bpb["fat_size_16"] == 0
    bpb["fat_size"] = u32(36) if fat32 else bpb["fat_size_16"]
    bpb["total_sectors"] = bpb["total_sectors_16"] or bpb["total_sectors_32"]
    if fat32:
        bpb.update({"ext_flags": u16(40), "fs_version": u16(42), "root_cluster": u32(44), "fsinfo_sector": u16(48),
                    "backup_boot_sector": u16(50)})
        o = 64
    else:
        bpb["root_cluster"] = None
        o = 36
    bpb["drive_number"] = f"0x{b[o]:02X}"
    bpb["boot_signature"] = f"0x{b[o + 2]:02X}"
    if b[o + 2] in (0x28, 0x29):
        bpb["serial"] = f"{struct.unpack_from('<I', b, o + 3)[0]:08X}"
        bpb["serial"] = bpb["serial"][:4] + "-" + bpb["serial"][4:]
        bpb["label"] = b[o + 7:o + 18].decode("cp437").rstrip(" ")
        bpb["fs_type_text"] = b[o + 18:o + 26].decode("latin-1").rstrip(" ")
    else:
        bpb["serial"] = bpb["label"] = bpb["fs_type_text"] = None
    if bpb["fat_size"] == 0:
        p.append("FAT size is 0")
    if bpb["total_sectors"] == 0:
        p.append("total sector count is 0")
    if not fat32 and bpb["root_entries"] == 0:
        p.append("FAT12/16 boot sector with 0 root directory entries")
    if p and any(x.startswith(("bytes per sector", "sectors per cluster", "number of FATs", "FAT size", "total sector",
                               "reserved sector")) for x in p):
        bpb["usable"] = False
        return bpb
    bpb["usable"] = True
    root_sectors = (bpb["root_entries"] * 32 + bps - 1) // bps
    first_data = bpb["reserved_sectors"] + bpb["fats"] * bpb["fat_size"] + root_sectors
    bpb["root_dir_sectors"] = root_sectors
    bpb["first_data_sector"] = first_data
    data_sectors = bpb["total_sectors"] - first_data
    if data_sectors <= 0:
        p.append("the FATs and the root directory take more sectors than the volume has")
        bpb["usable"] = False
        return bpb
    clusters = data_sectors // spc
    bpb["clusters"] = clusters
    bpb["type"] = "FAT12" if clusters < 4085 else "FAT16" if clusters < 65525 else "FAT32"
    if fat32 and bpb["type"] != "FAT32":
        bpb["notes"].append(f"the boot sector has the FAT32 layout with {clusters} clusters; by the cluster-count rule "
                            f"of the FAT specification that count is {bpb['type']}; read as FAT32, the layout the "
                            "sector uses (mkfs.fat makes such volumes, for example with 4,096-byte sectors)")
        bpb["type"] = "FAT32"
    if not fat32 and bpb["type"] == "FAT32":
        p.append(f"the boot sector has the FAT12/16 layout but its {clusters} clusters would make it FAT32; read "
                 "as FAT16")
        bpb["type"] = "FAT16"
    bits = {"FAT12": 12, "FAT16": 16, "FAT32": 32}[bpb["type"]]
    need = ((clusters + 2) * bits + 7) // 8
    if need > bpb["fat_size"] * bps:
        p.append(f"the FAT ({bpb['fat_size'] * bps} bytes) is too small for {clusters} clusters ({need} bytes); "
                 "clusters beyond it are treated as outside the FAT")
    if bpb["fs_type_text"] and bpb["fs_type_text"].startswith("FAT") and bpb["fs_type_text"] not in (bpb["type"],
                                                                                                    "FAT"):
        p.append(f"the type text in the boot sector says {bpb['fs_type_text']!r}; the cluster count gives "
                 f"{bpb['type']}")
    return bpb


def looks_like_fat(b: bytes) -> bool:
    if len(b) < 512 or b[510:512] != b"\x55\xaa":
        return False
    bpb = parse_boot(b[:512])
    return bpb["usable"] and not [x for x in bpb["problems"] if x.startswith("no jump")]


# ----- dates and names --------------------------------------------------------------------------------------------
def decode_dt(date: int, time: int | None = None, tenths: int = 0) -> dict:
    """FAT date/time (local time, no time zone). {"text", "value" (datetime or None), "state"}: set, not set, invalid."""
    if date == 0 and not time:
        return {"text": "not set", "value": None, "state": "not set"}
    y, mo, d = 1980 + (date >> 9), (date >> 5) & 15, date & 31
    h, mi, s = (0, 0, 0) if time is None else (time >> 11, (time >> 5) & 63, (time & 31) * 2)
    s_extra = tenths // 100 if tenths < 200 else 0
    raw = f"{y:04d}-{mo:02d}-{d:02d}" + ("" if time is None else f" {h:02d}:{mi:02d}:{s + s_extra:02d}")
    try:
        value = datetime(y, mo, d, h, mi, s + s_extra)
    except ValueError:
        return {"text": raw + " (impossible value)", "value": None, "state": "invalid", "raw": raw}
    return {"text": raw, "value": value, "state": "set"}


def lfn_checksum(short11: bytes) -> int:
    s = 0
    for c in short11:
        s = (((s & 1) << 7) + (s >> 1) + c) & 0xFF
    return s


def short_name(raw11: bytes, deleted: bool) -> str:
    first = raw11[:1]
    if deleted:
        first = b"?"
    elif first == b"\x05":
        first = b"\xe5"
    raw = first + raw11[1:]
    base, ext = raw[:8].decode("cp437").rstrip(" "), raw[8:11].decode("cp437").rstrip(" ")
    return base + ("." + ext if ext else "")


def lfn_part(e: bytes) -> str:
    raw = e[1:11] + e[14:26] + e[28:32]
    chars = raw.decode("utf-16-le", errors="surrogatepass")
    return chars


# ----- the volume -------------------------------------------------------------------------------------------------
class Volume:
    """One FAT volume at byte offset `base` of the image, read through `reader`."""

    def __init__(self, reader, base: int = 0, now: datetime | None = None):
        self.r, self.base = reader, base
        self.now = now or datetime.now()
        self.res = {"base": base, "bpb": None, "type": None, "ok": False, "error": None, "incomplete_steps": [],
                    "files": [], "deleted": [], "dirs": 0, "fat_compare": None, "chain_problems": [],
                    "cross_links": [], "lfn_problems": [], "time_anomalies": [], "dir_loops": [], "warnings": [],
                    "volume_label_entry": None, "extracted": [], "free_clusters": None}
        self.owner = {}

    def step(self, name, exc):
        self.res["incomplete_steps"].append({"step": name, "reason": _reason(exc)})

    def read(self, off, n):
        return self.r.read(self.base + off, n)

    # FAT access -----------------------------------------------------------------------------------------------
    def entry(self, fat: bytes, n: int):
        t = self.type
        if t == "FAT12":
            o = n + n // 2
            if o + 2 > len(fat):
                return None
            v = struct.unpack_from("<H", fat, o)[0]
            return v >> 4 if n & 1 else v & 0xFFF
        if t == "FAT16":
            return struct.unpack_from("<H", fat, 2 * n)[0] if 2 * n + 2 <= len(fat) else None
        return struct.unpack_from("<I", fat, 4 * n)[0] & 0x0FFFFFFF if 4 * n + 4 <= len(fat) else None

    def eoc(self, v):
        return v >= {"FAT12": 0xFF8, "FAT16": 0xFFF8, "FAT32": 0x0FFFFFF8}[self.type]

    def bad(self, v):
        return v == {"FAT12": 0xFF7, "FAT16": 0xFFF7, "FAT32": 0x0FFFFFF7}[self.type]

    def chain(self, start: int, owner: str):
        """(clusters, problem or None). Loop, out-of-range, free and bad entries stop the chain; shared clusters are
        recorded as cross-links (the chain is still followed)."""
        out, seen, c = [], set(), start
        limit = self.max_cluster - 1
        while True:
            if len(out) % 4096 == 0:
                self.r.check_time()
            if not 2 <= c <= self.max_cluster:
                return out, f"cluster {c} is outside the volume (2 to {self.max_cluster})"
            if c in seen:
                return out, f"loop: cluster {c} comes again after {len(out)} clusters"
            if len(out) > limit:
                return out, "chain longer than the number of clusters"
            seen.add(c)
            out.append(c)
            prev = self.owner.get(c)
            if prev is not None and prev != owner:
                if len(self.res["cross_links"]) < MAX_LIST:
                    self.res["cross_links"].append({"cluster": c, "first": prev, "second": owner})
            else:
                self.owner[c] = owner
            v = self.entry(self.fat, c)
            if v is None:
                return out, f"cluster {c} is outside the FAT that was read"
            if self.eoc(v):
                return out, None
            if v == 0:
                return out, f"cluster {c} points to a free entry (the chain is cut)"
            if self.bad(v):
                return out, f"cluster {c} points to a cluster marked bad"
            c = v

    def cluster_offset(self, c):
        b = self.bpb
        return (b["first_data_sector"] + (c - 2) * b["sectors_per_cluster"]) * b["bytes_per_sector"]

    # reading ---------------------------------------------------------------------------------------------------
    def load(self) -> str | None:
        """Read the boot sector and the first FAT (no folders). Returns the error, or None. Used by run() and by
        recovery (engines/disk/recover.py), which checks the FAT of the evidence itself, not the listing."""
        res = self.res
        try:
            boot = self.read(0, 512)
        except STOPS as exc:
            self.step("FAT boot sector", exc)
            res["error"] = "the boot sector could not be read"
            return res["error"]
        bpb = parse_boot(boot)
        res["bpb"] = bpb
        if not bpb["usable"]:
            res["error"] = "the boot sector is not a usable FAT boot sector: " + "; ".join(bpb["problems"])
            return res["error"]
        self.bpb, self.type = bpb, bpb["type"]
        res["type"] = self.type
        self.cluster_size = bpb["bytes_per_sector"] * bpb["sectors_per_cluster"]
        self.max_cluster = bpb["clusters"] + 1
        fat_bytes = bpb["fat_size"] * bpb["bytes_per_sector"]
        img_clusters = (self.r.size - self.base - bpb["first_data_sector"] * bpb["bytes_per_sector"]) // \
            self.cluster_size
        if bpb["clusters"] > max(img_clusters, 0):
            res["warnings"].append(f"the boot sector claims {bpb['clusters']} clusters; the image holds about "
                                   f"{max(img_clusters, 0)} (the image may be a partial copy); clusters beyond the "
                                   "image cannot be read")
        read_bytes = min(fat_bytes, MAX_FAT_BYTES)
        if read_bytes < fat_bytes:
            res["incomplete_steps"].append({"step": "FAT (first copy)", "reason": f"FAT of {fat_bytes} bytes; only "
                                                                                  f"{MAX_FAT_BYTES} bytes read"})
        fat_off = bpb["reserved_sectors"] * bpb["bytes_per_sector"]
        try:
            self.fat = self.read(fat_off, read_bytes)
        except STOPS as exc:
            self.step("FAT (first copy)", exc)
            res["error"] = "the FAT could not be read"
            return res["error"]
        self._fat_place = (fat_off, fat_bytes, read_bytes)
        return None

    def run(self, extract_to=None) -> dict:
        res = self.res
        if self.load():
            return res
        fat_off, fat_bytes, read_bytes = self._fat_place
        self.compare_fats(fat_off, fat_bytes, read_bytes)
        self.count_free()
        try:
            self.walk_root(extract_to)
        except STOPS as exc:
            self.step("directory walk", exc)
        self.check_times()
        shared = {c["first"] for c in res["cross_links"]} | {c["second"] for c in res["cross_links"]}
        for rec in res["files"]:
            if rec["path"] in shared:
                rec["cross_linked"] = True
        for x in res["extracted"]:
            if x["path"] in shared:
                x["note"] = "shares clusters with another file (cross-link); the content as read may belong to it"
        res["dirs_listed"] = res["dirs"]
        res["ok"] = not res["incomplete_steps"]
        if not res["ok"] and not res["error"]:
            res["error"] = "not every step finished: " + "; ".join(f"{s['step']} ({s['reason']})"
                                                                    for s in res["incomplete_steps"])
        return res

    def compare_fats(self, fat_off, fat_bytes, read_bytes):
        n = self.bpb["fats"]
        if n < 2:
            self.res["fat_compare"] = {"state": "only one FAT"}
            return
        try:
            second = self.read(fat_off + fat_bytes, read_bytes)
        except STOPS as exc:
            self.step("FAT (second copy)", exc)
            self.res["fat_compare"] = {"state": "not evaluated"}
            return
        if second == self.fat:
            self.res["fat_compare"] = {"state": "same", "bytes": read_bytes}
            return
        # Compare 4 KiB blocks first; only blocks that differ are compared entry by entry.
        candidates = set()
        block = 4096
        for pos in range(0, read_bytes, block):
            if pos % (block * 256) == 0:
                self.r.check_time()
            if self.fat[pos:pos + block] != second[pos:pos + block]:
                for i in range(pos, min(pos + block, read_bytes)):
                    if self.fat[i] != second[i]:
                        if self.type == "FAT12":
                            candidates.update({(i * 2) // 3, (i * 2) // 3 + 1, max((i * 2) // 3 - 1, 0)})
                        else:
                            candidates.add(i // (2 if self.type == "FAT16" else 4))
        diffs = []
        for c in sorted(candidates):
            a, b = self.entry(self.fat, c), self.entry(second, c)
            if a != b:
                diffs.append({"cluster": c, "fat1": a, "fat2": b})
        self.res["fat_compare"] = {"state": "differ", "entries": len(diffs), "examples": diffs[:20],
                                   "note": "entry count includes the two reserved entries (clusters 0 and 1)"
                                   if any(d["cluster"] < 2 for d in diffs) else None}

    def count_free(self):
        """Free entries among clusters 2..max_cluster that are inside the FAT that was read."""
        last = self.max_cluster + 1
        if self.type == "FAT12":
            free = 0
            for c in range(2, last):
                if c % 65536 == 0:
                    self.r.check_time()
                v = self.entry(self.fat, c)
                if v is None:
                    break
                free += v == 0
        else:
            w = 2 if self.type == "FAT16" else 4
            body = self.fat[2 * w:min(len(self.fat), last * w)]
            body = body[:len(body) - len(body) % w]
            if w == 2:
                free = sum(1 for (v,) in struct.iter_unpack("<H", body) if v == 0)
            else:
                free = sum(1 for (v,) in struct.iter_unpack("<I", body) if v & 0x0FFFFFFF == 0)
        self.res["free_clusters"] = free
        self.free_runs()

    def free_runs(self):
        """Runs of free clusters as volume-relative byte ranges (session 2026-12-14b, for carving): at most
        MAX_FREE_RUNS runs; "free_runs_complete" is False when the list was cut."""
        last = self.max_cluster + 1
        cs = self.bpb["sectors_per_cluster"] * self.bpb["bytes_per_sector"]
        runs, start, complete = [], None, True
        for c in range(2, last + 1):
            if c % 65536 == 0:
                self.r.check_time()
            v = self.entry(self.fat, c) if c < last else None
            if v == 0:
                if start is None:
                    start = c
                continue
            if start is not None:
                if len(runs) >= MAX_FREE_RUNS:
                    complete = False
                    break
                runs.append({"offset": self.cluster_offset(start), "bytes": (c - start) * cs})
                start = None
            if v is None:
                break
        self.res["free_runs"] = runs
        self.res["free_runs_complete"] = complete

    # directories -------------------------------------------------------------------------------------------------
    def walk_root(self, extract_to):
        b = self.bpb
        if self.type == "FAT32":
            clusters, problem = self.chain(b["root_cluster"], "/")
            if problem:
                self.res["chain_problems"].append({"path": "/", "problem": problem})
            raw = self.read_clusters(clusters, MAX_DIR_BYTES)
        else:
            off = (b["reserved_sectors"] + b["fats"] * b["fat_size"]) * b["bytes_per_sector"]
            raw = self.read(off, min(b["root_entries"] * 32, MAX_DIR_BYTES))
        self.state = {"entries": 0, "extracted_bytes": 0, "dir_clusters": set()}
        self.walk(raw, "", 0, extract_to)

    def read_clusters(self, clusters, cap):
        out = bytearray()
        for c in clusters:
            if len(out) >= cap:
                break
            out += self.read(self.cluster_offset(c), self.cluster_size)
        return bytes(out[:cap])

    def walk(self, raw, path, depth, extract_to):
        lfn, entries = [], []
        for i in range(0, len(raw) - 31, 32):
            e = raw[i:i + 32]
            if e[0] == 0x00:
                break
            self.state["entries"] += 1
            if self.state["entries"] > MAX_ENTRIES:
                self.res["incomplete_steps"].append({"step": "directory walk",
                                                     "reason": f"more than {MAX_ENTRIES} entries"})
                return
            attr = e[11]
            deleted = e[0] == 0xE5
            if attr == ATTR_LFN:
                lfn.append(e)
                continue
            entries.append((e, lfn, deleted))
            lfn = []
        for e, parts, deleted in entries:
            self.r.check_time()
            self.entry_record(e, parts, deleted, path, depth, extract_to)

    def long_name(self, short11, parts, deleted, path):
        """The long name from the LFN entries before a short entry, or None. Checks the checksum and the order."""
        parts = [p for p in parts if (p[0] == 0xE5) == deleted]     # orphan parts of the other kind are not used
        if not parts:
            return None
        if deleted:
            return self.deleted_long_name(short11, parts, path)
        chk = lfn_checksum(short11)
        bad = [p for p in parts if p[13] != chk]
        if bad:
            if len(self.res["lfn_problems"]) < MAX_LIST:
                self.res["lfn_problems"].append({"path": path, "short_name": short_name(short11, deleted),
                                                 "problem": "long-name checksum does not match the short name",
                                                 "deleted": deleted})
            return None
        if not deleted:
            seqs = [p[0] & 0x1F for p in parts]
            if not parts[0][0] & 0x40 or seqs != list(range(len(parts), 0, -1)):
                if len(self.res["lfn_problems"]) < MAX_LIST:
                    self.res["lfn_problems"].append({"path": path, "short_name": short_name(short11, deleted),
                                                     "problem": "long-name entries are out of order or incomplete",
                                                     "deleted": deleted})
                return None
        text = "".join(lfn_part(p) for p in reversed(parts))
        return text.split("\x00", 1)[0]

    def deleted_long_name(self, short11, parts, path):
        """A deleted entry's first byte is overwritten (0xE5), so its long-name checksum cannot be compared directly.
        The checksum is one-to-one in that first byte, so the byte it implies is computed; the long name is used only
        when all parts carry the same checksum and the implied first byte equals the long name's first letter in
        upper case (ASCII names only; other names are not used)."""
        sums = {p[13] for p in parts}
        text = "".join(lfn_part(p) for p in reversed(parts)).split("\x00", 1)[0]
        if len(sums) == 1 and text:
            want = sums.pop()
            first = next(c for c in range(256) if lfn_checksum(bytes([c]) + short11[1:]) == want)
            if text[0].isascii() and chr(first) == text[0].upper():
                return text
        if len(self.res["lfn_problems"]) < MAX_LIST:
            self.res["lfn_problems"].append({"path": path, "short_name": short_name(short11, True),
                                             "problem": "the long name of this deleted entry does not fit its short "
                                                        "name (not used)", "deleted": True})
        return None

    def entry_record(self, e, parts, deleted, path, depth, extract_to):
        attr = e[11]
        if attr & ATTR_VOLUME and not attr & ATTR_DIR:
            if not deleted and self.res["volume_label_entry"] is None and path == "":
                self.res["volume_label_entry"] = e[0:11].decode("cp437").rstrip(" ")
            return
        sn = short_name(e[0:11], deleted)
        if sn in (".", "..") or e[0:11] in (b".          ", b"..         "):
            return
        name = self.long_name(e[0:11], parts, deleted, path) or sn
        full = f"{path}/{name}"
        hi = struct.unpack_from("<H", e, 20)[0] if self.type == "FAT32" else 0
        first = (hi << 16) | struct.unpack_from("<H", e, 26)[0]
        size = struct.unpack_from("<I", e, 28)[0]
        times = {"created": decode_dt(struct.unpack_from("<H", e, 16)[0], struct.unpack_from("<H", e, 14)[0], e[13]),
                 "modified": decode_dt(struct.unpack_from("<H", e, 24)[0], struct.unpack_from("<H", e, 22)[0]),
                 "accessed": decode_dt(struct.unpack_from("<H", e, 18)[0])}
        rec = {"path": full, "name": name, "short_name": sn, "is_dir": bool(attr & ATTR_DIR), "size": size,
               "first_cluster": first, "attributes": attr, "deleted": deleted,
               "times": {k: v["text"] for k, v in times.items()}, "_times": times}
        if deleted:
            rec["recovery"] = self.recovery(first, size, rec["is_dir"])
            if len(self.res["deleted"]) < 10_000:
                self.res["deleted"].append(rec)
            return
        if rec["is_dir"]:
            self.res["dirs"] += 1
            self.res["files"].append(rec)
            if depth + 1 > MAX_DEPTH:
                self.res["incomplete_steps"].append({"step": f"directory {full}", "reason": f"deeper than {MAX_DEPTH}"})
                return
            if first in self.state["dir_clusters"] or first < 2:
                if first >= 2 and len(self.res["dir_loops"]) < MAX_LIST:
                    self.res["dir_loops"].append({"path": full, "cluster": first})
                return
            self.state["dir_clusters"].add(first)
            clusters, problem = self.chain(first, full)
            if problem:
                self.res["chain_problems"].append({"path": full, "problem": problem})
            try:
                raw = self.read_clusters(clusters, MAX_DIR_BYTES)
            except Damaged as exc:
                self.step(f"directory {full}", exc)
                return
            self.walk(raw, full, depth + 1, extract_to)
            return
        self.res["files"].append(rec)
        if first < 2:
            if size:
                rec["chain_problem"] = "size above 0 but no first cluster"
            return
        clusters, problem = self.chain(first, full)
        rec["clusters"] = len(clusters)
        need = (size + self.cluster_size - 1) // self.cluster_size
        if problem:
            rec["chain_problem"] = problem
            self.res["chain_problems"].append({"path": full, "problem": problem})
        elif len(clusters) != need:
            rec["chain_problem"] = f"the chain has {len(clusters)} clusters; the size needs {need}"
            self.res["chain_problems"].append({"path": full, "problem": rec["chain_problem"]})
        rec["fragmented"] = any(b != a + 1 for a, b in zip(clusters, clusters[1:]))
        if extract_to is not None and "chain_problem" not in rec:
            self.extract(rec, clusters, size, extract_to)

    def recovery(self, first, size, is_dir):
        """Where a deleted file's data probably was: the contiguous guess from its first cluster. Low confidence."""
        if is_dir:
            return {"state": "not attempted", "confidence": None, "why": "deleted folder: its entries are listed "
                                                                        "only if the folder is still reachable"}
        if size == 0:
            return {"state": "nothing to recover", "confidence": None, "why": "size 0"}
        if first < 2 or first > self.max_cluster:
            return {"state": "not possible", "confidence": None, "why": f"first cluster {first} is outside the volume"}
        need = (size + self.cluster_size - 1) // self.cluster_size
        run = list(range(first, first + need))
        if run[-1] > self.max_cluster:
            return {"state": "not possible", "confidence": None, "why": "the guessed clusters run past the volume"}
        used = [c for c in run if self.entry(self.fat, c) not in (0, None)]
        if used:
            return {"state": "not possible", "confidence": None,
                    "why": f"{len(used)} of the {need} guessed clusters are now allocated to other data"}
        return {"state": "possible", "confidence": "low", "clusters": run,
                "why": "guess: the file's clusters were one after another from its first cluster, and they are "
                       "unallocated now; the content may have been overwritten or the file may have been fragmented"}

    def extract(self, rec, clusters, size, extract_to):
        st = self.state
        if len(self.res["extracted"]) >= MAX_EXTRACT_FILES or st["extracted_bytes"] + size > MAX_EXTRACT_BYTES:
            rec["extracted"] = "not extracted (extraction limit reached)"
            return
        data = bytearray()
        try:
            for c in clusters:
                data += self.read(self.cluster_offset(c), self.cluster_size)
                if len(data) >= size:
                    break
        except Damaged as exc:
            rec["extracted"] = f"not extracted (a cluster is outside the image: {exc})"
            return
        data = bytes(data[:size])
        st["extracted_bytes"] += size
        digest = hashlib.sha256(data).hexdigest()
        stored = extract_to(data, len(self.res["extracted"]) + 1)
        rec["extracted"] = stored
        rec["sha256"] = digest
        self.res["extracted"].append({"path": rec["path"], "stored_as": stored, "size": size, "sha256": digest})

    def check_times(self):
        out = self.res["time_anomalies"]
        for rec in self.res["files"] + self.res["deleted"]:
            t = rec["_times"]
            problems = []
            for k, v in t.items():
                if v["state"] == "invalid":
                    problems.append(f"{k} time is an impossible value ({v['raw']})")
                elif v["value"] is not None and v["value"] > self.now:
                    problems.append(f"{k} time {v['text']} is after the analysis time")
            c, m = t["created"]["value"], t["modified"]["value"]
            if c and m and m < c:
                problems.append(f"modified {t['modified']['text']} is before created {t['created']['text']}")
            if problems and len(out) < MAX_LIST:
                out.append({"path": rec["path"], "deleted": rec["deleted"], "problems": problems})

    def listing(self) -> list:
        rows = []
        for rec in self.res["files"] + self.res["deleted"]:
            rows.append({k: v for k, v in rec.items() if k != "_times"})
        return rows


def read_volume(reader, base=0, extract_to=None, now=None) -> dict:
    """Read one FAT volume. `extract_to(data, n) -> stored name` saves an extracted file (or None: no extraction).
    Returns the result dictionary with a "listing" (no internal fields). Never raises for image content."""
    vol = Volume(reader, base, now)
    try:
        res = vol.run(extract_to)
    except STOPS as exc:
        vol.step("FAT volume", exc)
        res = vol.res
    res["listing"] = vol.listing()
    for key in ("files", "deleted"):
        res[key] = [{k: v for k, v in r.items() if k != "_times"} for r in res[key]]
    return res
