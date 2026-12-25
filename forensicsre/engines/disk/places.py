"""Which file or free space does a byte of a disk image belong to? (branch find-01, for run.py search)

Uses the FAT, NTFS and ext readers of this folder. Every volume gives a list of files with their pieces on the disk and its
own list of used and free blocks. Deleted files are shown as such: their blocks may hold newer data.
"""
from __future__ import annotations

from bisect import bisect_right

from . import ext4, fat, ntfs, partitions
from .reader import Damaged, ReadLimit, TimeUp

MAX_NTFS_RECORDS = 200_000
OUTSIDE = "outside every volume that was read"
FREE = "free space"
FREE_GONE = "free space, where a deleted file was"
SLACK = "after the end of the file (slack)"
OTHER = "in use, but not part of a listed file (folders, tables of the file system)"
UNKNOWN = "used or free not known"


class FileMap:
    """pieces: (offset in the file, offset on the disk or None, length, bytes or None). No disk offset and no bytes: zeros."""

    def __init__(self, path, size, deleted=False, note=""):
        self.path, self.size, self.deleted, self.note = path, size, deleted, note
        self.pieces, self.cover, self.problem, self.record, self.resident = [], [], None, None, False

    def add(self, disk, length, data=None):
        at = self.pieces[-1][0] + self.pieces[-1][2] if self.pieces else 0
        if self.pieces and disk is not None and self.pieces[-1][1] is not None and self.pieces[-1][1] + self.pieces[-1][2] == disk:
            last = self.pieces[-1]
            self.pieces[-1] = (last[0], last[1], last[2] + length, None)
        elif length:
            self.pieces.append((at, disk, length, data))

    @property
    def length(self):
        return self.pieces[-1][0] + self.pieces[-1][2] if self.pieces else 0

    def read(self, reader, start, end) -> bytes:
        out = bytearray()
        for at, disk, length, data in self.pieces:
            a, b = max(at, start), min(at + length, end)
            if a < b:
                out += (data[a - at:b - at] if data is not None else bytes(b - a) if disk is None
                        else reader.read(disk + a - at, b - a))
        return bytes(out)


class Volume:
    def __init__(self, where, base, end, kind):
        self.where, self.base, self.end, self.kind = where, base, end, kind
        self.files, self.problems, self.state_of = [], [], lambda offset: None
        self.time_notes = []                      # NTFS: records whose dates disagree
        self.by_record, self.mft, self.record_size = {}, None, 0      # NTFS: small files by record number, the $MFT itself

    def index(self):
        self.live, self.gone, self.around = [], [], []
        for f in self.files:
            (self.gone if f.deleted else self.live).extend((d, d + n, f, at) for at, d, n, _ in f.pieces if d is not None)
            if not f.deleted:
                self.around.extend((d, d + n, f, None) for d, n in f.cover)
        for rows in (self.live, self.gone, self.around):
            rows.sort(key=lambda r: r[:2])
        self.starts = {id(rows): [r[0] for r in rows] for rows in (self.live, self.gone, self.around)}

    def look(self, rows, offset):
        """The piece that starts last before the offset; a few earlier ones too, because pieces can overlap."""
        i = bisect_right(self.starts[id(rows)], offset)
        return next((r for r in reversed(rows[max(0, i - 8):i]) if r[0] <= offset < r[1]), None)

    def place(self, offset) -> dict:
        out = {"volume": self.where, "path": None, "file_offset": None}
        row = self.look(self.live, offset)
        if row:
            f = row[2]
            out.update(path=f.path, file_offset=row[3] + offset - row[0], state="file")
            if f.record == "mft":
                n, small = out["file_offset"] // self.record_size, self.by_record
                if n in small:
                    out.update(path=small[n].path, file_offset=None, mft_record=n, deleted=small[n].deleted,
                               state=("deleted file" if small[n].deleted else "file") + ", inside its MFT record")
            return out
        row = self.look(self.around, offset)
        if row:
            return {**out, "path": row[2].path, "state": SLACK}
        used = self.state_of(offset)
        row = self.look(self.gone, offset)
        if used is False or used is None and row:
            if row:
                return {**out, "path": row[2].path, "file_offset": row[3] + offset - row[0], "deleted": True,
                        "state": FREE_GONE if used is False else "a deleted file was here"}
            return {**out, "state": FREE}
        return {**out, "state": OTHER if used else UNKNOWN}


def _fat(reader, vol):
    v = fat.Volume(reader, vol.base)
    res = v.run()
    if not res["ok"]:
        vol.problems.append(res["error"])
    if not hasattr(v, "fat") or not hasattr(v, "max_cluster"):
        return
    cs, first = v.cluster_size, v.cluster_offset(2)
    for rec in res["files"] + res["deleted"]:
        if rec["is_dir"]:
            continue
        f = FileMap(rec["path"], rec["size"], rec["deleted"])
        if rec["deleted"]:
            clusters = rec["recovery"].get("clusters") or []
            if rec["size"] and not clusters:
                f.problem = rec["recovery"]["why"]
        elif rec["first_cluster"] >= 2:
            clusters = v.chain(rec["first_cluster"], rec["path"])[0]
            f.problem = rec.get("chain_problem")
        else:
            clusters = []
        left = rec["size"]
        for c in clusters:
            at = vol.base + v.cluster_offset(c)
            f.cover.append((at, cs))
            f.add(at, min(cs, left))
            left -= min(cs, left)
        vol.files.append(f)

    def state(offset):
        c = (offset - vol.base - first) // cs + 2
        if c < 2:
            return True
        entry = v.entry(v.fat, c) if c <= v.max_cluster else None
        return None if entry is None else entry != 0
    vol.state_of = state


def _ntfs(reader, vol):
    res = ntfs.read_volume(reader, vol.base, max_records=MAX_NTFS_RECORDS, contents=False)
    if not res["ok"]:
        vol.problems.append(res["error"])
    if not res["records"]:
        return
    vol.time_notes = res["time_notes"]
    bpb = res["bpb"]
    cs, clusters = bpb["cluster_size"], bpb["total_sectors"] // bpb["sectors_per_cluster"]
    if len(res["records"]) >= MAX_NTFS_RECORDS:
        vol.problems.append(f"only the first {MAX_NTFS_RECORDS:,} MFT records were read")
    ext, bitmap, vol.record_size = {}, None, bpb["record_size"]
    good = ("in use", "not in use (deleted or free)")
    for r in res["records"]:
        if r.get("base_record") and r.get("state") in good:
            ext.setdefault(r["base_record"], []).append(r)
    for r in res["records"]:
        if r.get("state") not in good or r.get("base_record") or not r.get("fn"):
            continue
        path = r.get("path") or r.get("path_partial") or f"<record {r['number']}>/{r['names'][0]}"
        attrs = [a for x in [r] + ext.get(r["number"], []) for a in x.get("attributes", []) if a["type"] == "0x80"]
        has_list = any(a["type"] == "0x20" for a in r["attributes"])
        for stream in sorted({a.get("stream_name") or "" for a in attrs}):
            pieces = [a for a in attrs if (a.get("stream_name") or "") == stream]
            f = FileMap(path + (f":{stream}" if stream else ""), pieces[0].get("size") or 0, not r["in_use"])
            if stream and pieces[0]["resident"]:
                f.problem = "a small named stream; it is searched as part of the MFT only"
                plan = None
            else:
                plan, why = ntfs._data_plan(r, pieces, has_list, cs, clusters)
                f.problem = None if plan is not None else why
            f.cover = [(vol.base + lcn * cs, n * cs) for a in pieces for lcn, n in a.get("runs") or [] if lcn is not None]
            for step in plan or []:
                if step[0] == "bytes":
                    f.add(None, len(step[1]), step[1])
                    f.resident = True
                    vol.by_record[r["number"]] = f
                elif step[0] == "zeros":
                    f.add(None, step[1])
                else:
                    f.add(vol.base + step[1], step[2])
            if r["number"] == 0 and not stream:
                f.record, vol.mft = "mft", f
            if r["number"] == 6 and not stream:
                bitmap = f
            vol.files.append(f)
    if bitmap and bitmap.length:
        bits = bitmap.read(reader, 0, min(bitmap.length, clusters // 8 + 1))

        def state(offset):
            c = (offset - vol.base) // cs
            return bool(bits[c >> 3] >> (c & 7) & 1) if c >> 3 < len(bits) else None
        vol.state_of = state


class _Ext(ext4.Volume):
    """The ext reader without its second pass (hashing every file), keeping what the block bitmaps need."""
    def parse_group(self, g, d):
        grp = super().parse_group(g, d)
        hi = self.sb["is_64bit"] and len(d) >= 64
        grp["bitmap"] = int.from_bytes(d[0:4], "little") | (int.from_bytes(d[0x20:0x24], "little") << 32 if hi else 0)
        return grp

    def contents(self):
        pass


def _ext(reader, vol):
    v = _Ext(reader, vol.base, None, None)
    res = v.run()
    problems = [res["error"]] if res["error"] else [f"{s['step']}: {s['reason']}" for s in res["incomplete_steps"]]
    vol.problems += problems
    if not v.groups:
        return
    bs, sb, seen = v.bs, v.sb, set()
    for rec in res["entries"]:
        ino = rec["_ino"]
        if ino["type"] != "file" or ino["inode"] in seen:
            continue
        seen.add(ino["inode"])
        f = FileMap(rec["path"], ino["size"])
        if rec.get("encrypted"):
            f.problem = "encrypted"
        try:
            if ino["flags"] & ext4.FL_INLINE:
                f.add(None, ino["size"], v.inline_data(ino)[:ino["size"]])
            else:
                for logical, physical, count in sorted(v.block_runs(ino)):
                    if logical * bs > f.length:
                        f.add(None, logical * bs - f.length)
                    take = min(count * bs, ino["size"] - f.length)
                    f.add(None if physical is None else vol.base + physical * bs, take)
                    if physical is not None:
                        f.cover.append((vol.base + physical * bs, count * bs))
                if f.length < ino["size"]:
                    f.add(None, ino["size"] - f.length)
        except ext4.Stop as exc:
            f.problem = str(exc)
        vol.files.append(f)
    bitmaps, per = {}, sb["blocks_per_group"]

    def state(offset):
        block = (offset - vol.base) // bs
        g, bit = divmod(block - sb["first_data_block"], per)
        if g < 0 or g >= len(v.groups):
            return True if g < 0 else None
        if g not in bitmaps:
            grp = v.groups[g]
            try:                                              # flag 2: the bitmap was never written, nearly all is free
                bitmaps[g] = None if grp["flags"] & 2 else v.block(grp["bitmap"])
            except (ext4.Stop, Damaged):
                bitmaps[g] = b""
        bits = bitmaps[g]
        if bits is None:
            return False
        return bool(bits[bit >> 3] >> (bit & 7) & 1) if bit >> 3 < len(bits) else None
    vol.state_of = state


def map_image(reader) -> tuple:
    """(volumes, notes) of a disk or volume image. Never raises for what is in the image, only TimeUp."""
    result, notes, starts = partitions.analyze_image(reader), [], []
    ss = reader.sector_size
    for s in result["incomplete_steps"]:
        notes.append(f"partition tables: {s['step']} ({s['reason']})")
    for p in result["partitions"]:
        starts.append((f"partition {p['table']} {p['index']}", p["start"] * ss, min(reader.size, (p["end"] + 1) * ss)))
    if not starts:
        starts = [("the whole image", 0, reader.size)]
    volumes = []
    for where, base, end in starts:
        if base + 2048 > min(end, reader.size):
            continue
        try:
            head = reader.read(base, 2048)
        except Damaged as exc:
            notes.append(f"{where}: {exc}")
            continue
        for kind, fits, load in (("ext", ext4.looks_like_ext(head[1024:]), _ext), ("NTFS", ntfs.looks_like_ntfs(head[:512]), _ntfs),
                                 ("FAT", fat.looks_like_fat(head[:512]), _fat)):
            if not fits:
                continue
            vol = Volume(where, base, end, kind)
            try:
                load(reader, vol)
            except (Damaged, ReadLimit) as exc:
                vol.problems.append(str(exc) or type(exc).__name__)
            vol.index()
            volumes.append(vol)
            break
        else:
            notes.append(f"{where}: no FAT, NTFS or ext file system was found there, so hits show only their offset")
    return volumes, notes


def place(volumes, offset) -> dict:
    vol = next((v for v in volumes if v.base <= offset < v.end), None)
    return vol.place(offset) if vol else {"volume": None, "path": None, "file_offset": None, "state": OUTSIDE}


__all__ = ["FileMap", "TimeUp", "Volume", "map_image", "place"]
