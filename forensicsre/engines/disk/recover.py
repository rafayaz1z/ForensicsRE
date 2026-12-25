"""Deleted file recovery (GUI v2 round 3, item 3), standard library, read only.

Analogy: a deleted file is a crossed-out line in a library's card index. The card (directory entry, MFT record or
inode) may still say where the book stood; the shelf space is marked free. We go to that shelf and copy what stands
there now, but only when the index still says the space is free: if another book was put there, we say so and copy
nothing. What we copy may still be another book that was put there and taken away again: a recovered file is
"recovered, possibly overwritten", never "the original".

Per file system, what is proven and what is refused:
  * FAT12/16/32: a deleted entry keeps its first cluster and its size; the FAT chain is cleared. We take the clusters
    one after another from the first cluster (the contiguous rule Sleuth Kit also uses for deleted FAT files), and
    only when every one of them is free in the FAT now. A cluster in use, or one beyond the part of the FAT that was
    read, refuses the file. Confidence low: the file may have been fragmented, and the first character of its
    short name is lost.
  * NTFS: a record marked not in use that still holds its name, and whose $DATA is still in the record. Resident
    content (inside the record) is recovered with confidence medium: the record was not reused. Non-resident
    content is read along its data runs, only when every cluster is free in $Bitmap now (confidence low).
    Compressed, encrypted, or runs past the volume: refused with the reason.
  * ext2/3/4: a leftover directory entry whose inode is marked deleted (links 0) and still holds a size and a block
    map or extent tree; every block must be free in its group's block bitmap. ext4 usually clears the extent tree
    and the size when a file is deleted: then the file is "not recoverable here" and the reason is given.
No result is written to the evidence: callers get the bytes and write them into the case work folder.
"""
from __future__ import annotations

import hashlib

from . import ext4, fat, ntfs
from .reader import Damaged, ReadLimit, TimeUp

STOPS = (Damaged, ReadLimit, TimeUp)
MAX_FILE = 256 * 1024 * 1024          # bytes per recovered file
RECOVERED = "recovered, possibly overwritten"
EXTRACTED = "extracted (live file)"
NOT_RECOVERED = "not recovered"
NOT_HERE = "not recoverable here"
HONESTY = ("The bytes now in the space the deleted file last used. They may have been overwritten by other data and "
           "freed again; this is not proof that they are the file's original content.")


def _result(state, why, confidence=None, data=None, **more):
    r = {"state": state, "why": why, "confidence": confidence, **more}
    if data is not None:
        r.update(size=len(data), sha256=hashlib.sha256(data).hexdigest(), honesty=HONESTY)
        r["_data"] = data
    return r


def _reason(exc) -> str:
    return f"{type(exc).__name__}: {exc}"


# ------------------------------------------------------------------------------------------------------------ FAT
class FatVolume:
    """The boot sector and the first FAT of one volume, read fresh from the evidence (not from the listing)."""

    def __init__(self, reader, base):
        self.vol = fat.Volume(reader, base)
        self.error = self.vol.load()

    def recover(self, entry: dict) -> dict:
        v = self.vol
        if self.error:
            return _result(NOT_HERE, f"the FAT volume could not be read again: {self.error}")
        if not entry.get("deleted"):
            return _result(NOT_HERE, "this entry is not deleted (live files are extracted by the analysis)")
        if entry.get("is_dir"):
            return _result(NOT_HERE, "a deleted folder: its entries are listed when the folder is still reachable")
        size, first = entry.get("size"), entry.get("first_cluster")
        if not isinstance(size, int) or not isinstance(first, int):
            return _result(NOT_HERE, "the listing has no size or first cluster for this entry")
        if size == 0:
            return _result(NOT_HERE, "size 0: there is no content to recover")
        if size > MAX_FILE:
            return _result(NOT_HERE, f"larger than the per-file limit of {MAX_FILE:,} bytes")
        if not 2 <= first <= v.max_cluster:
            return _result(NOT_HERE, f"first cluster {first} is outside the volume (2 to {v.max_cluster})")
        need = (size + v.cluster_size - 1) // v.cluster_size
        run = list(range(first, first + need))
        if run[-1] > v.max_cluster:
            return _result(NOT_HERE, f"the {need} clusters from cluster {first} run past the end of the volume")
        unknown = [c for c in run if v.entry(v.fat, c) is None]
        if unknown:
            return _result(NOT_HERE, f"cluster {unknown[0]} is beyond the part of the FAT that was read, so it cannot "
                                     "be checked whether it is free")
        used = [c for c in run if v.entry(v.fat, c) != 0]
        if used:
            return _result(NOT_RECOVERED, f"{len(used)} of the {need} clusters from cluster {first} are in use by "
                                          f"other data now (first: cluster {used[0]}): the content was overwritten or "
                                          "the file was not stored in one piece", clusters=[first, first + need - 1])
        try:
            data = bytearray()
            for c in run:
                data += v.read(v.cluster_offset(c), v.cluster_size)
        except STOPS as exc:
            return _result(NOT_HERE, f"a cluster could not be read ({_reason(exc)})")
        return _result(RECOVERED, f"{need} free clusters one after another from cluster {first} (the contiguous rule "
                                  "for deleted FAT files); a fragmented file comes back wrong", "low",
                       bytes(data[:size]), clusters=[first, first + need - 1], method="FAT contiguous clusters")

    def extract_live(self, entry: dict) -> dict:
        """A live file's content along its FAT chain (what the analysis does, without its per-volume limits)."""
        v = self.vol
        if self.error:
            return _result(NOT_HERE, f"the FAT volume could not be read again: {self.error}")
        if entry.get("deleted") or entry.get("is_dir"):
            return _result(NOT_HERE, "not a live file (deleted entries are recovered, folders have no content)")
        size, first = entry.get("size"), entry.get("first_cluster")
        if not isinstance(size, int) or not isinstance(first, int):
            return _result(NOT_HERE, "the listing has no size or first cluster for this file")
        if size > MAX_FILE:
            return _result(NOT_HERE, f"larger than the per-file limit of {MAX_FILE:,} bytes")
        if size == 0:
            return _result(EXTRACTED, "an empty file", "high", b"", method="FAT chain")
        try:
            clusters, problem = v.chain(first, entry.get("path") or "file")
            if len(clusters) * v.cluster_size < size:
                return _result(NOT_HERE, f"the FAT chain holds {len(clusters)} cluster(s), too few for {size:,} bytes"
                               + (f" ({problem})" if problem else ""))
            data = bytearray()
            for c in clusters[:(size + v.cluster_size - 1) // v.cluster_size]:
                data += v.read(v.cluster_offset(c), v.cluster_size)
        except STOPS as exc:
            return _result(NOT_HERE, f"a cluster could not be read ({_reason(exc)})")
        return _result(EXTRACTED, f"read along its FAT chain ({len(clusters)} cluster(s) from cluster {first})", "high",
                       bytes(data[:size]), method="FAT chain")


# ----------------------------------------------------------------------------------------------------------- NTFS
class NtfsVolume:
    """The MFT records up to the highest record wanted, and $Bitmap, read fresh from the evidence."""

    def __init__(self, reader, base, max_record):
        self.r, self.base = reader, base
        self.res = ntfs.read_volume(reader, base=base, max_records=max(max_record + 1, 16), contents=False)
        self.by = {r["number"]: r for r in self.res.get("records", []) if isinstance(r.get("number"), int)}
        self.error = self.res.get("error")
        self.bitmap, self.bitmap_problem = None, None
        if not self.error:
            self._bitmap()

    def _bitmap(self):
        bpb = self.res["bpb"]
        cs, clusters = bpb["cluster_size"], bpb["total_sectors"] // bpb["sectors_per_cluster"]
        r6 = self.by.get(6)
        if r6 is None or not r6.get("in_use"):
            self.bitmap_problem = "the $Bitmap record (6) was not read or is not in use"
            return
        pieces = [a for a in r6.get("attributes", []) if a["type"] == "0x80" and not a.get("stream_name")]
        plan, why = ntfs._data_plan(r6, pieces, False, cs, clusters) if pieces else (None, "no $DATA")
        if plan is None:
            self.bitmap_problem = f"$Bitmap could not be read: {why}"
            return
        try:
            out = bytearray()
            for step in plan:
                if step[0] == "bytes":
                    out += step[1]
                elif step[0] == "zeros":
                    out += bytes(step[1])
                else:
                    out += self.r.read(self.base + step[1], step[2])
        except STOPS as exc:
            self.bitmap_problem = f"$Bitmap could not be read ({_reason(exc)})"
            return
        self.bitmap = bytes(out)

    def allocated(self, lcn) -> bool | None:
        if self.bitmap is None or lcn // 8 >= len(self.bitmap):
            return None
        return bool(self.bitmap[lcn // 8] >> (lcn % 8) & 1)

    def recover(self, number: int) -> dict:
        if self.error:
            return _result(NOT_HERE, f"the NTFS volume could not be read again: {self.error}")
        r = self.by.get(number)
        if r is None:
            return _result(NOT_HERE, f"MFT record {number} was not read again")
        if r.get("in_use"):
            return _result(NOT_HERE, f"MFT record {number} is in use now (not a deleted file, or it was reused)")
        if r.get("is_dir"):
            return _result(NOT_HERE, "a deleted folder: its entries are listed, it has no file content")
        if not r.get("names"):
            return _result(NOT_HERE, f"MFT record {number} holds no name any more: it may have been reused")
        bpb = self.res["bpb"]
        cs, clusters = bpb["cluster_size"], bpb["total_sectors"] // bpb["sectors_per_cluster"]
        attrs = [a for a in r.get("attributes", []) if a["type"] == "0x80"]
        pieces = [a for a in attrs if not a.get("stream_name")]
        has_list = any(a["type"] == "0x20" for a in r.get("attributes", []))
        if not pieces:
            return _result(NOT_HERE, "the record holds no unnamed $DATA attribute" +
                           (" (it is in extension records, which are not followed for deleted files)" if has_list else ""))
        plan, notes = ntfs._data_plan(r, pieces, has_list, cs, clusters)
        if plan is None:
            return _result(NOT_HERE, f"the content cannot be read: $DATA {notes}")
        size = sum(len(p[1]) if p[0] == "bytes" else p[-1] for p in plan)
        if size > MAX_FILE:
            return _result(NOT_HERE, f"larger than the per-file limit of {MAX_FILE:,} bytes")
        reads = [p for p in plan if p[0] == "read"]
        if not reads:
            data = b"".join(p[1] if p[0] == "bytes" else bytes(p[1]) for p in plan)
            return _result(RECOVERED, f"the content is resident: it is stored inside MFT record {number}, which is "
                                      "still marked not in use and still holds the name (not reused)", "medium", data,
                           record=number, method="NTFS resident $DATA")
        if self.bitmap is None:
            return _result(NOT_HERE, f"{self.bitmap_problem}, so it cannot be checked whether the clusters were reused")
        used = []
        for _, off, n in reads:
            for lcn in range(off // cs, (off + n + cs - 1) // cs):
                st = self.allocated(lcn)
                if st is None:
                    return _result(NOT_HERE, f"cluster {lcn} is outside $Bitmap, so it cannot be checked")
                if st:
                    used.append(lcn)
        if used:
            return _result(NOT_RECOVERED, f"{len(used)} cluster(s) of its data runs are in use by other data now "
                                          f"(first: cluster {used[0]}): the content was overwritten", record=number)
        try:
            data = bytearray()
            for step in plan:
                data += step[1] if step[0] == "bytes" else bytes(step[1]) if step[0] == "zeros" else \
                    self.r.read(self.base + step[1], step[2])
        except STOPS as exc:
            return _result(NOT_HERE, f"a cluster could not be read ({_reason(exc)})")
        why = "read along the data runs still in MFT record " + str(number) + "; every cluster is free in $Bitmap now"
        if notes:
            why += " (" + "; ".join(notes) + ")"
        return _result(RECOVERED, why, "low", bytes(data), record=number, method="NTFS data runs, clusters free")

    def extract_live(self, number: int) -> dict:
        """A live file's unnamed $DATA, resident or along its data runs (without the analysis's limits)."""
        if self.error:
            return _result(NOT_HERE, f"the NTFS volume could not be read again: {self.error}")
        r = self.by.get(number)
        if r is None or not r.get("in_use") or r.get("is_dir"):
            return _result(NOT_HERE, f"MFT record {number} is not a live file record")
        bpb = self.res["bpb"]
        cs, clusters = bpb["cluster_size"], bpb["total_sectors"] // bpb["sectors_per_cluster"]
        pieces = [a for a in r.get("attributes", []) if a["type"] == "0x80" and not a.get("stream_name")]
        has_list = any(a["type"] == "0x20" for a in r.get("attributes", []))
        if not pieces:
            return _result(NOT_HERE, "the record holds no unnamed $DATA attribute (system records such as $Secure keep "
                                     "their data in named streams)")
        plan, notes = ntfs._data_plan(r, pieces, has_list, cs, clusters)
        if plan is None:
            return _result(NOT_HERE, f"the content cannot be read: $DATA {notes}")
        if sum(len(p[1]) if p[0] == "bytes" else p[-1] for p in plan) > MAX_FILE:
            return _result(NOT_HERE, f"larger than the per-file limit of {MAX_FILE:,} bytes")
        try:
            data = bytearray()
            for step in plan:
                data += step[1] if step[0] == "bytes" else bytes(step[1]) if step[0] == "zeros" else \
                    self.r.read(self.base + step[1], step[2])
        except STOPS as exc:
            return _result(NOT_HERE, f"a cluster could not be read ({_reason(exc)})")
        why = f"the unnamed $DATA of MFT record {number}" + (" (" + "; ".join(notes) + ")" if notes else "")
        return _result(EXTRACTED, why, "high", bytes(data), record=number, method="NTFS $DATA")


# ------------------------------------------------------------------------------------------------------------ ext
class ExtVolume:
    def __init__(self, reader, base):
        self.vol = ext4.Volume(reader, base, None, None)
        self.error = self.vol.load()
        self.bitmaps = {}

    def block_free(self, pb) -> bool | None:
        v, sb = self.vol, self.vol.sb
        rel = pb - sb["first_data_block"]
        if rel < 0:
            return False
        g, bit = divmod(rel, sb["blocks_per_group"])
        if g >= len(v.groups) or v.groups[g].get("block_bitmap") is None:
            return None
        if g not in self.bitmaps:
            try:
                self.bitmaps[g] = v.block(v.groups[g]["block_bitmap"])
            except (ext4.Stop, *STOPS):
                self.bitmaps[g] = None
        bm = self.bitmaps[g]
        if bm is None or bit // 8 >= len(bm):
            return None
        return not bm[bit // 8] >> (bit % 8) & 1

    def recover(self, leftover: dict) -> dict:
        v = self.vol
        if self.error:
            return _result(NOT_HERE, f"the ext volume could not be read again: {self.error}")
        n = leftover.get("inode")
        if not n:
            return _result(NOT_HERE, "the leftover entry's inode number is 0: nothing points to the content")
        try:
            ino = v.inode(n)
        except (ext4.Stop, *STOPS) as exc:
            return _result(NOT_HERE, f"inode {n} could not be read ({exc})")
        if ino["links"] and not ino["times"]["deleted"]["value"]:
            return _result(NOT_HERE, f"inode {n} is in use now (a renamed file or a reused inode): its content "
                                     "belongs to a live file")
        if ino["type"] != "file":
            return _result(NOT_HERE, f"inode {n} is a {ino['type']}, not a regular file")
        if ino["size"] == 0:
            return _result(NOT_HERE, f"inode {n} has size 0: the size was cleared when the file was deleted (ext4 "
                                     "does this), so the length of the content is not known")
        if ino["size"] > MAX_FILE:
            return _result(NOT_HERE, f"larger than the per-file limit of {MAX_FILE:,} bytes")
        if ino["flags"] & ext4.FL_INLINE:
            try:
                data = b"".join(v.read_content(ino, MAX_FILE))
            except (ext4.Stop, *STOPS) as exc:
                return _result(NOT_HERE, f"the inline data could not be read ({exc})")
            return _result(RECOVERED, f"the content is inline: stored inside inode {n}, which is marked deleted and "
                                      "was not reused", "medium", data, inode=n, method="ext inline data")
        try:
            runs = v.block_runs(ino)
        except (ext4.Stop, *STOPS) as exc:
            return _result(NOT_HERE, f"the block map of inode {n} is not usable ({exc}): ext4 clears it when a file is "
                                     "deleted")
        if not runs or not any(pb for _, pb, _ in runs):
            return _result(NOT_HERE, f"the block map of inode {n} is empty: ext4 clears it when a file is deleted")
        used = []
        for _, pb, cnt in runs:
            if pb is None:
                continue
            for b in range(pb, pb + cnt):
                st = self.block_free(b)
                if st is None:
                    return _result(NOT_HERE, f"the block bitmap for block {b} could not be read, so it cannot be "
                                             "checked whether the block was reused")
                if not st:
                    used.append(b)
        if used:
            return _result(NOT_RECOVERED, f"{len(used)} block(s) of inode {n} are in use by other data now (first: "
                                          f"block {used[0]})", inode=n)
        try:
            data = b"".join(v.read_content(ino, MAX_FILE))
        except (ext4.Stop, *STOPS) as exc:
            return _result(NOT_HERE, f"a block could not be read ({exc})")
        return _result(RECOVERED, f"inode {n} is marked deleted but still holds its size and block map, and every "
                                  "block is free in the block bitmap now", "low", data, inode=n,
                       method="ext deleted inode, blocks free")

    def extract_live(self, entry: dict) -> dict:
        """A live file's content by its inode (extents, block map or inline data), without the analysis's limits."""
        v = self.vol
        if self.error:
            return _result(NOT_HERE, f"the ext volume could not be read again: {self.error}")
        n = entry.get("inode")
        if not isinstance(n, int) or n < 1:
            return _result(NOT_HERE, "the listing has no inode number for this file")
        try:
            ino = v.inode(n)
        except (ext4.Stop, *STOPS) as exc:
            return _result(NOT_HERE, f"inode {n} could not be read ({exc})")
        if ino["type"] != "file" or not ino["links"]:
            return _result(NOT_HERE, f"inode {n} is not a live regular file now")
        if ino["size"] > MAX_FILE:
            return _result(NOT_HERE, f"larger than the per-file limit of {MAX_FILE:,} bytes")
        try:
            data = b"".join(v.read_content(ino, MAX_FILE))
        except (ext4.Stop, *STOPS) as exc:
            return _result(NOT_HERE, f"the content could not be read ({exc})")
        if len(data) != ino["size"]:
            return _result(NOT_HERE, f"{len(data):,} of {ino['size']:,} bytes could be read")
        return _result(EXTRACTED, f"read by inode {n}", "high", data, inode=n, method="ext inode")


def public(r: dict) -> dict:
    """A result without the bytes (for work files and custody)."""
    return {k: v for k, v in r.items() if k != "_data"}

