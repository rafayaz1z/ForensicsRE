"""NTFS boot sector and MFT record reader (Stage 4, optional task of session 2026-12-13b), standard library, read only.

Analogy: the MFT is the register of every file on the volume; each record is one card, 1,024 bytes, whose last two
bytes of every sector were swapped out for a check number when it was written (the "fixup"). We put the original
bytes back only if every check number matches; a card that fails is listed, never read.

What is read: the boot sector (BPB), the location of the MFT, the first MAX_RECORDS records following the $MFT's own
data runs, each record's header (in use, folder, sequence, hard links, base record), its attributes (resident and
non-resident with their data runs), $STANDARD_INFORMATION and $FILE_NAME times (both kept, compared), names.
Limits: MAX_RECORDS records, 64 attributes per record, 512 data runs per attribute, the reader's read and time budgets.
Never written, never guessed: a step that does not finish is listed in incomplete_steps.
Paths (demo build item 2, 2026-12-14): each $FILE_NAME names its parent folder by record number and sequence number;
build_paths() walks these up to the root folder (record 5) and gives "/folder/name". A parent that was not read, a
reused parent (sequence differs), a parent that is not a folder, a loop or a bad name gives no path, only the known
part and the reason. Folder indexes ($INDEX_ROOT / $INDEX_ALLOCATION) are still not read. max_records (default
MAX_RECORDS) can be raised by the caller up to MAX_RECORDS_ALLOWED.
File contents (owner request 2026-12-14, demo build item 7): read_contents() hashes the unnamed $DATA of every file
record read (resident bytes, or the data runs in VCN order, also from extension records; sparse runs and bytes past
the initialized size are zeros, noted). Compressed and encrypted $DATA, runs that do not cover the file or point past
the end of the volume give "not read" with the reason. Deleted records are hashed with a note (clusters may be
reused), never extracted. Named streams are counted, not read. In-use files are extracted under MAX_EXTRACT_* caps.
"""
from __future__ import annotations

import hashlib
import struct
from datetime import datetime, timedelta, timezone

from .reader import Damaged, ReadLimit, TimeUp

MAX_RECORDS = 200
MAX_RECORDS_ALLOWED = 10_000_000
MAX_PATH_DEPTH = 255
ROOT_RECORD = 5
FIXUP_STRIDE = 512          # the update sequence is per 512 bytes on every NTFS volume, whatever the sector size
MAX_ATTRS = 64
MAX_RUNS = 512
MAX_LIST = 200
# File contents (owner request 2026-12-14, demo build item 7): same extraction caps as ext4.
MAX_EXTRACT_FILES = 500
MAX_EXTRACT_BYTES = 64 * 1024 * 1024
MAX_EXTRACT_FILE = 32 * 1024 * 1024
CHUNK = 1024 * 1024
ATTR_COMPRESSED, ATTR_ENCRYPTED, ATTR_SPARSE = 0x0001, 0x4000, 0x8000
STOPS = (Damaged, ReadLimit, TimeUp)
EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
ATTR_NAMES = {0x10: "$STANDARD_INFORMATION", 0x20: "$ATTRIBUTE_LIST", 0x30: "$FILE_NAME", 0x40: "$OBJECT_ID",
              0x50: "$SECURITY_DESCRIPTOR", 0x60: "$VOLUME_NAME", 0x70: "$VOLUME_INFORMATION", 0x80: "$DATA",
              0x90: "$INDEX_ROOT", 0xA0: "$INDEX_ALLOCATION", 0xB0: "$BITMAP", 0xC0: "$REPARSE_POINT",
              0x100: "$LOGGED_UTILITY_STREAM"}
TIME_NAMES = ("created", "modified", "mft_modified", "accessed")


def _reason(exc) -> str:
    if isinstance(exc, TimeUp):
        return "time limit"
    if isinstance(exc, ReadLimit):
        return "read limit"
    return f"outside the image or damaged: {exc}"


def filetime(v: int) -> dict:
    """FILETIME (100 ns since 1601-01-01 UTC). {"text", "value", "raw"}; 0 is "not set"."""
    if v == 0:
        return {"text": "not set", "value": None, "raw": 0}
    try:
        t = EPOCH + timedelta(microseconds=v // 10)
    except OverflowError:
        return {"text": f"out of range (raw {v})", "value": None, "raw": v}
    frac = v % 10_000_000
    return {"text": t.strftime("%Y-%m-%d %H:%M:%S") + f".{frac:07d} UTC", "value": t, "raw": v}


def parse_boot(b: bytes) -> dict:
    u16 = lambda o: struct.unpack_from("<H", b, o)[0]          # noqa: E731
    bpb = {"oem": b[3:11].decode("latin-1"), "bytes_per_sector": u16(11), "sectors_per_cluster_raw": b[13],
           "total_sectors": struct.unpack_from("<Q", b, 40)[0], "mft_lcn": struct.unpack_from("<Q", b, 48)[0],
           "mftmirr_lcn": struct.unpack_from("<Q", b, 56)[0], "record_size_raw": struct.unpack_from("<b", b, 64)[0],
           "index_size_raw": struct.unpack_from("<b", b, 68)[0], "serial": f"{struct.unpack_from('<Q', b, 72)[0]:016X}",
           "signature_ok": b[510:512] == b"\x55\xaa", "problems": [], "usable": False}
    p = bpb["problems"]
    if bpb["oem"] != "NTFS    ":
        p.append(f"the name field is {bpb['oem']!r}, not 'NTFS    '")
        return bpb
    if not bpb["signature_ok"]:
        p.append("no 55 AA signature at the end of the boot sector")
    bps = bpb["bytes_per_sector"]
    if bps not in (512, 1024, 2048, 4096):
        p.append(f"bytes per sector {bps} is not 512, 1024, 2048 or 4096")
        return bpb
    raw = bpb["sectors_per_cluster_raw"]
    spc = raw if raw <= 0x80 else (1 << (256 - raw) if 256 - raw <= 12 else 0)
    if spc == 0 or spc & (spc - 1):
        p.append(f"sectors per cluster value 0x{raw:02X} is not a power of two")
        return bpb
    bpb["sectors_per_cluster"] = spc
    cs = bps * spc
    bpb["cluster_size"] = cs
    r = bpb["record_size_raw"]
    rs = r * cs if r > 0 else (1 << -r if -31 <= r < 0 else 0)
    if rs not in (1024, 2048, 4096):
        p.append(f"MFT record size {rs} (raw value {r}) is not 1,024, 2,048 or 4,096 bytes")
        return bpb
    if rs % bps:
        p.append(f"MFT record size {rs} is not a multiple of the sector size {bps}")
        return bpb
    bpb["record_size"] = rs
    if bpb["total_sectors"] == 0:
        p.append("total sector count is 0")
        return bpb
    clusters = bpb["total_sectors"] // spc
    if not 0 < bpb["mft_lcn"] < clusters:
        p.append(f"MFT cluster {bpb['mft_lcn']} is outside the volume ({clusters} clusters)")
        return bpb
    if not 0 < bpb["mftmirr_lcn"] < clusters:
        p.append(f"MFT mirror cluster {bpb['mftmirr_lcn']} is outside the volume")
    bpb["usable"] = True
    return bpb


def looks_like_ntfs(b: bytes) -> bool:
    return len(b) >= 512 and b[3:11] == b"NTFS    " and parse_boot(b[:512])["usable"]


def apply_fixup(rec: bytes, sector: int = FIXUP_STRIDE) -> tuple[bytes | None, str | None]:
    """The record with its fixup bytes put back, or (None, reason). The stride is FIXUP_STRIDE (512 bytes) on every
    volume; parse_record passes it whatever the volume's sector size (fixed 2026-12-14: 4,096-byte-sector volumes
    were not read before)."""
    off, count = struct.unpack_from("<HH", rec, 4)
    n = len(rec) // sector
    if count != n + 1 or off < 0x28 or off + 2 * count > len(rec) or off % 2:
        return None, f"fixup array (offset {off}, count {count}) does not fit a {len(rec)}-byte record"
    usn = rec[off:off + 2]
    out = bytearray(rec)
    for i in range(n):
        end = (i + 1) * sector - 2
        if rec[end:end + 2] != usn:
            return None, f"fixup mismatch at the end of sector {i + 1} of the record (torn or overwritten write)"
        out[end:end + 2] = rec[off + 2 + 2 * i:off + 4 + 2 * i]
    return bytes(out), None


def decode_runs(data: bytes, start: int, limit_end: int) -> tuple[list, str | None]:
    """Data runs as [(lcn or None for sparse, length)], or a problem text. Bounded by MAX_RUNS and limit_end."""
    runs, o, lcn = [], start, 0
    while o < limit_end:
        h = data[o]
        if h == 0:
            return runs, None
        ln, lo = h & 0x0F, h >> 4
        if ln == 0 or ln > 8 or lo > 8 or o + 1 + ln + lo > limit_end:
            return runs, f"data run header 0x{h:02X} at offset {o} does not fit"
        length = int.from_bytes(data[o + 1:o + 1 + ln], "little")
        if lo:
            lcn += int.from_bytes(data[o + 1 + ln:o + 1 + ln + lo], "little", signed=True)
            if lcn < 0:
                return runs, "a data run points before the start of the volume"
            runs.append((lcn, length))
        else:
            runs.append((None, length))
        if len(runs) > MAX_RUNS:
            return runs, f"more than {MAX_RUNS} data runs"
        o += 1 + ln + lo
    return runs, "the data run list has no end marker"


def parse_record(raw: bytes, number: int, sector: int) -> dict:
    """One MFT record. Never raises for content."""
    rec = {"number": number, "state": None, "problems": []}
    if raw[:4] == b"\0\0\0\0":
        rec["state"] = "empty"
        return rec
    if raw[:4] != b"FILE":
        rec["state"] = "no FILE signature"
        rec["problems"].append(f"signature {raw[:4]!r}" if raw[:4] != b"BAAD" else "signature BAAD (marked bad)")
        return rec
    data, why = apply_fixup(raw, FIXUP_STRIDE)
    if data is None:
        rec["state"] = "fixup error"
        rec["problems"].append(why)
        return rec
    seq, links, first, flags, used, alloc = struct.unpack_from("<HHHHII", data, 16)
    base = struct.unpack_from("<Q", data, 32)[0]
    rec.update({"sequence": seq, "hard_links": links, "in_use": bool(flags & 1), "is_dir": bool(flags & 2),
                "base_record": base & 0xFFFFFFFFFFFF, "used_size": used, "attributes": [], "names": [],
                "si": None, "fn": []})
    rec["state"] = "in use" if flags & 1 else "not in use (deleted or free)"
    if used > len(data) or used < first + 4 or first < 0x30 or first >= len(data):
        rec["problems"].append(f"used size {used} or first attribute offset {first} does not fit the record")
        return rec
    o = first
    for _ in range(MAX_ATTRS + 1):
        if o + 8 > used:
            rec["problems"].append("the attribute list runs past the used size without an end marker")
            break
        atype = struct.unpack_from("<I", data, o)[0]
        if atype == 0xFFFFFFFF:
            break
        alen = struct.unpack_from("<I", data, o + 4)[0]
        if alen < 0x18 or alen % 8 or o + alen > used:
            rec["problems"].append(f"attribute at offset {o} has length {alen}, which does not fit")
            break
        a = {"type": f"0x{atype:X}", "name": ATTR_NAMES.get(atype, "unknown"), "resident": data[o + 8] == 0,
             "flags": struct.unpack_from("<H", data, o + 12)[0]}
        nlen, noff = data[o + 9], struct.unpack_from("<H", data, o + 10)[0]
        if nlen and o + noff + 2 * nlen <= o + alen:
            a["stream_name"] = data[o + noff:o + noff + 2 * nlen].decode("utf-16-le", errors="replace")
        if a["resident"]:
            clen, coff = struct.unpack_from("<IH", data, o + 16)
            if o + coff + clen > o + alen:
                rec["problems"].append(f"{a['name']} content does not fit its attribute")
                a["size"] = None
            else:
                a["size"] = clen
                content = data[o + coff:o + coff + clen]
                if atype == 0x80 and not nlen:
                    rec["_data"] = bytes(content)                   # resident file content (not in the listing)
                if atype == 0x10 and clen >= 32:
                    rec["si"] = {k: filetime(v) for k, v in zip(TIME_NAMES, struct.unpack_from("<4Q", content, 0))}
                elif atype == 0x30 and clen >= 66:
                    parent = struct.unpack_from("<Q", content, 0)[0]
                    times = struct.unpack_from("<4Q", content, 8)
                    real = struct.unpack_from("<Q", content, 48)[0]
                    ln, ns = content[64], content[65]
                    name = content[66:66 + 2 * ln].decode("utf-16-le", errors="replace") if 66 + 2 * ln <= clen \
                        else None
                    if name is None:
                        rec["problems"].append("$FILE_NAME name does not fit its attribute")
                    else:
                        rec["fn"].append({"parent": parent & 0xFFFFFFFFFFFF, "parent_seq": parent >> 48,
                                          "name": name, "namespace": ns,
                                          "size": real,
                                          "times": {k: filetime(v) for k, v in zip(TIME_NAMES, times)}})
                        rec["names"].append(name)
        else:
            if alen < 0x40:
                rec["problems"].append(f"non-resident {a['name']} header is too short")
                break
            svcn, evcn = struct.unpack_from("<QQ", data, o + 16)
            roff = struct.unpack_from("<H", data, o + 32)[0]
            asize, rsize, isize = struct.unpack_from("<QQQ", data, o + 40)
            a.update({"start_vcn": svcn, "end_vcn": evcn, "allocated": asize, "size": rsize, "initialized": isize})
            if roff >= alen:
                rec["problems"].append(f"non-resident {a['name']} data runs start outside the attribute")
            else:
                runs, why = decode_runs(data, o + roff, o + alen)
                a["runs"] = runs
                if why:
                    rec["problems"].append(f"{a['name']}: {why}")
        rec["attributes"].append(a)
        o += alen
    else:
        rec["problems"].append(f"more than {MAX_ATTRS} attributes")
    return rec


def compare_times(rec: dict) -> list:
    """Notes where $STANDARD_INFORMATION and $FILE_NAME times disagree in a way worth looking at."""
    si = rec.get("si")
    if not si or not rec.get("fn"):
        return []
    fn = next((f for f in rec["fn"] if f["namespace"] != 2), rec["fn"][0])["times"]
    out = []
    for k in ("created", "modified"):
        a, b = si[k]["value"], fn[k]["value"]
        if a and b and a < b:
            out.append(f"$STANDARD_INFORMATION {k} {si[k]['text']} is earlier than $FILE_NAME {k} {fn[k]['text']}")
    zero = [k for k in TIME_NAMES if si[k]["raw"] and si[k]["raw"] % 10_000_000 == 0]
    if len(zero) == 4:
        out.append("all four $STANDARD_INFORMATION times have a zero fraction of a second")
    return out


def read_volume(reader, base: int = 0, now: datetime | None = None, max_records: int = MAX_RECORDS,
                extract_to=None, contents: bool = True) -> dict:
    """Read the boot sector, the first records of the MFT and the content of the files among them. Never raises for
    image content. `extract_to(data, n) -> stored name` saves an in-use file's content (None: hash only).
    contents=False: records and paths only (run.py search)."""
    now = now or datetime.now(timezone.utc)
    res = {"base": base, "bpb": None, "ok": False, "error": None, "incomplete_steps": [], "records": [],
           "fixup_errors": [], "deleted": [], "time_notes": [], "record_problems": [], "mft_runs": None,
           "future_times": []}
    try:
        boot = reader.read(base, 512)
    except STOPS as exc:
        res["incomplete_steps"].append({"step": "NTFS boot sector", "reason": _reason(exc)})
        res["error"] = "the boot sector could not be read"
        return res
    bpb = parse_boot(boot)
    res["bpb"] = bpb
    if not bpb["usable"]:
        res["error"] = "the boot sector is not a usable NTFS boot sector: " + "; ".join(bpb["problems"])
        return res
    cs, rs, ss = bpb["cluster_size"], bpb["record_size"], bpb["bytes_per_sector"]
    mft_off = base + bpb["mft_lcn"] * cs
    try:
        first = reader.read(mft_off, rs)
    except STOPS as exc:
        res["incomplete_steps"].append({"step": "MFT record 0", "reason": _reason(exc)})
        res["error"] = "the first MFT record could not be read"
        return res
    r0 = parse_record(first, 0, ss)
    data = next((a for a in r0.get("attributes", []) if a["type"] == "0x80" and not a["resident"]), None)
    if data and data.get("runs"):
        runs = data["runs"]
        res["mft_runs"] = [{"lcn": lcn, "clusters": n} for lcn, n in runs]
    else:
        runs = [(bpb["mft_lcn"], (max_records * rs + cs - 1) // cs)]
        res["mft_runs"] = None
        res["record_problems"].append({"number": 0, "problem": "the $MFT record has no readable $DATA runs; "
                                                               "records were read one after another from the MFT start"})
    # record offsets along the runs
    offsets = []
    for lcn, n in runs:
        if lcn is None:
            break
        for i in range(n * cs // rs):
            offsets.append(base + lcn * cs + i * rs)
            if len(offsets) >= max_records:
                break
        if len(offsets) >= max_records:
            break
    for num, off in enumerate(offsets):
        try:
            if num % 32 == 0:
                reader.check_time()
            raw = first if num == 0 else reader.read(off, rs)
        except STOPS as exc:
            res["incomplete_steps"].append({"step": f"MFT record {num}", "reason": _reason(exc)})
            break
        rec = r0 if num == 0 else parse_record(raw, num, ss)
        rec["number"] = num
        res["records"].append(rec)
        if rec["state"] == "fixup error" and len(res["fixup_errors"]) < MAX_LIST:
            res["fixup_errors"].append({"number": num, "problem": rec["problems"][0]})
        for pr in rec["problems"] if rec["state"] != "fixup error" else []:
            if len(res["record_problems"]) < MAX_LIST:
                res["record_problems"].append({"number": num, "problem": pr})
        if rec["state"] == "not in use (deleted or free)" and rec.get("names"):
            res["deleted"].append({"number": num, "names": rec["names"], "is_dir": rec["is_dir"],
                                   "size": next((a.get("size") for a in rec["attributes"] if a["type"] == "0x80"),
                                                None)})
        notes = compare_times(rec) if rec.get("si") else []
        if notes and len(res["time_notes"]) < MAX_LIST:
            res["time_notes"].append({"number": num, "names": rec.get("names", []), "notes": notes})
        if rec.get("si"):
            fut = [k for k, v in rec["si"].items() if v["value"] and v["value"] > now]
            if fut and len(res["future_times"]) < MAX_LIST:
                res["future_times"].append({"number": num, "names": rec.get("names", []), "fields": fut})
    res["records_read"] = len(res["records"])
    res["max_records"] = max_records
    build_paths(res)
    if contents:
        read_contents(reader, res, extract_to)
    paths = {r["number"]: r for r in res["records"]}
    for key in ("deleted", "time_notes", "future_times"):
        for item in res[key]:
            r = paths.get(item["number"], {})
            item["path"] = r.get("path")
            if r.get("path_problem"):
                item["path_problem"] = r["path_problem"]
    res["ok"] = not res["incomplete_steps"]
    if not res["ok"]:
        res["error"] = "not every step finished: " + "; ".join(f"{s['step']} ({s['reason']})"
                                                                for s in res["incomplete_steps"])
    return res


def _data_plan(r: dict, pieces: list, has_list: bool, cs: int, clusters: int):
    """How to produce the unnamed $DATA of one file: ([("bytes", b) | ("zeros", n) | ("read", offset, n)], notes)
    or (None, reason). Offsets are from the volume start."""
    if any(a["resident"] for a in pieces):
        if len(pieces) == 1 and "_data" in r:
            return [("bytes", r["_data"])], []
        return None, "not read (the resident $DATA does not fit its record)"
    if any(a.get("flags", 0) & ATTR_ENCRYPTED for a in pieces):
        return None, "not read (encrypted $DATA: EFS content is not decrypted)"
    if any(a.get("flags", 0) & ATTR_COMPRESSED for a in pieces):
        return None, "not read (compressed $DATA: NTFS compression is not decoded yet)"
    pieces = sorted(pieces, key=lambda a: a.get("start_vcn", 0))
    first = pieces[0]
    if first.get("start_vcn") != 0:
        return None, ("not read ($DATA continues in extension records that were not read)" if has_list
                      else "not read (no $DATA piece starts at the beginning of the file)")
    size, init = first.get("size") or 0, min(first.get("initialized", first.get("size") or 0), first.get("size") or 0)
    runs, vcn = [], 0
    for a in pieces:
        if a.get("start_vcn") != vcn:
            break
        runs += a.get("runs") or []
        vcn = a.get("end_vcn", -1) + 1
    plan, notes, pos = [], [], 0
    for lcn, n in runs:
        if pos >= size:
            break
        take = min(n * cs, size - pos)
        if lcn is None:
            plan.append(("zeros", take))
            if "sparse" not in " ".join(notes):
                notes.append("sparse: holes in the file were read as zeros")
        else:
            if lcn + n > clusters:
                return None, f"not read (a data run, clusters {lcn} to {lcn + n - 1}, points past the end of the volume)"
            real = max(0, min(take, init - pos))
            if real:
                plan.append(("read", lcn * cs, real))
            if take - real:
                plan.append(("zeros", take - real))
                if "initialized" not in " ".join(notes):
                    notes.append(f"bytes after the initialized size ({init:,}) were read as zeros, as Windows does")
        pos += take
    if pos < size:
        return None, ("not read ($DATA continues in extension records that were not read)" if has_list
                      else "not read (the data runs do not cover the file size)")
    return plan, notes


def read_contents(reader, res: dict, extract_to=None) -> None:
    """Hash the unnamed $DATA of every file record read (in use and deleted); extract in-use files under the caps.
    Sets content / sha256 / content_size / content_note / extracted on the records and res["content"] counts."""
    bpb, base = res["bpb"], res["base"]
    cs, clusters = bpb["cluster_size"], bpb["total_sectors"] // bpb["sectors_per_cluster"]
    c = {"files": 0, "read": 0, "deleted_read": 0, "sparse_or_uninitialized": 0, "compressed": 0, "encrypted": 0,
         "not_read": 0, "named_streams": 0, "extracted": 0}
    res["content"], res["extracted"] = c, []
    ext = {}
    for r in res["records"]:
        if r.get("base_record") and r.get("state") in ("in use", "not in use (deleted or free)"):
            ext.setdefault(r["base_record"], []).append(r)
    stopped, extracted_bytes = None, 0
    for r in res["records"]:
        if r.get("state") not in ("in use", "not in use (deleted or free)") or r.get("is_dir") \
                or r.get("base_record") or not r.get("fn"):
            continue
        group = [r] + ext.get(r["number"], [])
        attrs = [a for x in group for a in x.get("attributes", []) if a["type"] == "0x80"]
        c["named_streams"] += len({a["stream_name"] for a in attrs if a.get("stream_name")})
        pieces = [a for a in attrs if not a.get("stream_name")]
        has_list = any(a["type"] == "0x20" for a in r.get("attributes", []))
        if not pieces and not has_list:
            r["content"] = "no unnamed $DATA stream"
            continue
        c["files"] += 1
        deleted = not r.get("in_use")
        if stopped:
            r["content"] = f"not read ({stopped})"
            c["not_read"] += 1
            continue
        plan, notes = _data_plan(r, pieces, has_list, cs, clusters) if pieces else \
            (None, "not read ($DATA is in extension records that were not read)")
        if plan is None:
            r["content"] = notes
            c["compressed" if "compressed" in notes else "encrypted" if "encrypted" in notes else "not_read"] += 1
            continue
        size = sum(len(p[1]) if p[0] == "bytes" else p[-1] for p in plan)
        keep = (extract_to is not None and not deleted and size <= MAX_EXTRACT_FILE
                and len(res["extracted"]) < MAX_EXTRACT_FILES and extracted_bytes + size <= MAX_EXTRACT_BYTES)
        h, buf = hashlib.sha256(), (bytearray() if keep else None)
        try:
            for step in plan:
                if step[0] == "bytes":
                    parts = [step[1]]
                elif step[0] == "zeros":
                    parts = (bytes(min(CHUNK, step[1] - k)) for k in range(0, step[1], CHUNK))
                else:
                    parts = (reader.read(base + step[1] + k, min(CHUNK, step[2] - k)) for k in range(0, step[2], CHUNK))
                for part in parts:
                    reader.check_time()
                    h.update(part)
                    if keep:
                        buf += part
        except (ReadLimit, TimeUp) as exc:
            stopped = _reason(exc)
            res["incomplete_steps"].append({"step": "NTFS file contents", "reason": stopped})
            r["content"] = f"not read ({stopped})"
            c["not_read"] += 1
            continue
        except Damaged as exc:
            r["content"] = f"not read ({exc})"
            c["not_read"] += 1
            continue
        r.update({"content": "read", "sha256": h.hexdigest(), "content_size": size})
        if deleted:
            notes = notes + ["deleted file: its clusters may have been reused since; the hash is of what is there now"]
            c["deleted_read"] += 1
        if any("zeros" in n for n in notes):
            c["sparse_or_uninitialized"] += 1
        if notes:
            r["content_note"] = "; ".join(notes)
        c["read"] += 1
        if keep:
            stored = extract_to(bytes(buf), len(res["extracted"]) + 1)
            extracted_bytes += size
            r["extracted"] = stored
            res["extracted"].append({"path": r.get("path"), "record": r["number"], "stored_as": stored,
                                     "size": size, "sha256": r["sha256"]})
            c["extracted"] += 1
        elif extract_to is not None and not deleted:
            r["extracted"] = "not extracted (extraction limit reached)"


def _primary_fn(rec: dict):
    """The $FILE_NAME used for the path: the first that is not a DOS 8.3 name (namespace 2), else the first."""
    fns = rec.get("fn") or []
    return next((f for f in fns if f["namespace"] != 2), fns[0] if fns else None)


def _resolve(rec: dict, by: dict, max_records: int) -> dict:
    """{"path", "path_problem"} plus "path_partial" (the known end of the path) and "path_note" when they apply."""
    if rec["number"] == ROOT_RECORD:
        return {"path": "/", "path_problem": None}
    parts, notes, seen, cur = [], [], {rec["number"]}, rec
    for _ in range(MAX_PATH_DEPTH):
        fn = _primary_fn(cur)
        name = fn["name"]
        if not name or "/" in name or name in (".", ".."):
            return {"path": None, "path_problem": f"the name {name!r} of record {cur['number']} is empty, '.', '..' "
                                                  "or contains '/', so a path would be ambiguous"}
        parts.append(name)
        known = "/".join(reversed(parts))
        pn, ps = fn["parent"], fn["parent_seq"]
        parent = by.get(pn)
        if parent is None:
            why = (f"only the first {max_records} records were read" if pn >= max_records
                   else "reading stopped before it")
            return {"path": None, "path_partial": f"<record {pn}>/{known}",
                    "path_problem": f"parent folder record {pn} was not read ({why})"}
        if parent.get("state") not in ("in use", "not in use (deleted or free)"):
            return {"path": None, "path_partial": f"<record {pn}>/{known}",
                    "path_problem": f"parent folder record {pn} could not be read ({parent.get('state')})"}
        deleted_once = not parent.get("in_use") and parent.get("sequence") == (ps + 1) & 0xFFFF
        if parent.get("sequence") != ps and not deleted_once:
            return {"path": None, "path_partial": f"<record {pn}, sequence {ps}>/{known}",
                    "path_problem": f"parent folder record {pn} has sequence number {parent.get('sequence')}, the "
                                    f"reference says {ps}: the record was reused, so the folder is not known"}
        if not parent.get("is_dir"):
            return {"path": None, "path_partial": f"<record {pn}>/{known}",
                    "path_problem": f"parent record {pn} is not a folder"}
        if deleted_once:
            notes.append(f"the path goes through folder record {pn}, which is not in use and whose sequence number "
                         f"is one higher than the reference, as after its deletion (deleted, not reused)")
        elif not parent.get("in_use"):
            notes.append(f"the path goes through folder record {pn}, which is not in use (deleted)")
        if pn == ROOT_RECORD:
            out = {"path": "/" + known, "path_problem": None}
            if notes:
                out["path_note"] = "; ".join(notes)
            return out
        if pn in seen:
            return {"path": None, "path_problem": f"the parent references form a loop (record {pn})"}
        if _primary_fn(parent) is None:
            return {"path": None, "path_partial": f"<record {pn}>/{known}",
                    "path_problem": f"parent folder record {pn} has no $FILE_NAME"}
        seen.add(pn)
        cur = parent
    return {"path": None, "path_problem": f"the path is deeper than {MAX_PATH_DEPTH} folders"}


def build_paths(res: dict) -> None:
    """Set path, path_problem (and path_partial, path_note) on every record with a $FILE_NAME; res["paths"] counts."""
    by = {r["number"]: r for r in res["records"]}
    stats = {"named_records": 0, "complete": 0, "without_path": 0}
    for r in res["records"]:
        if _primary_fn(r) is None:
            continue
        r.update(_resolve(r, by, res.get("max_records", MAX_RECORDS)))
        stats["named_records"] += 1
        stats["complete" if r["path"] else "without_path"] += 1
    res["paths"] = stats


def listing(res: dict) -> list:
    """The records as plain JSON-ready rows (times as text)."""
    rows = []
    for r in res["records"]:
        row = {k: v for k, v in r.items() if k not in ("si", "fn", "_data")}
        if r.get("si"):
            row["si_times"] = {k: v["text"] for k, v in r["si"].items()}
        if r.get("fn"):
            row["fn"] = [{"name": f["name"], "parent": f["parent"], "namespace": f["namespace"], "size": f["size"],
                          "times": {k: v["text"] for k, v in f["times"].items()}} for f in r["fn"]]
        rows.append(row)
    return rows
