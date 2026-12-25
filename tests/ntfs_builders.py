"""Hand-built NTFS volume images for the NTFS reader tests, written from scratch (no outside tool).

Only what the reader needs: a boot sector, an MFT whose record 0 ($MFT) has a non-resident $DATA with data runs,
and records with $STANDARD_INFORMATION, $FILE_NAME and $DATA (resident or non-resident). Not a volume Windows
would mount: no $Bitmap, $LogFile or indexes.

    b = NtfsImage()
    n = b.add("report.docx", data=b"hello", si=T(2024, 1, 2), fn=T(2024, 1, 2))
    b.add("gone.txt", in_use=False)
    b.break_fixup(n); b.bad_attr_length(n)
    img = b.build()
"""
from __future__ import annotations

import struct
from datetime import datetime, timezone

SS, SPC, RS = 512, 8, 1024
CS = SS * SPC
EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def T(*a, frac=1234567):
    """FILETIME of a UTC date/time, with a fraction of a second (100-ns units) unless frac=0."""
    dt = datetime(*a, tzinfo=timezone.utc)
    d = dt - EPOCH
    return (d.days * 86400 + d.seconds) * 10_000_000 + frac


def runlist(runs):
    out, prev = bytearray(), 0
    for lcn, n in runs:
        ln = (n.bit_length() + 8) // 8
        if lcn is None:
            out += bytes([ln]) + n.to_bytes(ln, "little")
            continue
        delta = lcn - prev
        lo = max(1, (delta.bit_length() + 8) // 8)
        out += bytes([(lo << 4) | ln]) + n.to_bytes(ln, "little") + delta.to_bytes(lo, "little", signed=True)
        prev = lcn
    return bytes(out) + b"\0"


def resident(atype, content, name=""):
    nm = name.encode("utf-16-le")
    hdr = 0x18 + len(nm)
    hdr = (hdr + 7) // 8 * 8
    total = (hdr + len(content) + 7) // 8 * 8
    a = bytearray(total)
    struct.pack_into("<IIBBHHHIHBB", a, 0, atype, total, 0, len(nm) // 2, 0x18 if nm else 0, 0, 0, len(content), hdr, 0, 0)
    a[0x18:0x18 + len(nm)] = nm
    a[hdr:hdr + len(content)] = content
    return bytes(a)


def nonresident(atype, runs, size, flags=0, init=None, svcn=0, sizes=True):
    """flags: attribute flags (0x0001 compressed, 0x4000 encrypted, 0x8000 sparse); init: initialized size (default
    the size); svcn: first VCN of this piece (pieces after the first have sizes=False: zero size fields, as on disk).
    The defaults give the same bytes as before (demo build item 7, NTFS content)."""
    rl = runlist(runs)
    total = (0x40 + len(rl) + 7) // 8 * 8
    a = bytearray(total)
    clusters = sum(n for _, n in runs)
    struct.pack_into("<IIBBHHH", a, 0, atype, total, 1, 0, 0, flags, 0)
    struct.pack_into("<QQHH", a, 16, svcn, svcn + max(clusters - 1, 0), 0x40, 0)
    if sizes:
        struct.pack_into("<QQQ", a, 40, clusters * CS, size, size if init is None else init)
    a[0x40:0x40 + len(rl)] = rl
    return bytes(a)


def si_content(t):
    return struct.pack("<4QI", *t, 0x20) + bytes(44)


def fn_content(name, t, parent=5, size=0, ns=1, parent_seq=1):
    nm = name.encode("utf-16-le")
    return struct.pack("<Q4QQQIIBB", parent | (parent_seq << 48), *t, size, size, 0x20, 0, len(nm) // 2, ns) + nm


class NtfsImage:
    def __init__(self, total_sectors=8192, mft_lcn=4, mft_records=64, mft_fragmented=False):
        self.total = total_sectors
        self.mft_lcn = mft_lcn
        self.mft_records = mft_records
        self.mft_fragmented = mft_fragmented
        self.records = {}
        self.damage = []
        self.boot_over = {}
        self.data_area = 4 + (mft_records * RS) // CS + 8 + (8 if mft_fragmented else 0)
        self.extra = []
        self.ext_attrs = {}
        self.add("$MFT")

    def add(self, name, data=None, si=None, fn=None, in_use=True, is_dir=False, nonresident_data=False,
            extra_fn=None, number=None, ads=None, parent=5, parent_seq=1, seq=1, layout=None, data_flags=0,
            init_size=None, split_to=None, gap=0):
        """parent / parent_seq: the $FILE_NAME parent reference; seq: the record's own sequence number (demo build
        item 2, NTFS paths). Item 7 (NTFS content): layout [("data", clusters) | ("sparse", clusters)] gives a
        non-resident $DATA with those runs (data placed in order, `gap` free clusters between data runs; sparse runs
        are holes, so the caller's data must hold zeros there); data_flags / init_size go into the $DATA header;
        split_to=N puts the runs after the first into extension record N (with an $ATTRIBUTE_LIST in this record).
        The defaults give the same bytes as before."""
        n = number if number is not None else len(self.records)
        self.records[n] = dict(name=name, data=data, si=si, fn=fn, in_use=in_use, is_dir=is_dir,
                               nonresident=nonresident_data or layout is not None, extra_fn=extra_fn, ads=ads,
                               parent=parent, parent_seq=parent_seq, seq=seq, layout=layout, data_flags=data_flags,
                               init_size=init_size, split_to=split_to, gap=gap, extension_of=None)
        if split_to is not None:
            self.records[split_to] = dict(extension_of=n, in_use=in_use, is_dir=False, seq=1, name=None)
        return n

    def break_fixup(self, n):
        self.damage.append(("fixup", n))

    def bad_attr_length(self, n, value=0):
        self.damage.append(("attrlen", n, value))

    def boot(self, **over):
        self.boot_over.update(over)

    def mft_runs(self):
        clusters = (self.mft_records * RS + CS - 1) // CS
        if not self.mft_fragmented:
            return [(self.mft_lcn, clusters)]
        half = clusters // 2
        return [(self.mft_lcn, half), (self.mft_lcn + half + 8, clusters - half)]

    def record_offset(self, n):
        per = CS // RS
        off_in, runs = n, self.mft_runs()
        for lcn, cnt in runs:
            if off_in < cnt * per:
                return lcn * CS + off_in * RS
            off_in -= cnt * per
        raise ValueError("record beyond the MFT")

    def _layout_runs(self, spec):
        data, runs, pos = spec["data"] or b"", [], 0
        for kind, cnt in spec["layout"]:
            if kind == "sparse":
                runs.append((None, cnt))
            else:
                lcn = self.data_area
                self.extra.append((lcn * CS, data[pos:pos + cnt * CS]))
                self.data_area += cnt + spec["gap"]
                runs.append((lcn, cnt))
            pos += cnt * CS
        return runs

    def _record(self, n, spec):
        if spec.get("extension_of") is not None:
            return self._header(n, spec, self.ext_attrs.get(n, b""), base=spec["extension_of"])
        t0 = T(2020, 1, 1)
        attrs = b""
        si = spec["si"] or (t0, t0, t0, t0)
        fn = spec["fn"] or si
        si = si if isinstance(si, tuple) else (si,) * 4
        fn = fn if isinstance(fn, tuple) else (fn,) * 4
        attrs += resident(0x10, si_content(si))
        size = len(spec["data"] or b"")
        attrs += resident(0x30, fn_content(spec["name"], fn, size=size, parent=spec["parent"],
                                           parent_seq=spec["parent_seq"]))
        if spec["extra_fn"]:
            attrs += resident(0x30, fn_content(spec["extra_fn"], fn, size=size, ns=2, parent=spec["parent"],
                                               parent_seq=spec["parent_seq"]))
        if spec["name"] == "$MFT":
            attrs += nonresident(0x80, self.mft_runs(), self.mft_records * RS)
        elif spec.get("layout") is not None:
            runs = self._layout_runs(spec)
            if spec["split_to"] is not None:
                first = sum(c for _, c in runs[:1])
                attrs += resident(0x20, b"\0" * 32)
                attrs += nonresident(0x80, runs[:1], size, spec["data_flags"], spec["init_size"])
                self.ext_attrs[spec["split_to"]] = nonresident(0x80, runs[1:], size, spec["data_flags"],
                                                               svcn=first, sizes=False)
            else:
                attrs += nonresident(0x80, runs, size, spec["data_flags"], spec["init_size"])
        elif spec["nonresident"]:
            lcn = self.data_area
            cnt = max(1, (size + CS - 1) // CS)
            self.extra.append((lcn * CS, spec["data"]))
            self.data_area += cnt
            attrs += nonresident(0x80, [(lcn, cnt)], size, spec.get("data_flags", 0), spec.get("init_size"))
        elif not spec["is_dir"]:
            attrs += resident(0x80, spec["data"] or b"")
        if spec["ads"]:
            attrs += resident(0x80, spec["ads"][1], name=spec["ads"][0])
        return self._header(n, spec, attrs)

    def _header(self, n, spec, attrs, base=0):
        rec = bytearray(RS)
        first = 0x38
        used = first + len(attrs) + 8
        rec[0:4] = b"FILE"
        struct.pack_into("<HHQHHHHIIQHHI", rec, 4, 0x30, RS // SS + 1, 0, spec["seq"], 1, first,
                         (1 if spec["in_use"] else 0) | (2 if spec["is_dir"] else 0), used, RS, base | (1 << 48 if base else 0),
                         4, 0, n)
        rec[first:first + len(attrs)] = attrs
        rec[first + len(attrs):first + len(attrs) + 4] = b"\xff\xff\xff\xff"
        for kind, *args in self.damage:
            if kind == "attrlen" and args[0] == n:
                struct.pack_into("<I", rec, first + 4, args[1])
        # fixup: USN 0x0001; original sector-end bytes go into the array
        usn = b"\x01\x00"
        rec[0x30:0x32] = usn
        for i in range(RS // SS):
            end = (i + 1) * SS - 2
            rec[0x32 + 2 * i:0x34 + 2 * i] = rec[end:end + 2]
            rec[end:end + 2] = usn
        for kind, *args in self.damage:
            if kind == "fixup" and args[0] == n:
                rec[SS - 2:SS] = b"\x07\x07"
        return bytes(rec)

    def build(self) -> bytes:
        img = bytearray(self.total * SS)
        for n, spec in sorted(self.records.items()):
            off = self.record_offset(n)
            img[off:off + RS] = self._record(n, spec)
        for off, data in self.extra:
            img[off:off + len(data)] = data
        b = bytearray(SS)
        b[0:3] = b"\xeb\x52\x90"
        b[3:11] = b"NTFS    "
        struct.pack_into("<HB", b, 11, SS, SPC)
        b[21] = 0xF8
        struct.pack_into("<QQQbxxxbxxxQ", b, 40, self.total - 1, self.mft_lcn, 2, -10, 1, 0x1122334455667788)
        b[510:512] = b"\x55\xaa"
        for field, (off, fmt) in {"bytes_per_sector": (11, "<H"), "sectors_per_cluster": (13, "<B"),
                                  "mft_lcn": (48, "<Q"), "record_size": (64, "<b"), "total_sectors": (40, "<Q"),
                                  "oem": (3, "8s")}.items():
            if field in self.boot_over:
                struct.pack_into(fmt, b, off, self.boot_over[field])
        img[0:SS] = b
        return bytes(img)


def sample() -> NtfsImage:
    b = NtfsImage()
    b.add("report.docx", data=b"R" * 300, si=T(2024, 3, 1, 10, 0, 0), fn=T(2024, 3, 1, 10, 0, 0),
          extra_fn="REPORT~1.DOC")
    b.add("big.bin", data=bytes(range(256)) * 40, nonresident_data=True)
    b.add("Documents", is_dir=True)
    b.add("stomped.exe", data=b"MZ", si=(T(2015, 1, 1, frac=0),) * 4, fn=T(2024, 6, 1, 12, 0, 0))
    b.add("gone.txt", data=b"G" * 50, in_use=False)
    b.add("notes.txt", data=b"n", ads=("Zone.Identifier", b"[ZoneTransfer]\r\nZoneId=3\r\n"))
    return b
