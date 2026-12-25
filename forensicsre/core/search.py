"""Search inside a case (branch find-01): text, patterns and hash lists, over the evidence files and the extracted copies.

Analogy: instead of asking the table of contents, somebody reads every page of the book, blank pages too, and afterwards
looks up to which chapter each found page belongs.

  1. every evidence item is compared with its fingerprint (a difference stops the search), then every byte of it is
     searched: raw images, the disk inside an E01 set, or any other file as it is. Free space is a part of that;
  2. each hit in a disk image is given its file, or "free space", "slack" and so on (engines/disk/places.py);
  3. files in several pieces are searched again at every break, because their text goes on somewhere else on the disk;
  4. files that an analysis extracted (work/<analysis>-files and similar folders) are searched as well;
  5. hash lists: MD5, SHA-1 and SHA-256 of every evidence file, every file in the images and every extracted copy.
Patterns run on our own matcher (core/patterns.py), which cannot freeze; the time limit is asked for all the time.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import time
from pathlib import Path

from .. import TOOL_NAME, __version__
from ..engines.disk import ewf, partitions, places
from ..engines.disk.reader import Damaged, ImageReader, TimeUp
from . import patterns as matching
from .codes import code_text, formula_safe
from .custody import utc_now
from .hashing import hash_file

CHUNK = 4 * 1024 * 1024
AFTER = matching.MAX_MATCH + 64
SMALL = 4096                         # around damaged places the image is read in parts of this size
CONTEXT = 24
MAX_SECONDS = 900
MAX_TERMS = 100
MAX_TEXT = 200
MAX_SAVED = 5000                     # hits kept per term; more are counted
SHOWN = 20
MAX_LIST = 50_000_000                # bytes of one hash list
LENGTHS = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}
HASH_RE = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9A-Za-z])")
ALWAYS = [
    "content that is packed: compressed or encrypted files, archives, Office documents (.docx, .xlsx), PDF text streams, NTFS "
    "compression. Their text is not on the disk in readable form",
    "other spellings of the same letter (for example ä written as a and two dots) and encodings other than ASCII, UTF-8, "
    "UTF-16 and Windows-1252",
    "file names and folder names as such; they are found only where their bytes stand on the disk",
]
MISSING = "Not found does not mean that it is not there: see what was not searched."


def _terms(texts, regexes, ignore_case, check) -> list:
    out = []
    for text in texts:
        if not text or len(text) > MAX_TEXT:
            raise ValueError(f"a search text needs 1 to {MAX_TEXT} characters")
        ways = [("ASCII" if text.isascii() else "UTF-8", "utf-8"), ("UTF-16LE", "utf-16-le"), ("UTF-16BE", "utf-16-be")]
        if not text.isascii() and matching._fits(text, "cp1252"):
            ways.append(("Windows-1252", "cp1252"))
        out.append({"kind": "text", "term": text, "find": [(n, matching.Text(text, ignore_case, e)) for n, e in ways]})
    for text in regexes:
        out.append({"kind": "pattern", "term": text, "find": [
            ("ASCII/UTF-8", matching.Pattern(text, ignore_case, check=check)),
            ("UTF-16LE", matching.Pattern(text, ignore_case, "utf-16-le", check))]})
    if len(out) > MAX_TERMS:
        raise ValueError(f"more than {MAX_TERMS} search terms")
    for n, t in enumerate(out, 1):
        t.update(number=n, hits=0, saved=0)
    return out


def read_hash_list(path) -> tuple:
    """({hash: (algorithm, line, text of the line)}, facts). One hash per line; the longest one counts."""
    path = Path(path)
    if path.stat().st_size > MAX_LIST:
        raise ValueError(f"the hash list {path.name} is larger than {MAX_LIST // 1_000_000} MB")
    raw = path.read_bytes()
    text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace")
    found, without = {}, 0
    for number, line in enumerate(text.splitlines(), 1):
        hashes = HASH_RE.findall(line)
        if hashes:
            value = max(hashes, key=len).lower()
            found.setdefault(value, (LENGTHS[len(value)], number, line.strip()[:200]))
        elif line.strip() and not line.startswith("#"):
            without += 1
    return found, {"name": path.name, "sha256": hashlib.sha256(raw).hexdigest(), "hashes": len(found),
                   "lines_without_hash": without}


def _shown(data: bytes, encoding: str) -> str:
    codec = {"UTF-16LE": "utf-16-le", "UTF-16BE": "utf-16-be", "Windows-1252": "cp1252"}.get(encoding, "utf-8")
    return "".join(c if c.isprintable() else "." for c in data.decode(codec, "replace"))


class _Search:
    def __init__(self, case, terms, lists, seconds):
        self.case, self.terms, self.lists = case, terms, lists
        self.deadline = time.monotonic() + seconds
        self.hits, self.hash_hits, self.missed, self.searched = [], [], [], []

    def check(self):
        if time.monotonic() > self.deadline:
            raise TimeUp()

    # ---- text and patterns
    def scan(self, size, read, found, name):
        """Every byte of one thing, in blocks that overlap by more than the longest match."""
        free_from = {}
        lost = []
        for start in range(0, size, CHUNK):
            self.check()
            begin = max(0, start - 2 * CONTEXT)
            data = self.careful(read, begin, min(size, start + CHUNK + AFTER) - begin, start + CHUNK, lost)
            shift = start - begin
            for term in self.terms:
                late = []
                for way, finder in term["find"]:
                    key = (term["number"], way)
                    at = max(shift, free_from.get(key, 0) - begin)
                    while (hit := finder.find(data, at, shift + CHUNK)) is not None:
                        a, at, cut = hit
                        free_from[key] = begin + at
                        late.append((begin + a, begin + at, way, cut, data[max(0, a - 2 * CONTEXT):a], data[a:at],
                                     data[at:at + 2 * CONTEXT]))
                    self.check()
                for row in _one_byte_order(late):
                    found(term, row)
        if lost:
            self.missed.append(f"{name}: {sum(n for _, n in lost):,} bytes could not be read, first at byte {lost[0][0]:,}")

    def careful(self, read, start, length, count_until, lost) -> bytes:
        try:
            return read(start, length)
        except Damaged:
            if length <= SMALL:
                if start < count_until and (not lost or start > lost[-1][0]):
                    lost.append((start, length))
                return bytes(length)
            half = max(SMALL, (length // 2 + SMALL - 1) // SMALL * SMALL)
            return self.careful(read, start, half, count_until, lost) + (
                self.careful(read, start + half, length - half, count_until, lost) if length > half else b"")

    def keep(self, term, row, **where):
        start, end, way, cut, before, match, after = row
        term["hits"] += 1
        if term["saved"] >= MAX_SAVED:
            return
        term["saved"] += 1
        wide = 2 if way.startswith("UTF-16") else 1
        self.hits.append({"term": term["number"], "encoding": way, "length": end - start, "cut": cut, **where,
                          "before": _shown(before[len(before) - min(len(before), CONTEXT * wide) // wide * wide:], way),
                          "match": _shown(match, way), "after": _shown(after[:CONTEXT * wide], way)})

    def image(self, item, reader):
        """One disk image: the sweep, then what a sweep over the disk cannot see."""
        volumes, notes = places.map_image(reader)
        name = item["id"]
        self.missed += [f"{name}: {n}" for n in notes]
        for v in volumes:
            self.missed += [f"{name}, {v.where}: {p}" for p in v.problems]
            bad = [f for f in v.files if f.problem]
            if bad:
                self.missed.append(f"{name}, {v.where}: {len(bad)} file{'' if len(bad) == 1 else 's'} not readable as a whole, for "
                                   f"example {bad[0].path} ({bad[0].problem}); their blocks were searched one by one")
        if self.terms:
            self.scan(reader.size, reader.read, lambda term, row: self.keep(
                term, row, source="evidence", evidence=name, offset=row[0], **places.place(volumes, row[0])), name)
            for v in volumes:
                for f in v.files:
                    self.check()
                    self.breaks(name, reader, v, f)
        if self.lists:
            for v in volumes:
                for f in v.files:
                    if f.problem or not f.size or f.record:
                        continue
                    self.hashes(f.length, lambda a, n, _f=f: _f.read(reader, a, a + n), source="evidence", evidence=name,
                                path=f.path, volume=v.where, deleted=f.deleted)
        self.searched.append(f"{name}: disk image, {reader.size:,} bytes, " + ("; ".join(
            f"{v.kind} volume in {v.where} ({len(v.files):,} files)" for v in volumes) or "no file system read"))

    def breaks(self, name, reader, vol, f):
        """Text that goes over a break between two pieces of a file, and small NTFS files (inside the MFT)."""
        if f.record:
            return
        joins = [p[0] for p in f.pieces[1:]]
        windows = [(max(0, j - 2 * AFTER), min(f.length, j + AFTER), j) for j in joins]
        if f.resident:
            windows = [(0, f.length, None)]
            n = next((k for k, x in vol.by_record.items() if x is f), None)
            whole = vol.mft.read(reader, n * vol.record_size, (n + 1) * vol.record_size) if vol.mft and n is not None else b""
        seen = set()
        for a, b, join in windows:
            self.check()
            try:
                data = f.read(reader, a, b)
            except Damaged:
                continue
            for term in self.terms:
                rows = []
                for way, finder in term["find"]:
                    at = 0
                    while (hit := finder.find(data, at)) is not None:
                        s, at, cut = hit
                        if join is not None and (not a + s < join < a + at or (term["number"], way, a + s) in seen):
                            continue
                        rows.append((a + s, a + at, way, cut, data[max(0, s - 2 * CONTEXT):s], data[s:at], data[at:at + 2 * CONTEXT]))
                rows = _one_byte_order(rows)
                if f.resident:                         # the sweep has found what stands in the record unchanged
                    have = {}
                    for r in rows:
                        have.setdefault(r[5], []).append(r)
                    rows = [r for match, same in have.items() for r in same[whole.count(match):]]
                for r in rows:
                    seen.add((term["number"], r[2], r[0]))
                    self.keep(term, r, source="evidence", evidence=name, offset=None, volume=vol.where, path=f.path,
                              file_offset=r[0], deleted=f.deleted, state=("deleted file" if f.deleted else "file") + (
                                  ", inside its MFT record" if f.resident else ", over a break between two pieces"))

    def other(self, item, path):
        size, name = path.stat().st_size, item["id"]
        with open(path, "rb") as handle:
            def read(at, n):
                handle.seek(at)
                return handle.read(n)
            if self.terms:
                self.scan(size, read, lambda term, row: self.keep(
                    term, row, source="evidence", evidence=name, offset=row[0], volume=None, path=path.name, file_offset=row[0],
                    state="file"), name)
        self.searched.append(f"{name}: {path.name}, {size:,} bytes, searched as it is")

    # ---- hashes
    def hashes(self, size, read, **where):
        h = [hashlib.md5(usedforsecurity=False), hashlib.sha1(usedforsecurity=False), hashlib.sha256()]
        try:
            for at in range(0, size, CHUNK):
                self.check()
                data = read(at, min(CHUNK, size - at))
                for x in h:
                    x.update(data)
        except Damaged as exc:
            self.missed.append(f"{where['evidence']}: {where['path']} was not hashed ({exc})")
            return
        self.compare([x.hexdigest() for x in h], size, **where)

    def compare(self, values, size, **where):
        for facts, known in self.lists:
            for value in values:
                if value in known:
                    algorithm, line, text = known[value]
                    self.hash_hits.append({"list": facts["name"], "line": line, "entry": text, "algorithm": algorithm,
                                           "hash": value, "size": size, **where})

    # ---- extracted copies
    def extracted(self):
        work = self.case.dir / "work"
        known = _stored(work)
        files = sorted(p for d in work.glob("*") if d.is_dir() for p in d.rglob("*") if p.is_file()) if work.is_dir() else []
        count = 0
        for p in files:
            self.check()
            name = p.relative_to(work).as_posix()
            path, sha256 = known.get(name, (None, None))
            data = p.read_bytes()
            if sha256 and hashlib.sha256(data).hexdigest() != sha256:
                self.missed.append(f"extracted copy {name}: it is not the file that was extracted (its fingerprint changed)")
                continue
            count += 1
            where = {"source": "extracted copy", "evidence": name.split("-")[0], "volume": None, "path": path or name, "copy": name,
                     "recorded": bool(sha256)}
            if self.terms:
                self.scan(len(data), lambda a, n, _d=data: _d[a:a + n], lambda term, row: self.keep(
                    term, row, offset=None, file_offset=row[0], state="extracted copy", **where), name)
            if self.lists:
                self.hashes(len(data), lambda a, n, _d=data: _d[a:a + n], **where)
        self.searched.append(f"extracted copies of earlier analyses: {count}" + ("" if count else " (none there)"))


def _one_byte_order(rows) -> list:
    """The zero bytes of a UTF-16LE text also fit UTF-16BE one byte earlier. Of such a pair one stays: UTF-16 text starts at
    an even place."""
    starts = {r[0]: r for r in rows if r[2] == "UTF-16LE"}
    drop = set()
    for r in rows:
        if r[2] == "UTF-16BE" and r[0] + 1 in starts:
            drop.add((r[0], "UTF-16BE") if r[0] % 2 else (r[0] + 1, "UTF-16LE"))
    return sorted((r for r in rows if (r[0], r[2]) not in drop), key=lambda r: r[0])


def _stored(work) -> dict:
    """{stored copy: (its path in the evidence, sha256)} from the work files."""
    out = {}

    def walk(x):
        if isinstance(x, dict):
            name = x.get("stored_as") or x.get("extracted") or x.get("saved_as")
            if isinstance(name, str) and "/" in name and isinstance(x.get("sha256"), str):
                out[name] = (x.get("path"), x["sha256"])
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
    for p in sorted(work.glob("E*.json")) if work.is_dir() else []:
        try:
            walk(json.loads(p.read_text(encoding="utf-8")))
        except (ValueError, OSError, RecursionError):
            continue
    return out


def run(case, texts=(), patterns=(), hash_lists=(), evidence=(), ignore_case=False, max_seconds=MAX_SECONDS,
        extracted=True) -> dict:
    """Search and record. Raises ValueError for a bad request or changed evidence."""
    s = _Search(case, [], [], max_seconds)
    s.terms = _terms(list(texts), list(patterns), ignore_case, s.check)
    for path in hash_lists:
        known, facts = read_hash_list(path)
        if not known:
            raise ValueError(f"no MD5, SHA-1 or SHA-256 value was found in {Path(path).name}")
        s.lists.append((facts, known))
    if not s.terms and not s.lists:
        raise ValueError("nothing to search for: give --text, --pattern or --hash-list")
    items = case.evidence.all()
    unknown = set(evidence) - {i["id"] for i in items}
    if unknown:
        raise ValueError(f"evidence {', '.join(sorted(unknown))} is not registered in case {case.case_id}")
    items = [i for i in items if not evidence or i["id"] in evidence]
    ask = {"terms": [{"kind": t["kind"], "term": t["term"]} for t in s.terms], "ignore_case": ignore_case,
           "hash_lists": [f for f, _ in s.lists], "evidence": [i["id"] for i in items], "max_seconds": max_seconds}
    case.custody.record("search_started", {**ask, "mode": "read-only"})
    complete, item = True, None
    try:
        for item in items:
            path = Path(item["path"])
            s.check()
            now = hash_file(path)
            if now["sha256"] != item["sha256"]:
                case.custody.record("search_refused", {"evidence_id": item["id"], "reason": "fingerprint changed since "
                                    "registration", "sha256_registered": item["sha256"], "sha256_now": now["sha256"]})
                raise ValueError(f"evidence {item['id']} has changed since it was registered. Search refused.")
            _one(s, item, path)
        item = None
        if extracted:
            s.extracted()
    except TimeUp:
        complete = False
        rest = [i["id"] for i in items[items.index(item):]] if item else []
        s.missed.insert(0, f"the time limit of {max_seconds:g} seconds ended the search" + (
            f" in {rest[0]}; not or not completely searched: {', '.join(rest)}" if rest else " in the extracted copies")
            + " (--max-seconds gives more time)")
    if not extracted:
        s.missed.append("extracted copies: left out as asked")
    result = {"tool": {"name": TOOL_NAME, "version": __version__}, "searched_at": utc_now(), **ask, "complete": complete,
              "terms": [{k: t[k] for k in ("number", "kind", "term", "hits", "saved")} for t in s.terms],
              "searched": s.searched, "not_searched": s.missed, "hits": s.hits, "hash_hits": s.hash_hits}
    _save(case, result)
    return result


def _one(s, item, path):
    with open(path, "rb") as handle:
        head = handle.read(4096)
    if s.lists:
        with open(path, "rb") as handle:
            s.hashes(path.stat().st_size, lambda a, n: handle.read(n), source="evidence", evidence=item["id"], path=path.name,
                     volume=None)
    if partitions.disk_kind(head) is None:
        s.other(item, path)
        return
    source = None
    try:
        if ewf.kind(head[:8]):
            source = ewf.EwfSource(path)
            s.missed += [f"{item['id']}: {p}" for p in source.problems]
        with ImageReader(path, source=source, read_budget=1 << 62, seconds=0) as reader:
            reader.deadline = s.deadline
            s.image(item, reader)
    except ewf.NotReadable as exc:
        s.missed.append(f"{item['id']}: not opened as a disk ({exc}); only the bytes of the file itself were searched")
        s.other(item, path)
    finally:
        if source is not None:
            source.close()


def where_text(h) -> str:
    """One short line: which file or place."""
    file = f"{h['path']}" + (f", byte {h['file_offset']:,}" if h.get("file_offset") is not None else "") if h.get("path") else ""
    disk = f"image byte {h['offset']:,}" if h.get("offset") is not None and h.get("volume", "") != "" and h["source"] == "evidence" else ""
    state = "" if h.get("state") in ("file", None) else h["state"]
    return "; ".join(x for x in (h["evidence"], file, disk, state) if x)


def _save(case, r):
    work = case.dir / "work"
    work.mkdir(exist_ok=True)
    stem = f"search-{len(list(work.glob('search-[0-9][0-9][0-9].json'))) + 1:03d}"
    rows = io.StringIO()
    table = csv.writer(rows, lineterminator="\n")
    table.writerow(["search", "kind", "encoding", "evidence", "path", "file_offset", "image_offset", "place", "copy", "before", "match",
                    "after"])
    for h in r["hits"]:
        t = r["terms"][h["term"] - 1]
        table.writerow([formula_safe(code_text("" if v is None else str(v))) for v in (
            t["term"], t["kind"], h["encoding"], h["evidence"], h.get("path"), h.get("file_offset"), h.get("offset"), h.get("state"),
            h.get("copy"), h["before"], h["match"], h["after"])])
    for h in r["hash_hits"]:
        table.writerow([formula_safe(code_text("" if v is None else str(v))) for v in (
            h["hash"], f"hash list {h['list']}, line {h['line']}", h["algorithm"], h["evidence"], h["path"], "", "",
            "deleted file" if h.get("deleted") else h["source"], h.get("copy"), "", h["entry"], "")])
    unchecked = r["not_searched"][:40] + ([f"and {len(r['not_searched']) - 40} more (work file)"] if len(r["not_searched"]) > 40 else [])
    unchecked = unchecked + ALWAYS
    created = []

    def add(title, lines, **kw):
        created.append(case.findings.add(source="search", title=" ".join(title.splitlines()), detail="\n".join(lines),
                                         not_checked=unchecked, location=f"work/{stem}.csv", **kw).id)
    for t in r["terms"]:
        if t["hits"]:
            mine = [h for h in r["hits"] if h["term"] == t["number"]]
            lines = [f"{t['kind'].capitalize()}: {t['term']}", f"Hits: {t['hits']:,}" + (
                f" (the first {t['saved']:,} are in the work file)" if t["saved"] < t["hits"] else "")]
            lines += [f"  {where_text(h)} [{h['encoding']}]: {h['before']}>>{h['match']}<<{h['after']}" for h in mine[:SHOWN]]
            if t["hits"] > SHOWN:
                lines.append(f"  and {t['hits'] - SHOWN:,} more")
            add(f"Search hit: {t['kind']} \"{t['term'][:80]}\", {t['hits']:,} time{'' if t['hits'] == 1 else 's'}", lines, severity="info",
                confidence="high", tags=["search"])
    if r["hash_hits"]:
        lines = [f"  {h['algorithm']} {h['hash']}: {where_text(h)}{' (deleted file)' if h.get('deleted') else ''}; list {h['list']}, "
                 f"line {h['line']}: {h['entry']}" for h in r["hash_hits"][:SHOWN]]
        if len(r["hash_hits"]) > SHOWN:
            lines.append(f"  and {len(r['hash_hits']) - SHOWN:,} more")
        add(f"Files that stand on a hash list: {len(r['hash_hits']):,}", [
            "The content of these files is the same as that of an entry. What the entry means is said by the list, not by this tool."]
            + lines, severity="low", confidence="high", tags=["search", "hash-list"])
    lines = ["Searched: " + "; ".join(r["searched"])] + [f"{t['kind']} \"{t['term']}\": {t['hits']:,} hits" for t in r["terms"]]
    lines += [f"Hash list {f['name']} ({f['hashes']:,} values, {f['lines_without_hash']:,} lines without one)" for f in r["hash_lists"]]
    lines += ([f"Files on a hash list: {len(r['hash_hits']):,}"] if r["hash_lists"] else []) + [MISSING]
    add("Search in the case" + ("" if r["complete"] else ", not complete"), lines, severity="info", confidence="high", tags=["search"])
    r["findings"], outputs = created, {}
    r["summary"] = "\n".join(lines)
    r["not_checked"] = unchecked
    for name, raw in ((f"{stem}.csv", rows.getvalue().encode("utf-8", "replace")),
                      (f"{stem}.json", json.dumps(r, indent=1, ensure_ascii=False).encode("utf-8", "replace"))):
        with open(work / name, "xb") as handle:
            handle.write(raw)
        outputs[name] = {"sha256": hashlib.sha256(raw).hexdigest()}
    r["report_path"] = str(work / f"{stem}.csv")
    case.custody.record("search_finished", {"complete": r["complete"], "hits": [t["hits"] for t in r["terms"]],
                                            "hash_hits": len(r["hash_hits"]), "findings": created, "outputs": outputs})
