"""RPM packages against the security lists of their own distribution (va-22, gap G58). Offline files, only read.

Three forms: OSV's all.zip of "Rocky Linux", "AlmaLinux" or "Red Hat"; the updateinfo file of Fedora (.xml, .gz, .xz, .bz2, .zst).
Analogy: each car maker has its own recall list, and only the list of the right maker and year is used.
A hit means: the list names a newer package as the repaired one. Whether the weakness can be used here is not known.
"""
from __future__ import annotations

import hashlib
import json
import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree

MAX_PLAIN, MAX_ENTRY = 600 << 20, 64 << 20
TABLES = "create table if not exists rpmfix(distro text, name text, epoch text, version text, release text, id text, cves text, severity text, text text, arch text);"
MODULE = re.compile(r"\.module[+_]")


# ------------------------------------------------------------------------------------------------ version order
def compare(a: str, b: str) -> int:
    """The order of rpm (rpmvercmp): pieces of digits or letters; ~ comes before everything, ^ after the plain version."""
    if a == b:
        return 0
    while a or b:
        a, b = re.sub(r"^[^A-Za-z0-9~^]+", "", a), re.sub(r"^[^A-Za-z0-9~^]+", "", b)
        if a[:1] == "~" or b[:1] == "~":
            if a[:1] != "~":
                return 1
            if b[:1] != "~":
                return -1
            a, b = a[1:], b[1:]
            continue
        if a[:1] == "^" or b[:1] == "^":
            if not a:
                return -1
            if not b:
                return 1
            if a[0] != "^":
                return 1
            if b[0] != "^":
                return -1
            a, b = a[1:], b[1:]
            continue
        if not (a and b):
            break
        digits = a[0] in "0123456789"
        kind = r"[0-9]+" if digits else r"[A-Za-z]+"
        one, two = re.match(kind, a)[0], re.match(kind, b)
        if two is None:
            return 1 if digits else -1                                     # numbers count as newer than letters
        two = two[0]
        a, b = a[len(one):], b[len(two):]
        if digits:
            one, two = one.lstrip("0"), two.lstrip("0")
            if len(one) != len(two):
                return 1 if len(one) > len(two) else -1
        if one != two:
            return 1 if one > two else -1
    return (a > b) - (a < b)                                               # at most one of them still holds something


def newer(a: tuple, b: tuple) -> int:
    """(epoch, version, release) of both; 1 when a is newer."""
    one, two = int(a[0] or 0), int(b[0] or 0)
    return (one > two) - (one < two) or compare(a[1], b[1]) or compare(a[2], b[2])


def split(text: str) -> tuple | None:
    """epoch:version-release"""
    m = re.fullmatch(r"(?:(\d+):)?([^:-]+)-([^:-]+)", text, re.ASCII)
    return (m[1] or "0", m[2], m[3]) if m else None


# ------------------------------------------------------------------------------------------------ the lists
def distro_of(ecosystem: str, purl: str) -> str | None:
    """rocky:9, almalinux:9, rhel:9; None for side lines (cloud kernel, extended support), whose versions do not fit a normal system."""
    if m := re.fullmatch(r"Rocky Linux:(\d+)", ecosystem):
        return None if "-sig-" in purl else f"rocky:{m[1]}"
    if m := re.fullmatch(r"AlmaLinux:(\d+)", ecosystem):
        return f"almalinux:{m[1]}"
    if m := re.fullmatch(r"Red Hat:enterprise_linux:(\d+)(?:\.\d+)?(?:::\w+)?", ecosystem):
        return f"rhel:{m[1]}"
    return None


def _osv(path: Path):
    with zipfile.ZipFile(path) as box:
        for item in box.infolist():
            if not item.filename.endswith(".json") or item.file_size > MAX_ENTRY:
                continue
            entry = json.loads(box.read(item))
            if entry.get("withdrawn"):
                continue
            cves = " ".join(sorted({x for x in [*entry.get("aliases", []), *entry.get("upstream", []), *entry.get("related", [])] if x.startswith("CVE-")}))
            summary = " ".join((entry.get("summary") or "").split())
            level = re.match(r"(Critical|Important|Moderate|Low):", summary)
            for part in entry.get("affected", []):
                package = part.get("package", {})
                distro = distro_of(package.get("ecosystem", ""), package.get("purl", ""))
                for span in part.get("ranges", []) if distro else []:
                    for event in span.get("events", []):
                        if fixed := split(event.get("fixed", "")):
                            yield (distro, package["name"], *fixed, entry["id"], cves, level[1] if level else "", summary[:300], ""), entry.get("modified", "")[:10]


def _plain(path: Path):
    """The opened file, whatever it is packed with."""
    with open(path, "rb") as handle:
        head = handle.read(6)
    if head[:2] == b"\x1f\x8b":
        import gzip
        return gzip.open(path)
    if head == b"\xfd7zXZ\0":
        import lzma
        return lzma.open(path)
    if head[:3] == b"BZh":
        import bz2
        return bz2.open(path)
    if head[:4] == b"\x28\xb5\x2f\xfd":
        try:
            from compression import zstd
        except ImportError:
            raise ValueError(f"{path.name} is packed with zstd, which needs Python 3.14 or newer; unpack it first (zstd -d)") from None
        return zstd.open(path)
    return open(path, "rb")


class _Limit:
    """Stops when a small file grows without end, and refuses declarations of own entities."""
    def __init__(self, handle):
        self.handle, self.left, self.tail = handle, MAX_PLAIN, b""

    def read(self, size=-1):
        piece = self.handle.read(1 << 16 if size < 0 else size)
        self.left -= len(piece)
        if self.left < 0:
            raise ValueError("the list is larger than 600 MiB when unpacked; nothing was read")
        if b"<!DOCTYPE" in self.tail + piece or b"<!ENTITY" in self.tail + piece:
            raise ValueError("the list declares its own entities; nothing was read")
        self.tail = piece[-10:]
        return piece


def _updateinfo(path: Path):
    with _plain(path) as handle:
        root = None
        for event, node in ElementTree.iterparse(_Limit(handle), ("start", "end")):
            if root is None:
                if node.tag != "updates":
                    raise ValueError(f"{path.name} is no updateinfo file")
                root = node
            if event != "end" or node.tag != "update":
                continue
            release = re.fullmatch(r"Fedora (\d+)", (node.findtext("release") or "").strip())
            if node.get("type") == "security" and release:
                title = " ".join((node.findtext("title") or "").split())
                words = title + " " + (node.findtext("description") or "") + " " + " ".join(x.get("title") or "" for x in node.iter("reference"))
                cves, when = " ".join(sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", words)))), node.find("issued")
                for p in node.iter("package"):
                    if p.get("arch") != "src" and p.get("name") and p.get("version") and p.get("release"):
                        yield ((f"fedora:{release[1]}", p.get("name"), p.get("epoch") or "0", p.get("version"), p.get("release"), node.findtext("id") or "", cves, node.findtext("severity") or "", title[:300],
                                p.get("arch") or ""), (when.get("date") or "")[:10] if when is not None else "")
            root.clear()


def add(db, path: Path) -> dict:
    """Put one list into the index."""
    path, digest, count, newest = Path(path), hashlib.sha256(), 0, ""
    with open(path, "rb") as handle:
        while piece := handle.read(1 << 20):
            digest.update(piece)
    rows = set()
    try:
        for row, when in _osv(path) if zipfile.is_zipfile(path) else _updateinfo(path):
            rows.add(row)
            newest = max(newest, when)
    except (ElementTree.ParseError, EOFError, OSError, KeyError, zipfile.BadZipFile) as exc:
        raise ValueError(f"{path.name} could not be read ({exc})") from None
    if not rows:
        raise ValueError(f"{path.name} holds no security entries for Fedora, Rocky Linux, AlmaLinux or Red Hat")
    count = len(rows)
    db.executemany("insert into rpmfix values(?,?,?,?,?,?,?,?,?,?)", sorted(rows))
    db.execute("create index if not exists by_rpm on rpmfix(distro, name)")
    return {"sha256": digest.hexdigest(), "entries": count, "as_of": newest}


# ------------------------------------------------------------------------------------------------ the comparison
def distro(release: dict) -> str:
    return f"{release.get('ID', '')}:{release.get('VERSION_ID', '').split('.')[0]}"


def match(db, packages: list, release: dict) -> list:
    """[{package, id, cves, severity, text, fixed}] for this distribution and release; raises when the index has no list for it."""
    name = distro(release)
    if not db.execute("select 1 from rpmfix where distro=? limit 1", (name,)).fetchone():
        raise ValueError(f"the index holds no list for {release.get('PRETTY_NAME') or name}")
    newest: dict = {}
    for p in packages:                                                     # several kernels can be installed; the newest one counts here
        mine, key = (p.get("epoch", "0"), p.get("version", ""), p.get("release", "")), (p["name"], p.get("arch", ""))
        if key not in newest or newer(mine, newest[key][0]) > 0:
            newest[key] = (mine, p)
    out = []
    for (title, arch), (mine, p) in sorted(newest.items()):
        hits: dict = {}
        for r in db.execute("select epoch, version, release, id, cves, severity, text, arch from rpmfix where distro=? and name=?", (name, title)):
            if r[7] and arch and r[7] != arch or bool(MODULE.search(r[2])) != bool(MODULE.search(mine[2])):
                continue                                                   # another processor; or one is from a module and the other is not
            if newer(r[:3], mine) > 0 and (r[3] not in hits or newer(r[:3], hits[r[3]][:3]) < 0):
                hits[r[3]] = r
        out += [{"name": title, "arch": arch, "installed": _evr(mine), "fixed": _evr(r[:3]), "id": r[3], "cves": r[4].split(), "severity": r[5], "text": r[6]} for r in sorted(hits.values(), key=lambda r: r[3])]
    return out


def _evr(parts) -> str:
    return f"{parts[0]}:{parts[1]}-{parts[2]}" if parts[0] not in ("", "0") else f"{parts[1]}-{parts[2]}"
