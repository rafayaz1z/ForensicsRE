"""Packages next to the Ubuntu list (va-11, gap G58): Python packages, Debian's own packages, and the RPM database. Only files are read, no program is started.

Analogy: after the goods in the main store, also what stands in the side rooms. For Debian and Python packages there is a list to compare with
(the index made by run.py vuln data --debian --osv); snaps: snapparts.py.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import struct
import zlib
from contextlib import closing
from pathlib import Path

from . import installed, secondlists

MAX_ITEMS, MAX_TEXT_FILE = 20000, 4 << 20
PYTHON = ("usr/lib/python3/dist-packages", "usr/lib/python3*/site-packages", "usr/local/lib/python3*/dist-packages", "usr/local/lib/python3*/site-packages",
          "usr/lib64/python3*/site-packages", "opt/*/lib/python3*/site-packages", "root/.local/lib/python3*/site-packages", "home/*/.local/lib/python3*/site-packages",
          "home/*/*/lib/python3*/site-packages",
          "snap/*/current/usr/lib/python3/dist-packages", "snap/*/current/usr/lib/python3*/site-packages", "snap/*/current/usr/local/lib/python3*/dist-packages",      # mounted snaps, the
          "snap/*/current/lib/python3*/site-packages", "snap/*/current/lib/python3*/dist-packages")                                                                     # revision in use (reva-final-11)
NPM = ("usr/share/nodejs", "usr/lib/node_modules", "usr/local/lib/node_modules", "opt/*/node_modules", "opt/*/lib/node_modules", "srv/*/node_modules",
       *(f"snap/*/current/{x}" for x in ("node_modules", "lib/node_modules", "usr/lib/node_modules", "usr/share/nodejs", "app/node_modules", "resources/app/node_modules", "usr/share/*/resources/app/node_modules")))
GEMS = ("var/lib/gems/*/specifications", "usr/lib/ruby/gems/*/specifications", "usr/local/lib/ruby/gems/*/specifications", "usr/share/rubygems-integration/*/specifications")
RPM = ("usr/lib/sysimage/rpm", "var/lib/rpm")
MAX_DATABASE = 1 << 30


def _text(path: Path) -> str | None:
    try:
        with open(path, "rb") as handle:
            return handle.read(MAX_TEXT_FILE).decode("utf-8", "replace")
    except (OSError, ValueError):
        return None


def _head(text: str | None) -> tuple:
    """Name and version in the head of a METADATA or PKG-INFO file."""
    found = dict(reversed(re.findall(r"(?m)^(Name|Version):[ \t]*(\S.*?)[ \t]*\r?$", re.split(r"\r?\n\r?\n", text or "")[0])))
    return found.get("Name", ""), found.get("Version", "")


def python(system) -> tuple:
    """([{"name", "version", "where"}], notes)"""
    base, out, notes, seen = Path(system), [], [], set()
    for pattern in PYTHON:
        try:
            folders = sorted(base.glob(pattern))
        except OSError:
            folders = []
        for folder in folders:
            real = os.path.realpath(folder)
            if real in seen:
                continue
            seen.add(real)
            try:
                entries = sorted(os.listdir(folder))
            except OSError as exc:
                notes.append(f"{folder} could not be read ({exc.strerror})")
                continue
            for entry in entries:
                if not entry.endswith((".dist-info", ".egg-info")) or len(out) >= MAX_ITEMS:
                    continue
                path = folder / entry
                name, version = _head(_text(path / "METADATA" if entry.endswith(".dist-info") else path / "PKG-INFO" if path.is_dir() else path))
                if name and version:
                    out.append({"name": name, "version": version, "where": "/" + folder.relative_to(base).as_posix()})
                else:
                    notes.append(f"{entry} in {folder} names no package and version")
    return out, notes[:50]


def npm(system) -> tuple:
    """([{"name", "version", "where"}], notes): every package.json that is the top of a package, also packages inside packages."""
    base, out, notes, seen = Path(system), [], [], set()
    for folder in [f for pattern in NPM for f in sorted(base.glob(pattern))]:
        for here, folders, files in os.walk(folder):
            folders.sort()
            parts = Path(here).relative_to(folder.parent).parts
            top = parts[-2:-1] in (("nodejs",), ("node_modules",)) or parts[-3:-2] in (("nodejs",), ("node_modules",)) and parts[-2].startswith("@")
            if not top or "package.json" not in files:
                continue
            if len(out) >= MAX_ITEMS:
                return out, [*notes[:50], "too many npm packages: the rest was left out"]
            try:
                data = json.loads(_text(Path(here) / "package.json") or "")
                name, version = data["name"], data["version"]
                if isinstance(name, str) and isinstance(version, str) and (name, version) not in seen:
                    seen.add((name, version))
                    out.append({"name": name, "version": version, "where": "/" + Path(here).relative_to(base).as_posix()})
            except (ValueError, KeyError, TypeError, RecursionError):
                notes.append(f"{Path(here).relative_to(base).as_posix()}/package.json names no package and version")
    return out, notes[:50]


def gems(system) -> tuple:
    """Ruby packages by the names of their description files: name-version.gemspec, name-version-platform.gemspec."""
    base, out, notes = Path(system), {}, []
    for folder in [f for pattern in GEMS for f in sorted(base.glob(pattern))]:
        for path in sorted(folder.rglob("*.gemspec")):
            found = re.fullmatch(r"(.+?)-(\d[0-9A-Za-z.]*)(?:-[\w.-]+)?", path.stem)
            if found:
                out.setdefault((found[1], found[2]), {"name": found[1], "version": found[2], "where": "/" + folder.relative_to(base).as_posix()})
            else:
                notes.append(f"{path.name} names no version")
    return list(out.values()), notes[:50]


# ------------------------------------------------------------------------------------------------ RPM
def _header(blob: bytes) -> dict:
    """Name, version, release, epoch, processor of one package head: two numbers, an index of 16 bytes per entry, the values."""
    count, size = struct.unpack_from(">II", blob)
    if not 0 < count < 1 << 16 or 8 + 16 * count + size > len(blob):
        raise ValueError("damaged head")
    store, out = 8 + 16 * count, {}
    wanted = {1000: "name", 1001: "version", 1002: "release", 1003: "epoch", 1022: "arch"}
    for i in range(count):
        tag, kind, at, _n = struct.unpack_from(">IIiI", blob, 8 + 16 * i)
        if tag in wanted and 0 <= at < size:
            if kind == 4:
                out[wanted[tag]] = str(struct.unpack_from(">I", blob, store + at)[0])
            elif kind in (6, 9):
                out[wanted[tag]] = blob[store + at:blob.index(b"\0", store + at)].decode("utf-8", "replace")
    if not out.get("name"):
        raise ValueError("a package without a name")
    return out


MAX_RPM_FILE, MAX_HEAD = 2 << 30, 64 << 20


def _pages(path: Path):
    """(read(page number) -> bytes, page size, byte order) of a Berkeley DB file; ValueError when it is none."""
    handle = path.open("rb")
    meta = handle.read(512)
    for order in "<>":
        if len(meta) >= 26 and struct.unpack_from(order + "I", meta, 12)[0] == 0x061561:
            size = struct.unpack_from(order + "I", meta, 20)[0]
            break
    else:
        handle.close()
        raise ValueError("not a Berkeley DB hash file")
    if size not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
        handle.close()
        raise ValueError(f"page size {size} is not possible")

    def read(number: int) -> bytes:
        handle.seek(number * size)
        page = handle.read(size)
        if len(page) != size:
            raise ValueError(f"page {number} lies behind the end of the file")
        return page
    return read, size, order, handle


def bdb_values(path: Path) -> tuple:
    """([values], notes) of a Berkeley DB hash file (the old RPM database "Packages"): every page is read in turn, never written."""
    if path.stat().st_size > MAX_RPM_FILE:
        return [], [f"{path.name} is larger than {MAX_RPM_FILE >> 30} GiB; not read"]
    read, size, order, handle = _pages(path)
    out, notes = [], []
    with handle:
        last = path.stat().st_size // size
        for number in range(1, last):
            page = read(number)
            entries, kind = struct.unpack_from(order + "H", page, 20)[0], page[25]
            if kind not in (2, 13) or 26 + 2 * entries > size:          # 13 hash page, 2 old unsorted hash page; overflow pages are read through their chain
                continue
            spots = struct.unpack_from(order + f"{entries}H", page, 26)
            for i in range(1, entries, 2):                             # key, value, key, value ...
                at, end = spots[i], spots[i - 1]
                if not 26 <= at < end <= size:
                    notes.append(f"page {number}: an entry lies outside the page")
                    continue
                if page[at] == 1:                                      # the value stands in the page
                    out.append(page[at + 1:end])
                elif page[at] == 3:                                    # the value stands in a chain of overflow pages
                    first, total = struct.unpack_from(order + "II", page, at + 4)
                    if total > MAX_HEAD:
                        notes.append(f"page {number}: a value of {total} bytes is too large; not read")
                        continue
                    blob, seen, link = bytearray(), set(), first
                    while link and link not in seen and len(blob) < total:
                        seen.add(link)
                        if link >= last:
                            break
                        more = read(link)
                        if more[25] != 7:
                            break
                        length = struct.unpack_from(order + "H", more, 22)[0]
                        blob += more[26:26 + length]
                        link = struct.unpack_from(order + "I", more, 16)[0]
                    if len(blob) != total:
                        notes.append(f"page {number}: a chain of overflow pages is broken ({len(blob)} of {total} bytes)")
                        continue
                    out.append(bytes(blob))
                else:
                    notes.append(f"page {number}: a kind of entry that is not read ({page[at]})")
    return out, notes


def ndb_values(path: Path) -> tuple:
    """([values], notes) of the "ndb" form of RPM (Packages.db, SUSE and others): a table of slots, each pointing to one package head with a check value."""
    if path.stat().st_size > MAX_RPM_FILE:
        return [], [f"{path.name} is larger than {MAX_RPM_FILE >> 30} GiB; not read"]
    data = path.read_bytes()
    if len(data) < 32 or data[:4] != b"RpmP":
        raise ValueError("not an RPM ndb file")
    version, _generation, pages = struct.unpack_from("<III", data, 4)
    if version != 0 or not 0 < pages <= len(data) // 4096 + 1:
        raise ValueError(f"an ndb file of another kind (version {version}, {pages} slot pages)")
    out, notes = [], []
    for at in range(32, min(pages * 4096, len(data)) - 15, 16):
        magic, number, block, count = struct.unpack_from("<4sIII", data, at)
        if magic != b"Slot" or not number:
            continue
        start, end = block * 16, (block + count) * 16
        if end > len(data) or count < 2:
            notes.append(f"slot of package {number}: lies outside the file")
            continue
        head, own, _gen, length = struct.unpack_from("<4sIII", data, start)
        if head != b"BlbS" or own != number or 16 + length + 12 > end - start:
            notes.append(f"package {number}: its head does not start as it should")
            continue
        blob = data[start + 16:start + 16 + length]
        tail = end - 12
        check, again, mark = struct.unpack_from("<I I 4s", data, tail)
        if mark != b"BlbE" or again != length:
            notes.append(f"package {number}: its end mark is missing")
            continue
        if check != zlib.adler32(data[start:tail]):                     # head, value and filling up to the end mark
            notes.append(f"package {number}: the check value does not fit; read anyway")
        out.append(blob)
    return out, notes


def modules(system) -> list:
    """[(name, stream, state, profiles)] of the module streams that dnf keeps (RHEL 8 and later, Fedora): /etc/dnf/modules.d/*.module"""
    out = []
    folder = Path(system) / "etc/dnf/modules.d"
    for path in sorted(folder.glob("*.module"))[:500] if folder.is_dir() else []:
        text = _text(path) or ""
        for block in re.split(r"(?m)^\s*\[", text)[1:]:
            values = dict(re.findall(r"(?m)^\s*(\w+)\s*=\s*(.*?)\s*$", block))
            if values.get("name"):
                out.append((values["name"], values.get("stream", ""), values.get("state", ""), values.get("profiles", "")))
    return out


def _heads(values: list, notes: list) -> list:
    out = []
    for blob in values:
        try:
            out.append(_header(blob))
        except (ValueError, struct.error, TypeError, IndexError):
            notes.append("one package head could not be read")
    return [p for p in out if p["name"] != "gpg-pubkey"]


def wal_joined(path: Path, journal: Path) -> tuple:
    """(the database with the finished changes of its journal, how many changes); in memory only, both files stay as they are (reva-final-11).
    After sqlite.org/fileformat2.html, "The Write-Ahead Log": a change counts when its sums fit and its last page says so."""
    if path.stat().st_size > MAX_DATABASE or journal.stat().st_size > MAX_DATABASE:
        raise ValueError("larger than the limit")
    raw, wal = path.read_bytes(), journal.read_bytes()
    magic, form, size, _turn, salt1, salt2, one, two = struct.unpack_from(">8I", wal)
    if magic not in (0x377F0682, 0x377F0683) or form != 3007000 or size < 512 or size & size - 1 or size > 65536:
        raise ValueError("it has another form")
    order = ">" if magic & 1 else "<"

    def summed(data: bytes, a: int, b: int) -> tuple:
        words = struct.unpack(f"{order}{len(data) // 4}I", data)
        for x, y in zip(words[::2], words[1::2]):
            a = a + x + b & 0xFFFFFFFF
            b = b + y + a & 0xFFFFFFFF
        return a, b
    sums = summed(wal[:24], 0, 0)
    if sums != (one, two):
        raise ValueError("its sums do not fit")
    pages, waiting, finished, length = {}, {}, 0, 0
    for at in range(32, len(wal) - 24 - size + 1, 24 + size):
        number, after, s1, s2, one, two = struct.unpack_from(">6I", wal, at)
        if (s1, s2) != (salt1, salt2):
            break                                             # older content that was not overwritten
        body = wal[at + 24:at + 24 + size]
        sums = summed(wal[at:at + 8] + body, *sums)
        if sums != (one, two) or not number:
            break
        waiting[number] = body
        if after:
            pages.update(waiting)
            waiting, finished, length = {}, finished + 1, after
    if not finished:
        return None, 0
    out = bytearray(raw[:length * size].ljust(length * size, b"\0"))
    for number, body in pages.items():
        if number <= length:
            out[(number - 1) * size:number * size] = body
    out[18:20] = b"\1\1"                                      # "no journal": only in this copy in memory
    return bytes(out), finished


def rpm(system) -> tuple:
    """(packages or None, notes). The SQLite form (Fedora 33, RHEL 9 and later), the Berkeley DB form (RHEL 7 and 8, CentOS, older Fedora) and the ndb form (SUSE)."""
    for folder in RPM:
        base = Path(system) / folder
        path = base / "rpmdb.sqlite"
        if path.is_file():
            notes, out, joined = [], [], None
            journal = base / "rpmdb.sqlite-wal"
            if journal.is_file() and journal.stat().st_size:
                try:
                    joined, changes = wal_joined(path, journal)
                    notes.append(f"read in the SQLite form together with its journal rpmdb.sqlite-wal ({changes} finished changes that are not yet in the main file)" if changes else
                                 "the journal rpmdb.sqlite-wal holds no finished change; the main file was read alone")
                except (OSError, ValueError, struct.error) as exc:
                    notes.append(f"the RPM database has changes that are not yet in its main file (rpmdb.sqlite-wal); they were not read: {exc}")
            try:                                              # immutable: SQLite writes nothing next to the file
                with closing(sqlite3.connect(":memory:" if joined else path.resolve().as_uri() + "?mode=ro&immutable=1", uri=not joined)) as db:
                    if joined:
                        db.deserialize(joined)
                    for (blob,) in db.execute("select blob from Packages"):
                        try:
                            out.append(_header(blob))
                        except (ValueError, struct.error, TypeError):
                            notes.append("one package head could not be read")
            except sqlite3.Error as exc:
                return None, [f"the RPM database could not be read ({exc})"]
            return [p for p in out if p["name"] != "gpg-pubkey"], list(dict.fromkeys(notes))
        for name, reader, form in (("Packages.db", ndb_values, "ndb"), ("Packages", bdb_values, "Berkeley DB")):
            if (base / name).is_file():
                try:
                    values, notes = reader(base / name)
                except (OSError, ValueError, struct.error) as exc:
                    return None, [f"the RPM database ({form} form, {folder}/{name}) could not be read: {exc}"]
                notes = [f"read in the {form} form ({folder}/{name}), with our own reader", *notes]
                return _heads(values, notes), list(dict.fromkeys(notes))
    return None, []


# ------------------------------------------------------------------------------------------------ Debian
def sources(status: str) -> dict:
    """{source package: (version of the source, [installed packages])}"""
    out = {}
    for block in re.split(r"\n[ \t]*\n", status.replace("\r\n", "\n")):
        fields = dict(re.findall(r"(?m)^([A-Za-z-]+):[ \t]*(.*)$", block))
        if fields.get("Status", "").split()[2:3] == ["installed"] and fields.get("Package") and fields.get("Version"):
            found = re.fullmatch(r"(\S+)(?:\s+\((\S+)\))?", fields.get("Source", fields["Package"]).strip())
            name, version = (found[1], found[2] or fields["Version"]) if found else (fields["Package"], fields["Version"])
            out.setdefault((name, version), []).append(fields["Package"])
    return out


def debian(db, status: str, codename: str) -> dict:
    """{"repaired": [(source, installed, cve, repaired version, urgency, packages)], "open": [...]} from the tracker, for exactly this release."""
    if not db.execute("select 1 from debrelease where release=? limit 1", (codename,)).fetchone():
        raise ValueError(f"the Debian list in this index has no release {codename or 'without a name'}; nothing was compared")
    out, checked = {"repaired": [], "open": []}, 0
    for (name, version), packages in sorted(sources(status).items()):
        for cve, state, fixed, urgency in db.execute("select cve, state, fixed, urgency from debrelease where source=? and release=? order by cve", (name, codename)):
            checked += 1
            if state == "resolved":
                if fixed != "0" and installed.compare(version, fixed) < 0:
                    out["repaired"].append((name, version, cve, fixed, urgency, packages))
            else:
                out["open"].append((name, version, cve, "", urgency, packages))
    return {**out, "checked": checked}


def advisories(db, packages: list, kind: str = "PyPI") -> list:
    """[(package, [entries])] of the packages that OSV names."""
    return [(p, hits) for p in packages if (hits := secondlists.python(db, p["name"], p["version"], kind))]
