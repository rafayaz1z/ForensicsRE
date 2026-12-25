"""Further offline lists next to NVD (va-09, gap G58): Debian's security tracker (C programs) and OSV (Python packages). Standard library only.

Analogy: a second recall list by another publisher. Where both name a car, the hint is stronger; where only one does, a person has to look.
Both are put into the same index file as the NVD entries (run.py vuln data --debian FILE --osv FILE). Nothing is asked online.
"""
from __future__ import annotations

import hashlib
import json
import re
import zipfile
from collections import Counter
from pathlib import Path

from . import cvedata

TABLES = """create table deb(source text, cve text, state text, fixed text, upstream text, revision text, text text);
create table debrelease(source text, release text, cve text, state text, fixed text, urgency text);
create table osv(name text, id text, aliases text, text text, versions text, ranges text);
create table osvkind(kind text)"""
MAX_ENTRY = 64 << 20
SOURCES = {("openbsd", "openssh"): "openssh", ("dropbear_ssh_project", "dropbear_ssh"): "dropbear", ("vsftpd_project", "vsftpd"): "vsftpd", ("proftpd", "proftpd"): "proftpd-dfsg",
           ("exim", "exim"): "exim4", ("dovecot", "dovecot"): "dovecot", ("mariadb", "mariadb"): "mariadb", ("f5", "nginx"): "nginx", ("nginx", "nginx"): "nginx",
           ("apache", "http_server"): "apache2", ("lighttpd", "lighttpd"): "lighttpd", ("openprinting", "cups"): "cups", ("apple", "cups"): "cups", ("isc", "bind"): "bind9",
           ("nlnetlabs", "unbound"): "unbound", ("powerdns", "authoritative"): "pdns", ("thekelleys", "dnsmasq"): "dnsmasq", ("eclipse", "jetty"): "jetty12"}


def upstream(version: str) -> tuple:
    """Debian's "1:10.5p1-1" -> ("10.5p1", "1"): the version of the makers and Debian's own number."""
    text = re.sub(r"^\d+:", "", version)
    main, _, revision = text.rpartition("-") if "-" in text else (text, "", "")
    return re.sub(r"(?:[+~.](?:dfsg|ds|repack|really)|~).*$", "", main), revision


def add_debian(db, path: Path) -> dict:
    raw = Path(path).read_bytes()
    doc = json.loads(raw)
    rows, releases = [], []
    for source, entries in doc.items():
        for cve, body in entries.items():
            releases += [(source, name, cve, r.get("status", ""), r.get("fixed_version", ""), r.get("urgency", "")) for name, r in body.get("releases", {}).items()]
            sid = body.get("releases", {}).get("sid")
            if sid and cve.startswith("CVE-"):
                fixed = sid.get("fixed_version", "")
                rows.append((source, cve, "not affected" if fixed == "0" else sid.get("status", ""), fixed, *upstream(fixed), " ".join(body.get("description", "").split())[:cvedata.MAX_TEXT]))
    if not rows:
        raise ValueError(f"{Path(path).name} is not the list of the Debian security tracker")
    db.executemany("insert into deb values(?,?,?,?,?,?,?)", rows)
    db.executemany("insert into debrelease values(?,?,?,?,?,?)", releases)
    db.execute("create index by_release on debrelease(source, release)")
    return {"sha256": hashlib.sha256(raw).hexdigest(), "entries": len(rows)}


def add_osv(db, path: Path) -> dict:
    """all.zip of one ecosystem from OSV; Python (PyPI), npm, Ruby, Go and Rust (crates.io) packages are kept."""
    digest, rows, newest, kinds = hashlib.sha256(), [], "", Counter()              # kinds: how many entries are about exactly this set of languages
    with open(path, "rb") as handle:
        while piece := handle.read(1 << 20):
            digest.update(piece)
    with zipfile.ZipFile(path) as box:
        for item in box.infolist():
            if not item.filename.endswith(".json") or item.file_size > MAX_ENTRY:
                continue
            entry = json.loads(box.read(item))
            if entry.get("withdrawn"):
                continue
            newest = max(newest, entry.get("modified", "")[:10])
            kinds[frozenset(k for part in entry.get("affected", []) if (k := part.get("package", {}).get("ecosystem")) in KINDS)] += 1
            for part in entry.get("affected", []):
                kind = part.get("package", {}).get("ecosystem")
                if kind in KINDS:
                    ranges = [r["events"] for r in part.get("ranges", []) if r.get("type") in ("ECOSYSTEM", "SEMVER")]
                    rows.append((stored(part["package"]["name"], kind), entry["id"], " ".join(entry.get("aliases", [])), " ".join((entry.get("summary") or entry.get("details", "")).split())[:cvedata.MAX_TEXT],
                                 json.dumps(part.get("versions", [])), json.dumps(ranges)))
    if not rows:
        raise ValueError(f"{Path(path).name} holds no OSV entries for Python, npm, Ruby, Go or Rust packages")
    db.executemany("insert into osv values(?,?,?,?,?,?)", rows)
    one = Counter()
    for some, n in kinds.items():
        one.update(dict.fromkeys(some, n))
    main = one.most_common(1)[0][0]                                          # another language counts only when entries are about it and not about the main one:
    listed = {main} | {k for some in kinds if main not in some for k in some}   # in OSV's file of one language, every entry is about that language too
    db.executemany("insert into osvkind values(?)", [(k,) for k in sorted(listed)])
    return {"sha256": digest.hexdigest(), "entries": len(rows), "as_of": newest}


def has(db, table: str) -> bool:
    return bool(db.execute("select 1 from sqlite_master where name=? and type='table'", (table,)).fetchone() and db.execute(f"select 1 from {table} limit 1").fetchone())


def debian(db, vendor: str, product: str, version: str) -> dict | None:
    """What Debian's list says about this version of the makers; None when it has no such package."""
    source = SOURCES.get((vendor, product), product.replace("_", "-"))
    rows = [dict(r) for r in db.execute("select * from deb where source=? order by cve desc", (source,))]
    if not rows or not version:
        return None
    out = {"source": source, "later": [], "open": [], "same": [], "not_affected": []}
    for r in rows:
        if r["state"] == "not affected":
            out["not_affected"].append(r["cve"])
        elif r["state"] != "resolved":
            out["open"].append(r["cve"])
        elif (order := cvedata.compare(version, r["upstream"])) < 0:
            out["later"].append((r["cve"], r["fixed"]))
        elif order == 0 and not re.fullmatch(r"0\.\d+|1|1~.*|", r["revision"]):
            out["same"].append((r["cve"], r["fixed"]))                     # repaired by Debian inside the same version of the makers
    return out


def against(nvd_ids, second: dict) -> dict:
    """The two lists next to each other."""
    here, there = set(nvd_ids), {c for c, _ in second["later"]} | set(second["open"])
    return {"both": sorted(here & there), "only_nvd": sorted(here - there), "only_debian": sorted(there - here)}


# ------------------------------------------------------------------------------------------------ Python packages
_PEP = re.compile(r"v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|alpha|b|beta|c|rc|pre|preview)[-_.]?(\d*))?(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?dev[-_.]?(\d*))?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?", re.I)
_STEP = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


def has_kind(db, kind: str) -> bool:
    """Does the index hold OSV entries of this kind of package?"""
    prefix = {"npm": "npm:", "RubyGems": "gem:", "Go": "go:", "crates.io": "crate:"}.get(kind)
    if not has(db, "osv"):
        return False
    if has(db, "osvkind"):                                               # the list of one language also holds a few entries of others: that is no comparison (reva-final-11)
        return bool(db.execute("select 1 from osvkind where kind=?", (kind,)).fetchone())
    if prefix:
        return bool(db.execute("select 1 from osv where name>=? and name<? limit 1", (prefix, prefix[:-1] + ";")).fetchone())
    return bool(db.execute("select 1 from osv where name not like '%:%' limit 1").fetchone())


def normal(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def pep440(text: str) -> tuple | None:
    """A key that sorts Python package versions (PEP 440); None when it is no such version."""
    m = _PEP.fullmatch(text.strip())
    if not m:
        return None
    numbers = [int(x) for x in m[2].split(".")]
    while len(numbers) > 1 and not numbers[-1]:
        numbers.pop()
    post = int(m[5] or m[7] or 0) if m[5] or m[6] else -1
    dev = (0, int(m[8] or 0)) if m[8] is not None else (1, 0)
    pre = (_STEP[m[3].lower()], int(m[4] or 0)) if m[3] else (-1, 0) if post == -1 and dev[0] == 0 else (3, 0)
    local = tuple((1, int(x), "") if x.isdigit() else (0, 0, x.lower()) for x in re.split(r"[-_.]", m[9])) if m[9] else ()
    return int(m[1] or 0), tuple(numbers), pre, post, dev, local


def semver(text: str) -> tuple | None:
    """A key that sorts npm versions (semver.org, point 11)."""
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?", text.strip(), re.ASCII)
    if not m:
        return None
    before = tuple((0, int(x), "") if x.isdigit() else (1, 0, x) for x in m[4].split(".")) if m[4] else ()
    return int(m[1]), int(m[2]), int(m[3]), not m[4], before


def gem(text: str) -> tuple | None:
    """A key that sorts Ruby versions (Gem::Version): letters come before numbers, zeros before letters and at the end do not count."""
    if not re.fullmatch(r"\d+(?:[.-]?[0-9A-Za-z]+)*", text.strip(), re.ASCII):
        return None
    parts = re.findall(r"\d+|[A-Za-z]+", text.strip().replace("-", ".pre."))
    at = next((i for i, p in enumerate(parts) if not p.isdigit()), len(parts))
    sides = []
    for side in (parts[:at], parts[at:]):
        while side and side[-1] == "0" or side and side[-1].isdigit() and int(side[-1]) == 0:
            side = side[:-1]
        sides.append(side)
    return (*((1, int(p), "") if p.isdigit() else (-1, 0, p) for p in sides[0] + sides[1]), (0, 0, ""))


KINDS = {"PyPI": (lambda name: normal(name), pep440), "npm": (lambda name: "npm:" + name, semver), "RubyGems": (lambda name: "gem:" + name, gem),
         "Go": (lambda name: "go:" + name, semver), "crates.io": (lambda name: "crate:" + name, semver)}


def stored(name: str, kind: str) -> str:
    return KINDS[kind][0](name)


def in_events(version: str, events: list, key_of=pep440) -> bool | None:
    """Is the version between "introduced" and "fixed" (or "last_affected")? None when a version cannot be read."""
    here, inside = key_of(version), False
    if here is None:
        return None
    marks = []
    for e in events:
        for kind, text in e.items():
            key = key_of(text) if text != "0" else ((-2,),) if key_of is gem else (-1,)
            if kind in ("introduced", "fixed", "last_affected"):
                if key is None:
                    return None
                marks.append((key, kind == "introduced", kind))
    for key, _, kind in sorted(marks, key=lambda m: (m[0], m[2] == "introduced")):
        if kind == "introduced" and here >= key:
            inside = True
        elif kind == "fixed" and here >= key or kind == "last_affected" and here > key:
            inside = False
    return inside


def python(db, name: str, version: str, kind: str = "PyPI") -> list:
    """[{"id", "aliases", "text", "fixed", "why"}] for one installed package."""
    out, key_of = [], KINDS[kind][1]
    for r in db.execute("select * from osv where name=? order by id", (stored(name, kind),)):
        ranges, listed = json.loads(r["ranges"]), json.loads(r["versions"])
        hit = next((e for e in ranges if in_events(version, e, key_of)), None)
        if hit is None and version not in listed:
            continue
        fixed = [e["fixed"] for e in hit or [] if "fixed" in e and key_of(e["fixed"]) and key_of(version) and key_of(e["fixed"]) > key_of(version)]
        out.append({"id": r["id"], "aliases": r["aliases"].split(), "text": r["text"], "fixed": min(fixed, key=key_of) if fixed else "",
                    "why": "inside a listed range" if hit is not None else "listed version"})
    return out
