"""Offline CVE match (va-03, gap G58): which entries of the NVD list name this product in this version. No internet, standard library only.

Analogy: a recall list for cars. A match means "your model and year stand on the list", not "your car has the fault": it may have been repaired
(distributions such as Ubuntu repair without changing the version), or the part may not be in use. Every match is "possible, based on the version".

The list: NVD files (nvdcve-2.0-YEAR.json.gz) that the examiner downloads; build() makes one index file from them (SQLite, a plain local file).
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import re
import sqlite3
from concurrent.futures import ProcessPoolExecutor
from contextlib import closing
from pathlib import Path

FORMAT = "forensicsre-cve-index/1"
MAX_TEXT = 400
SAYS = "possible, based on the version; not tested on the target"
TABLES = """create table info(key text primary key, value text); create table cve(id text primary key, score real, severity text, cvss text, published text, status text,
 listed integer, text text); create table product(cve text, vendor text, product text, version text, up text, si text, se text, ei text, ee text, needs text, edition text);
create table exploit(cve text, id text, title text)"""


# ------------------------------------------------------------------------------------------------ versions
_PART = re.compile(r"\d+|[a-z]+")
_EARLY = {"dev": -5, "alpha": -4, "a": -4, "beta": -3, "b": -3, "pre": -2, "preview": -2, "rc": -1, "cr": -1}


def _key(version: str) -> list:
    """Numbers before letters, letters behind a number are later ("1.0.1f" after "1.0.1"), test versions are earlier ("2.0-rc1" before "2.0")."""
    parts, out = _PART.findall(version.lower()), []
    for i, part in enumerate(parts):
        if part.isdigit():
            out.append((2, int(part), ""))
        elif part in _EARLY and (len(part) > 1 or parts[i + 1:i + 2] and parts[i + 1].isdigit()):
            out.append((0, _EARLY[part], ""))
        else:
            out.append((1.5, 0, part))
    return out


def compare(a: str, b: str) -> int:
    x, y = _key(a), _key(b)
    for i in range(max(len(x), len(y))):
        p, q = (k[i] if i < len(k) else (1, 0, "") for k in (x, y))
        if p != q:
            # a missing number counts as 0: 2.4 and 2.4.0 are the same version
            if {p, q} == {(1, 0, ""), (2, 0, "")}:
                continue
            return -1 if p < q else 1
    return 0


def in_range(version: str, row: dict) -> bool:
    return not ((row["si"] and compare(version, row["si"]) < 0) or (row["se"] and compare(version, row["se"]) <= 0)
                or (row["ei"] and compare(version, row["ei"]) > 0) or (row["ee"] and compare(version, row["ee"]) >= 0))


def split_version(text: str) -> tuple:
    """"10.2p1" -> ("10.2", "p1"): NVD keeps the patch letter in a field of its own."""
    found = re.fullmatch(r"v?(\d[\w.+~-]*?)[-_ ]?((?:p|rc|beta|alpha|sp|patch)\d*)", text.strip(), re.I)
    return (found[1].rstrip("-_."), found[2].lower()) if found else (text.strip().lower().removeprefix("v"), "")


# ------------------------------------------------------------------------------------------------ CPE names
def _cells(criteria: str) -> list:
    return [c.replace("\\", "") for c in re.split(r"(?<!\\):", criteria)]


def cpe(text: str) -> tuple | None:
    """(vendor, product, version, update) of a CPE name in either form: cpe:/a:vendor:product:version or cpe:2.3:a:..."""
    parts = _cells(text.strip().lower())
    if parts[:2] == ["cpe", "2.3"]:
        parts = parts[3:]
    elif parts[0] == "cpe" and parts[1:2] and parts[1].startswith("/"):
        parts = parts[2:]
    else:
        return None
    parts += [""] * (4 - len(parts))
    vendor, product, version, update = (p if p not in ("*", "-") else "" for p in parts[:4])
    if not vendor or not product:
        return None
    base, patch = split_version(version) if version and not update else (version, update)
    return vendor, product, base, patch


# NVD keeps some products under several names; all are searched. Taken from the product lists of the NVD files of 2026-12-18.
SAME = [
    {("isc", "inn"), ("inn", "inn")}, {("cyrus", "imap"), ("cyrus", "imapd"), ("carnegie_mellon_university", "cyrus_imap_server"), ("cmu", "cyrus_imap_server"), ("cyrusimap", "cyrus_imap")},
    {("squid-cache", "squid"), ("squid", "squid"), ("squid", "squid_web_proxy"), ("squid", "squid_web_proxy_cache"), ("national_science_foundation", "squid_web_proxy"), ("national_science_foundation", "squid_web_proxy_cache")},
    {("xiph", "icecast"), ("icecast", "icecast")}, {("tinyproxy_project", "tinyproxy"), ("banu", "tinyproxy"), ("tinyproxy", "tinyproxy")}, {("pureftpd", "pure-ftpd"), ("pureftpd", "pureftpd")},
    {("broadcom", "rabbitmq_server"), ("pivotal_software", "rabbitmq"), ("vmware", "rabbitmq")}, {("apache", "subversion"), ("subversion", "subversion"), ("collabnet", "subversion")},
    {("samba", "rsync"), ("andrew_tridgell", "rsync"), ("rsync", "rsync")}, {("digium", "asterisk"), ("sangoma", "asterisk"), ("asterisk", "asterisk")}, {("readymedia_project", "readymedia"), ("minidlna_project", "minidlna")},
    {("f5", "nginx"), ("nginx", "nginx"), ("f5", "nginx_open_source"), ("igor_sysoev", "nginx")},
    {("openprinting", "cups"), ("apple", "cups"), ("easy_software_products", "cups"), ("cups", "cups")},
    {("redis", "redis"), ("redislabs", "redis")}, {("postfix", "postfix"), ("wietse_venema", "postfix")}, {("exim", "exim"), ("university_of_cambridge", "exim")},
    {("dovecot", "dovecot"), ("open-xchange", "dovecot"), ("timo_sirainen", "dovecot")}, {("mysql", "mysql"), ("oracle", "mysql"), ("oracle", "mysql_server"), ("mysql", "mysql_server")},
    {("proftpd", "proftpd"), ("proftpd_project", "proftpd")}, {("vsftpd_project", "vsftpd"), ("beasts", "vsftpd"), ("vsftpd", "vsftpd")},
    {("php", "php"), ("php_group", "php")}, {("unrealircd", "unrealircd"), ("unreal", "unrealircd")}, {("ruby-lang", "ruby"), ("yukihiro_matsumoto", "ruby")},
    {("netkit", "netkit"), ("netkit", "linux_netkit"), ("debian", "netkit"), ("netkit", "netkit_rsh")},
    {("eclipse", "jetty"), ("mortbay", "jetty"), ("mortbay_jetty", "jetty"), ("jetty", "jetty")}, {("dropbear_ssh_project", "dropbear_ssh"), ("matt_johnston", "dropbear_ssh_server")},
]
# names that the own service check gives -> (vendor, product)
PRODUCTS = {"OpenSSH": ("openbsd", "openssh"), "Dropbear sshd": ("dropbear_ssh_project", "dropbear_ssh"), "vsftpd": ("vsftpd_project", "vsftpd"), "ProFTPD": ("proftpd", "proftpd"),
            "Postfix smtpd": ("postfix", "postfix"), "Exim smtpd": ("exim", "exim"), "Dovecot pop3d": ("dovecot", "dovecot"), "Dovecot imapd": ("dovecot", "dovecot"),
            "MariaDB": ("mariadb", "mariadb"), "MySQL": ("mysql", "mysql"), "Redis key-value store": ("redis", "redis"), "nginx": ("f5", "nginx"),
            "Apache httpd": ("apache", "http_server"), "lighttpd": ("lighttpd", "lighttpd"), "CUPS": ("openprinting", "cups"),
            "dnsmasq": ("thekelleys", "dnsmasq"), "ISC BIND": ("isc", "bind"), "Unbound": ("nlnetlabs", "unbound"), "PowerDNS": ("powerdns", "authoritative"),
            "Microsoft IIS httpd": ("microsoft", "internet_information_services"), "Jetty": ("eclipse", "jetty"),
            "Samba smbd": ("samba", "samba"), "PostgreSQL DB": ("postgresql", "postgresql"), "UnrealIRCd": ("unrealircd", "unrealircd"), "distccd": ("distcc", "distcc"), "Ruby DRb": ("ruby-lang", "ruby"),
            "beanstalkd": ("wildbit", "beanstalkd"), "RabbitMQ": ("broadcom", "rabbitmq_server"), "Apache ZooKeeper": ("apache", "zookeeper"),
            "NATS server": ("linuxfoundation", "nats-server"), "gpsd": ("gpsd_project", "gpsd"), "INN": ("isc", "inn"), "Cyrus IMAP": ("cyrus", "imap"), "Cyrus POP3": ("cyrus", "imap"),
            "Squid": ("squid-cache", "squid"), "Icecast": ("xiph", "icecast"), "Tinyproxy": ("tinyproxy_project", "tinyproxy"), "MiniDLNA": ("readymedia_project", "readymedia"),
            "Munin node": ("munin-monitoring", "munin"), "Pure-FTPd": ("pureftpd", "pure-ftpd"), "CherryPy": ("cherrypy", "cherrypy"), "Subversion": ("apache", "subversion"), "WEBrick": ("ruby-lang", "webrick"), "rsync": ("samba", "rsync"),
            "Asterisk": ("digium", "asterisk"), "Music Player Daemon": ("musicpd", "music_player_daemon"), "Caddy": ("caddyserver", "caddy"), "gunicorn": ("gunicorn", "gunicorn"), "Werkzeug": ("palletsprojects", "werkzeug"),
            "Ruby DRb RMI": ("ruby-lang", "ruby"), "Netkit rshd": ("netkit", "linux_netkit"), "Memcached": ("memcached", "memcached"), "MiniUPnPd": ("miniupnp_project", "miniupnpd"), "kamailio": ("kamailio", "kamailio"), "Coturn": ("coturn_project", "coturn"), "netkit-rsh rexecd": ("netkit", "linux_netkit"), "GNU Classpath grmiregistry": ("gnu", "classpath"), "MongoDB": ("mongodb", "mongodb")}


def names(vendor: str, product: str) -> list:
    return sorted(next((group for group in SAME if (vendor, product) in group), {(vendor, product)}))


# ------------------------------------------------------------------------------------------------ the index
def _score(metrics: dict) -> tuple:
    for name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        rows = sorted(metrics.get(name, []), key=lambda m: m.get("type") != "Primary")
        if rows:
            data = rows[0].get("cvssData", {})
            return data.get("baseScore"), (data.get("baseSeverity") or rows[0].get("baseSeverity") or "").lower(), f"CVSS {data.get('version', '')}"
    return None, "", ""


def _rows(entry: dict) -> tuple:
    cve = entry["cve"]
    text = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    products = []
    for config in cve.get("configurations", []):
        nodes = config.get("nodes", [])
        others = [" or ".join(sorted({" ".join(x for x in _cells(m["criteria"])[3:6] if x not in ("*", "-")) for m in n.get("cpeMatch", []) if not m.get("vulnerable")})[:4])
                  for n in nodes]
        together = config.get("operator") == "AND" and len(nodes) > 1
        for node in nodes:
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable") or node.get("negate"):
                    continue
                c = _cells(m["criteria"].lower())
                edition = " ".join(x for x in c[7:13] if x not in ("*", "-"))
                products.append((cve["id"], c[3], c[4], c[5], c[6], m.get("versionStartIncluding"), m.get("versionStartExcluding"), m.get("versionEndIncluding"),
                                 m.get("versionEndExcluding"), ("; ".join(o for o in others if o) or "another listed part")[:200] if together else "", edition))
    score, severity, kind = _score(cve.get("metrics", {}))
    return (cve["id"], score, severity, kind, cve.get("published", "")[:10], cve.get("vulnStatus", ""), bool(products), " ".join(text.split())[:MAX_TEXT]), products


def _file(path: str) -> tuple:
    raw = Path(path).read_bytes()
    doc = json.load(gzip.open(io.BytesIO(raw))) if path.endswith(".gz") else json.loads(raw)
    if doc.get("format") != "NVD_CVE" or doc.get("version") != "2.0":
        raise ValueError(f"{Path(path).name} is not an NVD file of version 2.0")
    cves, products = [], []
    for entry in doc["vulnerabilities"]:
        if entry["cve"].get("vulnStatus") == "Rejected":
            continue
        one, more = _rows(entry)
        cves.append(one)
        products += more
    return Path(path).name, hashlib.sha256(raw).hexdigest(), doc.get("timestamp", "")[:19], cves, products


def build(files: list, target: Path, exploits: Path | None = None, workers: int = 4, debian: Path | None = None, osv: Path | list | None = None, rpm: list | None = None) -> dict:
    """One index from NVD files. The target must not exist: nothing is overwritten."""
    if Path(target).exists():
        raise ValueError(f"{target} exists already; nothing was written")
    if not files and not osv and not debian and not rpm:
        raise ValueError("no NVD files (nvdcve-2.0-*.json.gz) were given")
    sources = {}
    with closing(sqlite3.connect(target)) as db, db:
        db.executescript(TABLES)
        with ProcessPoolExecutor(workers) if workers > 1 and len(files) > 1 else _Here() as pool:
            for name, digest, stamp, cves, products in pool.map(_file, [str(f) for f in files]):
                db.executemany("insert or replace into cve values(?,?,?,?,?,?,?,?)", cves)
                db.executemany("insert into product values(?,?,?,?,?,?,?,?,?,?,?)", products)
                sources[name] = {"sha256": digest, "as_of": stamp, "entries": len(cves)}
        if exploits:
            raw = Path(exploits).read_bytes()
            rows = [(code, "EDB-" + r["id"], r["description"][:200]) for r in csv.DictReader(io.StringIO(raw.decode("utf-8", "replace")))
                    for code in (r.get("codes") or "").split(";") if code.startswith("CVE-")]
            db.executemany("insert into exploit values(?,?,?)", rows)
            sources[Path(exploits).name] = {"sha256": hashlib.sha256(raw).hexdigest(), "entries": len(rows)}
        from . import rpmlists, secondlists
        db.executescript(secondlists.TABLES + "\n;" + rpmlists.TABLES)
        if debian:
            sources[Path(debian).name] = secondlists.add_debian(db, debian)
        for one in osv if isinstance(osv, list) else [osv] if osv else []:
            sources[Path(one).name if Path(one).name not in sources else str(one)] = secondlists.add_osv(db, one)
        for one in rpm or []:
            sources[Path(one).name if Path(one).name not in sources else str(one)] = rpmlists.add(db, one)
        db.execute("create index by_source on deb(source)")
        db.execute("create index by_name on osv(name)")
        db.execute("create index by_product on product(product, vendor)")
        db.execute("create index by_cve on exploit(cve)")
        total, listed = db.execute("select count(*), sum(listed) from cve").fetchone()
        info = {"format": FORMAT, "sources": sources, "entries": total, "without_product_list": total - (listed or 0)}
        db.execute("insert into info values('info', ?)", (json.dumps(info),))
    return info


class _Here:
    """The same as a process pool, in this process (small inputs, tests)."""
    map = staticmethod(map)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


class Index:
    def __init__(self, path):
        if not Path(path).is_file():
            raise ValueError(f"no CVE index at {path}; make one with: run.py vuln data --nvd FOLDER --out FILE")
        self.db = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
        self.db.row_factory = sqlite3.Row
        try:
            self.info = json.loads(self.db.execute("select value from info where key='info'").fetchone()[0])
            if self.info["format"] != FORMAT:
                raise ValueError
        except (sqlite3.Error, TypeError, ValueError, KeyError):
            self.db.close()
            raise ValueError(f"{path} is not a CVE index of this tool") from None

    def close(self):
        self.db.close()

    def match(self, vendor: str, product: str, version: str, update: str = "") -> dict:
        """Like _match; a range "8.3.0 - 8.3.7" is asked at both ends, and entries that fit only one of them say so."""
        if " - " not in version:
            return self._match(vendor, product, version, update)
        low, high = (self._match(vendor, product, v, update) for v in version.split(" - "))
        both = {h["id"] for h in low["hits"]} & {h["id"] for h in high["hits"]}
        hits = {h["id"]: h if h["id"] in both else {**h, "only": [f"only for a part of the versions {version}", *h["only"]]} for h in [*low["hits"], *high["hits"]]}
        return {"hits": sorted(hits.values(), key=lambda h: (bool(h["only"]), -(h["score"] or -1), h["id"])), "without_version": sorted(set(low["without_version"]) | set(high["without_version"]) - hits.keys())}

    def _match(self, vendor: str, product: str, version: str, update: str = "") -> dict:
        """{"hits": [...], "conditional", "unclear"}: hits name product and version; every hit says why."""
        hits, unclear = {}, set()
        for row in [dict(r) for v, p in names(vendor, product) for r in self.db.execute("select * from product where product=? and vendor=?", (p, v))]:
            ranges = [(label, row[k]) for k, label in (("si", "from"), ("se", "after"), ("ei", "up to"), ("ee", "before")) if row[k]]
            if row["version"] == "-":
                unclear.add(row["cve"])
                continue
            if ranges:
                if not version or not in_range(version, row):
                    continue
                why = "listed versions: " + " and ".join(f"{label} {v}" for label, v in ranges)
            elif row["version"] == "*":
                why = "the entry names every version"
            else:
                if not version or compare(version, row["version"]):
                    continue
                if row["up"] not in ("*", "-", "") and row["up"] != update:
                    continue
                if row["up"] == "-" and update:
                    continue
                why = f"listed version: {row['version']}{'' if row['up'] in ('*', '-') else ' ' + row['up']}"
            finer = [v for _, v in ranges if v.startswith(version + ".")] if version else []
            short = [f"cannot be decided from the version {version} alone: the limit {finer[0]} is more exact"] if finer else []
            extra = short + ([f"only together with: {row['needs']}"] if row["needs"] else [])
            extra += [f"only the edition: {row['edition']}"] if row["edition"] else []
            hit = hits.get(row["cve"])
            if hit is None or len(extra) < len(hit["only"]):
                hits[row["cve"]] = {"why": why, "only": extra}
        out = []
        for ident, hit in hits.items():
            about = dict(self.db.execute("select * from cve where id=?", (ident,)).fetchone())
            books = [f"{r['id']} {r['title']}" for r in self.db.execute("select id, title from exploit where cve=? order by id", (ident,))]
            out.append({**about, **hit, "exploit_entries": books, "meaning": SAYS})
        out.sort(key=lambda h: (bool(h["only"]), -(h["score"] or -1), h["id"]))
        return {"hits": out, "without_version": sorted(unclear - hits.keys())}

    def only_in_text(self, word: str, limit: int = 200) -> list:
        """Entries without a product list whose text names the product: no version match is possible, so a person must read them."""
        rows = self.db.execute("select id, text from cve where listed=0 and text like ? order by id desc", (f"%{word.replace('%', '')}%",))
        rule = re.compile(rf"(?i)(?<![\w-]){re.escape(word)}(?![\w-])")
        return [r["id"] for r in rows if rule.search(r["text"])][:limit]
