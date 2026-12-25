"""Reader for one Nmap XML file (nmap -oX), with the ids listed by the "vulners" script. Read only, standard library only.

The vulners script looks up the program version Nmap saw in an online database and lists every id stored for that version.
Nothing is tried on the target. This reader only passes that list on: ids, scores and counts, as they are in the file.

The file comes from outside, so entity declarations are refused (they can unfold a small file into a huge one or name other
files) and size, depth and counts are limited.
"""
from __future__ import annotations

import re
import xml.parsers.expat
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

MAX_DEPTH = 40
MAX_NODES = 2_000_000
MAX_HOSTS = 256
MAX_PORTS = 1000            # open ports per host
MAX_IDS = 5000              # ids per port
MAX_TEXT = 200
MAX_REPAIRS = 40            # damaged places after which reading goes on at the next host
MAX_SCRIPT = 4000           # characters of one script result that are kept for reading


class NotReadable(ValueError):
    """The file cannot be read as an Nmap XML file."""


@dataclass
class Entry:
    id: str
    score: str | None           # as written in the file; None when missing or not between 0 and 10
    source: str


@dataclass
class Port:
    number: int
    protocol: str
    state: str
    service: str = ""
    product: str = ""
    version: str = ""
    extra: str = ""
    reason: str = ""
    cpes: list = field(default_factory=list)
    method: str = ""            # how Nmap knew the service: "probed", or "table" (only the usual name for this number)
    sure: str = ""              # Nmap's own number, 0 to 10
    other: dict = field(default_factory=dict)       # hostname, ostype, devicetype, tunnel ... of the service
    scripts: list = field(default_factory=list)     # [(name, text)]
    cves: list = field(default_factory=list)
    exploits: list = field(default_factory=list)
    others: list = field(default_factory=list)


@dataclass
class Host:
    address: str
    names: list
    state: str
    ports: list = field(default_factory=list)
    other_ports: dict = field(default_factory=dict)
    not_open: list = field(default_factory=list)    # ports that are listed one by one but are not open
    reason: str = ""
    mac: str = ""
    maker: str = ""
    systems: list = field(default_factory=list)     # Nmap's guesses: [(name, accuracy, [cpe])]
    uptime: str = ""
    distance: str = ""
    route: list = field(default_factory=list)       # [(hop, address, name, time)]
    scripts: list = field(default_factory=list)


@dataclass
class Scan:
    scanner_version: str
    command: str
    started: str | None
    finished: str | None
    hosts: list = field(default_factory=list)
    other_scripts: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    kinds: list = field(default_factory=list)       # [(scan type, protocol, how many ports)]
    scripts: list = field(default_factory=list)     # of the whole run
    damaged: bool = False                           # the file ends early or is damaged; the notes say where
    everything: dict = field(default_factory=dict)  # the whole file as it is: {"tag", "attrs", "text", "children"}

    def as_dict(self) -> dict:
        return asdict(self)


class _Node:
    __slots__ = ("tag", "attrs", "children", "text")

    def __init__(self, tag, attrs):
        self.tag, self.attrs, self.children, self.text = tag, attrs, [], ""

    def get(self, name):
        return self.attrs.get(name, "")[:MAX_TEXT]

    def all(self, tag):
        return [c for c in self.children if c.tag == tag]

    def first(self, tag):
        return next((c for c in self.children if c.tag == tag), _Node(tag, {}))


# what may stay when the file ends inside it; everything smaller that was not finished is left out, so half a name or number is never shown
KEEP = {"nmaprun", "host", "hostnames", "ports", "port", "script", "hostscript", "prescript", "postscript", "os", "trace", "runstats"}


def _close(stack: list) -> None:
    """Leave out the unfinished innermost elements; a table in a table is one row, and half a row is left out too."""
    for above, node in zip(stack[1:], stack[2:]):
        if node.tag not in KEEP and not (node.tag == "table" and above.tag == "script"):
            above.children.remove(node)
            return


def _tree(data: bytes) -> tuple:
    """(first element, notes). A file that ends early or is damaged is read up to that place, and again from the next <host on."""
    top, notes, count, encoding = _Node("", {}), [], 0, None
    stack = [top]

    def start(tag, attrs):
        nonlocal count
        count += 1
        if len(stack) > MAX_DEPTH:
            raise NotReadable("the XML elements are nested too deep")
        if count > MAX_NODES:
            raise NotReadable("the XML file has too many elements")
        node = _Node(tag, attrs)
        stack[-1].children.append(node)
        stack.append(node)

    def text(value):
        if len(stack[-1].text) < 2 * MAX_TEXT:
            stack[-1].text += value[:2 * MAX_TEXT]

    def refuse(*_):
        raise NotReadable("the XML file declares an entity; such files are refused")

    def declared(_version, name, _alone):
        nonlocal encoding
        encoding = name

    def parse(part: bytes, first: bool) -> tuple:
        """(None, None), or (where it stopped, why)"""
        parser = xml.parsers.expat.ParserCreate(None if first else encoding)
        parser.buffer_text = True
        parser.StartElementHandler, parser.CharacterDataHandler = start, text
        parser.EndElementHandler = lambda _: stack.pop()
        parser.XmlDeclHandler = declared
        parser.EntityDeclHandler = parser.ExternalEntityRefHandler = refuse
        try:
            if not first:
                parser.Parse(b"<nmaprun>", False)
            parser.Parse(part, True)
        except xml.parsers.expat.ExpatError as exc:
            return max(0, parser.ErrorByteIndex - (0 if first else 9)), xml.parsers.expat.errors.messages[exc.code]
        return None, None

    try:
        stop, why = parse(data, True)
        if stop is not None and (not top.children or top.children[0].tag != "nmaprun"):
            raise NotReadable(f"the file is not complete, valid XML ({why} at byte {stop:,})")
        at, again = 0, 0
        while stop is not None:
            place = at + stop
            inside = next((n for n in stack if n.tag == "host"), None)
            whose = next((a.get("addr") for a in inside.all("address") if a.get("addrtype") != "mac"), "") if inside else ""
            _close(stack)
            rest = re.search(rb"<host[\s>]", data[place:]) if again < MAX_REPAIRS else None
            notes.append(f"the file is unfinished or damaged at byte {place:,} of {len(data):,} ({why}); " + (f"what it holds of host {whose or 'without an address'} may be incomplete; " if inside else "")
                         + (f"the {rest.start():,} bytes up to the next host were left out" if rest else "everything after that place was not read"))
            if not rest:
                break
            at, again = place + rest.start(), again + 1
            other = _Node("", {})
            stack[:] = [other]
            stop, why = parse(data[at:], False)
            top.children[0].children += other.children[0].children
    except (ValueError, LookupError) as exc:
        if isinstance(exc, NotReadable):
            raise
        raise NotReadable(f"the XML file cannot be decoded ({exc})") from None
    return top.children[0], notes


def _time(seconds: str) -> str | None:
    try:
        return datetime.fromtimestamp(int(seconds), timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        return None


def _score(text: str) -> str | None:
    return text if re.fullmatch(r"\d{1,2}(\.\d+)?", text, re.ASCII) and float(text) <= 10 else None


def _order(entry: Entry) -> tuple:
    return (-float(entry.score or -1), entry.source, entry.id)


def _ids(script: _Node, port: Port, notes: list) -> None:
    """Every row of every table (one table per program name) of a vulners result; the same id counts once per port."""
    known = {e.id: e for e in port.cves + port.exploits + port.others}
    rows = [row for table in script.all("table") for row in table.all("table")]
    if not rows and script.get("output").strip():
        _note(notes, f"the vulners result of port {port.number}/{port.protocol} has no tables and was not read")
    for row in rows:
        values = {e.get("key"): e.text.strip()[:MAX_TEXT] for e in row.all("elem")}
        ident, source, score = values.get("id", ""), values.get("type", "").lower() or "not given", _score(values.get("cvss", ""))
        if not ident:
            _note(notes, "a row without an id was left out")
            continue
        if ident in known:
            if float(score or -1) > float(known[ident].score or -1):
                known[ident].score = score
            continue
        if len(known) >= MAX_IDS:
            _note(notes, f"only the first {MAX_IDS} ids of port {port.number}/{port.protocol} were read")
            break
        entry = known[ident] = Entry(ident, score, source)
        if values.get("is_exploit") == "true":
            port.exploits.append(entry)
        elif source == "cve" and re.fullmatch(r"CVE-\d{4}-\d{4,}", ident, re.ASCII):
            port.cves.append(entry)
        else:
            port.others.append(entry)


def _scripts(node: _Node, notes: list) -> list:
    """Name and text of every script result but vulners; the text is what a program on the target said, so it is only quoted."""
    out = []
    for s in node.all("script"):
        text = s.attrs.get("output", "").strip()
        if s.get("id") == "vulners":
            continue
        if len(text) > MAX_SCRIPT:
            _note(notes, f"the result of the script {s.get('id')} is longer than {MAX_SCRIPT} characters; the rest is only in the work file")
        out.append((s.get("id"), text[:MAX_SCRIPT]))
    return out[:200]


def _fill(host: Host, node: _Node, notes: list) -> None:
    host.reason = node.first("status").get("reason")
    mac = next((a for a in node.all("address") if a.get("addrtype") == "mac"), None)
    if mac:
        host.mac, host.maker = mac.get("addr"), mac.get("vendor")
    for m in node.first("os").all("osmatch")[:20]:
        host.systems.append((m.get("name"), m.get("accuracy"), [c.text.strip()[:MAX_TEXT] for k in m.all("osclass") for c in k.all("cpe")][:10]))
    up = node.first("uptime")
    host.uptime = f"{up.get('seconds')} seconds, last start {up.get('lastboot')}" if up.get("seconds") else ""
    host.distance = node.first("distance").get("value")
    host.route = [(h.get("ttl"), h.get("ipaddr"), h.get("host"), h.get("rtt")) for h in node.first("trace").all("hop")][:64]
    host.scripts = _scripts(node.first("hostscript"), notes)


def _plain(node: _Node) -> dict:
    """The element with everything in it, nothing shortened but text between elements over 400 characters."""
    out = {"tag": node.tag, "attrs": node.attrs}
    if node.text.strip():
        out["text"] = node.text
    if node.children:
        out["children"] = [_plain(c) for c in node.children]
    return out


def _note(notes: list, text: str) -> None:
    if text not in notes and len(notes) < 50:
        notes.append(text)


def read(data: bytes) -> Scan:
    root, broken = _tree(data)
    if root.tag != "nmaprun":
        raise NotReadable(f"this XML file is not an Nmap result (it starts with <{root.tag[:40]}>)")
    finished = root.first("runstats").first("finished")
    scan = Scan(root.get("version"), root.get("args"), _time(root.get("start")), _time(finished.get("time")), notes=broken[:40], damaged=bool(broken))
    if finished.get("exit") != "success":
        _note(scan.notes, "the file does not say that the scan ended normally")
    others = {s.get("id") for part in ("prescript", "postscript") for p in root.all(part) for s in p.all("script")}
    hosts = root.all("host")
    if len(hosts) > MAX_HOSTS:
        _note(scan.notes, f"only the first {MAX_HOSTS} of {len(hosts)} hosts were read")
    for node in hosts[:MAX_HOSTS]:
        address = next((a.get("addr") for a in node.all("address") if a.get("addrtype") != "mac"), "") or "address not given"
        host = Host(address, [n.get("name") for n in node.first("hostnames").all("hostname")][:20], node.first("status").get("state") or "not given")
        others |= {s.get("id") for s in node.first("hostscript").all("script")}
        _fill(host, node, scan.notes)
        for extra in node.first("ports").all("extraports"):
            count = extra.get("count")
            if count.isascii() and count.isdigit() and len(count) < 7:
                host.other_ports[extra.get("state")] = host.other_ports.get(extra.get("state"), 0) + int(count)
        for p in node.first("ports").all("port"):
            state, service, number = p.first("state").get("state") or "not given", p.first("service"), p.get("portid")
            if state != "open":
                host.other_ports[state] = host.other_ports.get(state, 0) + 1
                if len(host.not_open) < MAX_PORTS:
                    host.not_open.append((number, p.get("protocol"), state, p.first("state").get("reason"), service.get("name")))
                continue
            if not (number.isascii() and number.isdigit() and len(number) < 6):
                _note(scan.notes, "a port without a valid number was left out")
                continue
            if len(host.ports) >= MAX_PORTS:
                _note(scan.notes, f"only the first {MAX_PORTS} open ports of {address} were read")
                break
            port = Port(int(number), p.get("protocol"), state, service.get("name"), service.get("product"), service.get("version"), service.get("extrainfo"),
                        reason=p.first("state").get("reason"), cpes=[c.text.strip()[:MAX_TEXT] for c in service.all("cpe")][:10], method=service.get("method"),
                        sure=service.get("conf"), scripts=_scripts(p, scan.notes),
                        other={k: service.get(k) for k in ("hostname", "ostype", "devicetype", "tunnel", "servicefp") if service.get(k)})
            for script in p.all("script"):
                if script.get("id") == "vulners":
                    _ids(script, port, scan.notes)
                else:
                    others.add(script.get("id"))
            for entries in (port.cves, port.exploits, port.others):
                entries.sort(key=_order)
            host.ports.append(port)
        scan.hosts.append(host)
    scan.kinds = [(i.get("type"), i.get("protocol"), i.get("numservices")) for i in root.all("scaninfo")][:20]
    scan.scripts = [r for part in ("prescript", "postscript") for p in root.all(part) for r in _scripts(p, scan.notes)]
    scan.everything = _plain(root)
    scan.other_scripts = sorted(x for x in others if x)[:100]
    return scan
