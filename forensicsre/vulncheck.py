"""Commands of the Vulnerability Check that need more than one evidence file: run.py vuln ... (va-02 and later, gap G58)."""
from __future__ import annotations

import json
import os
from pathlib import Path

from . import TOOL_NAME, __version__
from .core import packs
from .core.custody import utc_now
from .core.hashing import hash_bytes, hash_file
from .engines.scan import benchmark, cislevel2, cismore, cvedata, flatpaks, weakkeys, weaktls, insideparts, installed, morepackages, nmap, rpmlists, secondlists, services, settings, snmpask, snapparts, sshkeys, sshlists, versions

ADDON_ID = "vulnerability_check"


def _version(_root) -> str:
    return json.loads((Path(__file__).resolve().parent.parent / "addons" / ADDON_ID / "addon.json").read_text(encoding="utf-8"))["version"]


def save(case, root, kind: str, body: dict, found: list) -> str:
    """Work file and custody entry of one run."""
    work = case.dir / "work"
    work.mkdir(exist_ok=True)
    number = len(list(work.glob(f"vuln-{kind}-[0-9][0-9][0-9].json"))) + 1
    path = work / f"vuln-{kind}-{number:03d}.json"
    raw = json.dumps({"tool": {"name": TOOL_NAME, "version": __version__}, "addon": {"id": ADDON_ID, "version": _version(root)},
                      "packs": packs.snapshot(root), "made_at": utc_now(), **body, "findings": found}, indent=2, ensure_ascii=False).encode("utf-8", "replace")
    path.write_bytes(raw)
    case.custody.record("vulnerability_check", {"kind": kind, "addon": {"id": ADDON_ID, "version": _version(root)}, "findings": found,
                                                "outputs": {path.name: hash_bytes(raw)}})
    return str(path)


def program(row: dict) -> str:
    if row["product"] and not row["version"] and "version" not in row["extra"]:     # vx-21: a named program whose greeting has no version
        return " ".join(x for x in (row["product"], row["extra"], "(version not shown by the service)") if x)
    return " ".join(x for x in (row["product"], row["version"], row["extra"]) if x) or "version not given"


def check_services(case, root, target: str, wanted: list, seconds: float = 2.0, udp: list = ()) -> dict:
    """Banner check of one address. The custody entry before the first connection says what will be contacted."""
    address = services.allowed(target)
    case.custody.record("service_check_started", {"target": address, "ports": len(wanted), **({"first": wanted[0], "last": wanted[-1]} if wanted else {}), **({"udp_ports": list(udp)} if udp else {}),
                                                  "sends": "to a silent port at most one HTTP HEAD request, a TLS greeting and the first word of DNS, RPC, SMB, PostgreSQL, Java RMI, AJP and X11; no login, no attack"
                                                  + ("; UDP: one small question per port, asked twice, at most five kinds; no name or password" if udp else "")})
    rows = services.scan(address, wanted, seconds)
    questions = services.scan_udp(address, list(udp), seconds)
    up = [r for r in rows if r["state"] == "open"]
    silent = [r["port"] for r in rows if r["state"] not in ("open", "closed")]
    lines = [f"Asked: {address}, {len(rows)} ports (TCP). Open: {len(up)}, closed: {sum(r['state'] == 'closed' for r in rows)}, no answer: {len(silent)}."] if rows else [f"Asked: {address}; no TCP ports."]
    for r in up:
        lines.append(f"{r['port']}/tcp open: {r['service'] or 'service not recognised'}, {program(r)}{' (inside ' + r['tls'] + ')' if r['tls'] else ''} "
                     f"[{r['asked']}]")
    quiet = [r["port"] for r in questions if r["state"] not in ("open", "closed")]
    if questions:
        answered = [r for r in questions if r["state"] == "open"]
        lines.append(f"UDP: {len(questions)} ports asked. Answered: {len(answered)}, closed: {sum(r['state'] == 'closed' for r in questions)}, no answer: {len(quiet)}"
                     + (f" ({', '.join(map(str, quiet[:20]))}): open without an answer to our questions, or filtered." if quiet else "."))
        for r in answered:
            lines.append(f"{r['port']}/udp open: {r['service'] or 'service not recognised'}, {program(r)} [{r['asked']}]")
        up, rows = up + answered, rows + questions
    found = [case.findings.add(
        title=f"Service check of {address}: {len(up)} open port{'' if len(up) == 1 else 's'}", detail="\n".join(lines), severity="info", confidence="medium",
        source=ADDON_ID, location=address, event_time=utc_now(), tags=["services", "banner"],
        not_checked=["whether the names and versions are true: they are what each service says about itself", "UDP ports without an answer, and ports that were not asked" if udp else "UDP ports, and ports that were not asked",
                     "services that only answer to their own protocol: they are listed as not recognised",
                     "weaknesses: nothing was tried on the target"]).id]
    path = save(case, root, "services", {"target": address, "ports_asked": wanted, **({"udp_ports_asked": list(udp)} if udp else {}), "rows": rows}, found)
    return {"rows": rows, "lines": lines, "findings": found, "report_path": path}


# ------------------------------------------------------------------------------------------------ SSH lists (va-10)
def check_ssh_lists(case, root, target: str, port: int = 22, seconds: float = 3.0) -> dict:
    """The lists an SSH server names before the login, and which names a source advises against."""
    address = services.allowed(target)
    case.custody.record("service_check_started", {"target": address, "ports": 1, "first": port, "last": port, "sends": "one line with the SSH version, then one unfinished key exchange per kind of host key (at most ten connections); no login"})
    got = sshlists.read(address, port, seconds)
    lists, weak = got["lists"], {}
    for kind, names in lists.items():
        for name, why, source in sshlists.judge(kind, names):
            weak[name] = (kind.split(" ")[0], why, source)
    lines = [f"SSH server at {address} port {port}: {got['banner']}. Names that a source advises against: {len(weak)}."]
    lines += [f"  {kind}: {name}: {why} [{source}]" for name, (kind, why, source) in weak.items()]
    if sshlists.terrapin(lists):
        lines.append("  The server does not name \"kex-strict-s-v00@openssh.com\": possible weakness CVE-2023-48795 (Terrapin), based on the lists; not tested.")
    shown, small, debian = sshkeys.read(address, port, lists, seconds), 0, 0
    for k in shown["keys"]:
        judged = sshkeys.short(k)
        small += bool(judged)
        lines.append(f"  Host key {sshkeys.text(k)}" + (": shorter than 2,048 bits [NIST SP 800-57 part 1, table 2]" if judged else ""))
        if k.get("debian_2008") == "weak":                              # vx-15: one of the keys anyone can make again
            debian += 1
            lines.append(f"  This host key is one of the weak keys of Debian from 2008: its private key can be made again by anyone (CVE-2008-0166) [{weakkeys.SOURCE}]. What helps: make new host keys (ssh-keygen -A after removing the old ones) and tell users the new fingerprints.")
        elif k.get("debian_2008") == "not in the list":
            lines.append("    Not in the list of weak Debian keys of 2008.")
        elif k.get("debian_2008") == "not checked":
            lines.append("    Not compared with the weak Debian keys of 2008: the list is not installed (docs/USER_GUIDE.md).")
    if shown["groups"] and shown["groups"]["bits"]:
        bits = shown["groups"]["bits"]
        small += bits < 2048
        lines.append(f"  Smallest group it gives out ({shown['groups']['way']}): {bits} bits" + (": shorter than 2,048 bits [RFC 8270; CVE-2015-4000 (Logjam) for such sizes]" if bits < 2048 else ""))
    curves = [n for n in lists["kexalgorithms"] + lists["hostkeyalgorithms"] if "nistp" in n]
    if curves:
        lines.append(f"  For information: curves of NIST are offered ({', '.join(curves)}). No weakness is known; some people distrust how their numbers were chosen [SafeCurves; ssh-audit].")
    lines += [f"  Not read: {p}" for p in shown["problems"]]
    offered = [f"{kind}: {', '.join(names) or 'none'}" for kind, names in lists.items() if not kind.endswith("client") and kind != "languages"]
    differs = [k for k in ("ciphers", "macs", "compression") if lists[k] != lists[k + " to the client"]]
    found = [case.findings.add(
        title=f"SSH lists of {address} port {port}: {len(weak)} weak name{'' if len(weak) == 1 else 's'} offered, {len(shown['keys'])} host key{'' if len(shown['keys']) == 1 else 's'} read", severity="high" if debian else "medium" if small else "low" if weak or sshlists.terrapin(lists) else "info", confidence="high", source=ADDON_ID,
        detail="\n".join([*lines, "Offered, in the order of the server:", *offered, *([f"The lists towards the client differ for: {', '.join(differs)} (work file)."] if differs else []),
                          "\"Weak\" means that the named source advises against it. Which one is used depends on the client too."]),
        location=f"{address} port {port}", event_time=utc_now(), tags=["services", "ssh", "ciphers"],
        not_checked=["whether a client really uses one of the weak names", "whether the host key is the expected one: compare its fingerprint with the one on the server (ssh-keygen -l -f /etc/ssh/ssh_host_..._key.pub)", "weak Debian keys of 2008: the list is not installed" if weakkeys.lists() is None else "weak Debian keys of 2008 of other types and sizes than RSA 1024, 2048, 4096 and DSA 1024 (the list has no others)",
                     "user keys in authorized_keys (run.py vuln settings on the system folder looks at them)",
                     "names that no source in our list mentions", "other ways into the server: passwords, accounts, settings (run.py vuln settings)"]).id]
    return {"lines": lines, "findings": found, "report_path": save(case, root, "ssh", {"target": address, "port": port, **got, "weak": weak, "keys": shown["keys"], "groups": shown["groups"], "problems": shown["problems"]}, found)}


# ------------------------------------------------------------------------------------------------ web sites (vx-09)
WEB_SAYS = "sign, not confirmed"
WEB_KINDS = {  # kind: (title, severity, confidence, CWE, what helps)
    "error": ("error messages of the program are shown to visitors", "low", "medium", "CWE-209", "show a plain error page and write the details to a log"),
    "listing": ("lists of files are shown", "low", "high", "CWE-548", "switch off the file list (Apache: Options -Indexes)"),
    "password": ("password fields on pages without encryption", "medium", "high", "CWE-319", "serve the site with HTTPS only"),
    "csrf": ("forms sent with POST without a visible token against forged requests", "low", "low", "CWE-352", "a secret token in every form that changes something"),
    "upload": ("forms that take files", "info", "high", "CWE-434", "check what is uploaded and keep it outside the web folder"),
    "remark": ("remarks in the source of pages with telling words", "info", "low", "CWE-615", "remove remarks before a site goes live"),
    "inner": ("addresses of an inner network in pages", "info", "medium", "CWE-200", "leave inner addresses out of pages"),
    "cookie": ("cookies without protecting flags", "low", "high", "CWE-1004", "set HttpOnly, SameSite and (with HTTPS) Secure"),
    "foreign": ("programs from other sites without a check value", "info", "high", "CWE-829", "an integrity value for every script from another site"),
}
PROBE_KINDS = {
    "text": ("a made-up word with < > and quotes comes back unchanged in the page (possible cross-site scripting)", "medium", "medium", "CWE-79", "escape every value before it is put into a page"),
    "database": ("a made-up word with a quote makes a database error appear (possible SQL injection)", "medium", "medium", "CWE-89", "send values to the database as parameters, never inside the text of the query"),
    "include": ("a made-up word makes the program try to open a file with that name (possible file inclusion)", "medium", "medium", "CWE-98", "never build a file name from a value of the visitor"),
    "away": ("a link value sends visitors to any other site (open redirect)", "low", "high", "CWE-601", "allow only own addresses as goals"),
    "error": ("a made-up word makes a new error message appear", "low", "medium", "CWE-209", "check values and show a plain error page"),
}
WEB_NOT_CHECKED = ["whether any sign can be used: nothing was attacked, no form was sent with POST, no login was made", "pages behind a login and pages reached only by scripts or forms",
                   "doors whose name suggests a change (delete, reset, log out, edit ...): named in the work file, not opened", "weaknesses that show no sign in a page"]


def check_web(case, root, target: str, port: int, tls: bool = False, name: str = "", start: str = "/", probe: bool = False, per_second: float = 5.0, most: int = 200,
              seconds: float = 8.0, limit: float = 900.0, data: str | None = None, ask=None, tell=lambda text: None) -> dict:
    """A walk through one web site with GET only, and the signs its pages show; with probe one harmless marker per value. Everything is a sign, not confirmed."""
    from .engines.scan import webcrawl, weblook
    address = services.allowed(target)
    row = {"address": address, "port": port, "tls": tls, "name": name}
    case.custody.record("service_check_started", {"target": address, "ports": 1, "first": port, "last": port, "start": start, "pace_per_second": per_second, "most_pages": most,
                                                  "sends": "GET requests to pages of this address and port only (and one TRACE)" + ("; one harmless made-up word per value of a page (probe)" if probe else "") + "; no POST, no login"})
    walk = webcrawl.Walk(row, name, per_second, most, seconds, limit, **({"ask": ask} if ask else {}))
    first = None
    try:
        first = weblook.read(row, seconds) if ask is None else None
    except (OSError, ValueError) as exc:
        walk.problems.append(f"/: {exc or type(exc).__name__}")
    found = webcrawl.crawl(walk, start, True, tell)
    seen = webcrawl.signs(walk, found)
    if first:                                                              # the ordinary look of the first page asks a few places of its own
        known = {where for where, _ in seen["listing"]}
        seen["listing"] += [(p, "a list of files") for p in first["listing"] if p not in known]
        found.setdefault("places", []).extend({"path": p, "what": "a page that should not be open (" + ("history of the site's files" if ".git" in p else "the status page of the server") + ")", "severity": "medium", "status": 200}
                                              for p in first["open_places"])
    parts = webcrawl.components(found["pages"])
    tried = webcrawl.probe(walk, found, tell) if probe else None
    traced = webcrawl.trace(walk)
    site = f"{'https' if tls else 'http'}://{address}:{port}"
    lines = [f"Web site {site}: {len(found['pages'])} pages read with {walk.sent} requests{' (stopped at the limit)' if found['cut'] else ''}; {len(found['left'])} doors not opened (their name suggests a change)."]
    ids = []

    def add(kind, table, rows, extra=""):
        title, severity, confidence, cwe, helps = table[kind]
        shown = [f"  {where}: {what}" for where, what in rows[:40]] + ([f"  and {len(rows) - 40} more (work file)"] if len(rows) > 40 else [])
        how = "How it was found: " + ("one harmless made-up word per value, compared with the page before (safe active check)." if table is PROBE_KINDS else "read in pages fetched with GET (no change was made).")
        text = f"{site}: {title} ({len(rows)}): {WEB_SAYS}"
        ids.append(case.findings.add(title=text, severity=severity, confidence=confidence, source=ADDON_ID, location=f"{address} port {port}", event_time=utc_now(), tags=["web", cwe],
                                     detail="\n".join([*shown, how, f"Kind of weakness: {cwe}. What helps: {helps}.", *([extra] if extra else []), f"This is a {WEB_SAYS}: a person must look at each place."]),
                                     not_checked=WEB_NOT_CHECKED).id)
        lines.append(text)
        lines.extend(shown[:5])
    for kind in WEB_KINDS:
        if seen[kind]:
            add(kind, WEB_KINDS, seen[kind])
    if tried:
        for kind in PROBE_KINDS:
            if tried[kind]:
                add(kind, PROBE_KINDS, tried[kind])
    places = found.get("places", [])
    if places:
        worst = "high" if any(p["severity"] == "high" for p in places) else "medium" if any(p["severity"] == "medium" for p in places) else "low" if any(p["severity"] == "low" for p in places) else "info"
        text = f"{site}: {len(places)} well-known places answer: {WEB_SAYS}"
        ids.append(case.findings.add(title=text, severity=worst, confidence="medium", source=ADDON_ID, location=f"{address} port {port}", event_time=utc_now(), tags=["web", "places"],
                                     detail="\n".join([*(f"  {p['path']} ({p['status']}): {p['what']}" for p in places), "How it was found: a GET of each place, and its answer holds the typical text of such a page (not only status 200).",
                                                       f"This is a {WEB_SAYS}: a person must look at each place."]), not_checked=WEB_NOT_CHECKED).id)
        lines.append(text)
        lines.extend(f"  {p['path']}: {p['what']}" for p in places[:8])
    extra = []
    if first:
        if first["default_page"]:
            extra.append(f"The first page is the default page of {first['default_page']}.")
        if first["missing"]:
            extra.append(f"Protecting headers missing on the first page: {', '.join(first['missing'])}.")
        if first.get("methods"):
            extra.append(f"Methods the server names (OPTIONS): {', '.join(first['methods'])}.")
    if traced:
        extra.append("TRACE is switched on: the server sends a request back word by word (CWE-693; old browsers could leak cookies with it).")
    if parts:
        extra.append("Programs named by the site: " + "; ".join(f"{n} {v} ({where}, {path})" for n, _c, v, path, where in parts[:30]) + ".")
    if extra:
        text = f"{site}: what the site says about itself ({len(parts)} program{'s' if len(parts) != 1 else ''} with a version): {WEB_SAYS}"
        ids.append(case.findings.add(title=text, severity="low" if traced or (first and first["missing"]) else "info", confidence="medium", source=ADDON_ID, location=f"{address} port {port}", event_time=utc_now(),
                                     tags=["web", "components"], detail="\n".join([*extra, "How it was found: headers and texts of pages fetched with GET, and one TRACE request. A version is what the site says; it may be wrong or hidden."]),
                                     not_checked=["whether the named versions are the ones that run", *WEB_NOT_CHECKED]).id)
        lines.append(text)
        lines.extend(f"  {x[:170]}" for x in extra)
    if walk.problems:
        lines.append(f"Requests without an answer: {len(walk.problems)} (work file).")
    matched = None
    if data and parts:
        matched = match(case, root, [(f"{site} {path}", (*cpe, version, "")) for _n, cpe, version, path, _w in parts if cpe], data)
        ids += matched["findings"]
        lines += matched["lines"]
    if not ids:
        lines.append("No sign was seen in the pages read. This does not mean that the site has no weakness.")
    body = {"target": address, "port": port, "tls": tls, "start": start, "requests": walk.sent, "cut": found["cut"], "pages": [{k: p[k] for k in ("path", "from", "status")} for p in found["pages"]],
            "left": found["left"], "files": sorted(found["files"])[:500], "outside": sorted(found["outside"]), "places": places, "robots": found.get("robots", []), "signs": seen,
            "components": [{"name": n, "cpe": c, "version": v, "path": p, "where": w} for n, c, v, p, w in parts], "probe": tried, "trace": traced, "first_page": first, "problems": walk.problems[:200]}
    return {"lines": lines, "findings": ids, "report_path": save(case, root, "web", body, ids)}


# ------------------------------------------------------------------------------------------------ SNMP (va-20)
def check_snmp(case, root, target: str, port: int, community: str | None, user: str | None, password: str = "", kind: str = "SHA", seconds: float = 2.0, privacy: str = "", privacy_password: str = "") -> dict:
    """The system page with a community name (versions 1 and 2c) or a version 3 user. Only reads; the passwords are never kept."""
    address = services.allowed(target)
    who = {"community": community} if community else {"user": user, "password": f"given ({kind}), not recorded" if password else "none", **({"privacy": f"{privacy}, password given, not recorded"} if privacy else {})}
    case.custody.record("service_check_started", {"target": address, "udp_ports": [port], **who, "sends": "SNMP questions that only read (GET)"})
    rows = {}
    if community:
        for version, label in ((1, "version 1"), (2, "version 2c")):
            got = snmpask.community(address, port, community, version, seconds)
            rows[label] = {"state": "no answer (a wrong name is answered with silence)"} if got is None else {"state": "answers", "system": got}
    else:
        try:
            rows["version 3"] = snmpask.user(address, port, user, password, kind, seconds, privacy, privacy_password)
        except ValueError as exc:
            rows["version 3"] = {"state": f"the answer could not be read ({exc})"}
    lines, good = [f"SNMP at {address} port {port}, " + (f"community name {community!r}" if community else f"user {user!r}, " + (f"with a password ({kind})" if password else "without a password") + (f" and encryption ({privacy})" if privacy else "")) + ":"], False
    for label, got in rows.items():
        good = good or got["state"] == "answers"
        lines.append(f"  {label}: {got['state']}" + "".join(f"; {k}: {v}" for k, v in got.get("system", {}).items()))
        if privacy and got["state"] == "no answer":
            lines.append("  A wrong password or kind of encryption is often answered with silence (net-snmp cannot read the question then); check both.")
            if privacy in ("AES-192", "AES-256", "AES-192-C", "AES-256-C"):
                lines.append("  AES-192 and -256 have two ways of making the longer key (net-snmp's and Cisco's, the -C forms); ask once more with the other form.")
    plain = good and (community or not password)
    found = [case.findings.add(title=f"SNMP at {address} port {port}: " + ("answers; question and answer were encrypted" if good and privacy else "answers, names and contents travel without encryption" if good else "no page could be read"), severity="low" if plain else "info", confidence="high" if good else "medium", source=ADDON_ID,
                               detail="\n".join([*lines, "How it was found: a question with the given name (safe active check)." + (" Question and answer were encrypted with our own " + privacy + " code." if privacy else ""),
                                                  *(["What helps: version 3 with a password and encryption (authPriv), and access only from the computers that need it."] if good and not privacy else []),
                                                  *([f"Note: {privacy} is an old cipher with 64-bit blocks; AES is the better choice where the device has it."] if good and privacy in ("DES", "3DES") else [])]),
                               location=f"{address} port {port}/udp", event_time=utc_now(), tags=["services", "snmp"],
                               not_checked=["whether the name may also write: nothing was written", "everything outside the system page", "other names and users: none were tried",
                                            *(["whether the service also answers this user without encryption: ask again without --privacy"] if privacy else []),
                                            "other kinds of encryption the service may also allow for this user: only the given one was tried"]).id]
    return {"lines": lines, "findings": found, "report_path": save(case, root, "snmp", {"target": address, "port": port, **who, "rows": rows}, found)}


# ------------------------------------------------------------------------------------------------ offline CVE match (va-03)
MATCH_NOT_CHECKED = [
    "whether an entry applies here: distributions such as Ubuntu repair without changing the version; compare the installed package (run.py vuln packages)",
    "whether the version is right: it comes from what the service says about itself",
    "whether the part with the weakness is switched on, built in or reachable",
    "anything published after the date of the list",
]


def programs_from_nmap(case, evidence_id: str) -> list:
    """[(where, (vendor, product, version, update))] from a registered Nmap XML file that is still the registered one."""
    item = next((e for e in case.evidence.all() if e["id"] == evidence_id), None)
    if item is None:
        raise ValueError(f"evidence {evidence_id} is not registered in case {case.case_id}")
    data = Path(item["path"]).read_bytes()
    if hash_bytes(data)["sha256"] != item["sha256"]:
        raise ValueError(f"evidence {evidence_id} has changed since it was registered; nothing was compared")
    out = []
    for host in nmap.read(data).hosts:
        for p in host.ports:
            names = [n for n in (cvedata.cpe(t) for t in p.cpes if not t.startswith(("cpe:/o", "cpe:/h", "cpe:2.3:o", "cpe:2.3:h"))) if n]
            out += [(f"{host.address} port {p.number}/{p.protocol}", n) for n in versions.better(names, {"product": p.product, "version": p.version, "extra": p.extra})]
    return out


def programs_from_services(case) -> list:
    """The same from the newest service check of this case."""
    files = sorted((case.dir / "work").glob("vuln-services-[0-9][0-9][0-9].json"))
    if not files:
        raise ValueError("this case has no service check yet (run.py vuln services)")
    body = json.loads(files[-1].read_text(encoding="utf-8"))
    out = []
    for row in body["rows"]:
        out += [(f"{body['target']} port {row['port']}/{row.get('protocol', 'tcp')}", n) for n in versions.programs(row)]
    return out


def _entry(hit: dict) -> str:
    score = f"{hit['cvss']} {hit['score']} {hit['severity']}".strip() if hit["score"] is not None else "no score"
    extra = "".join(f"; {o}" for o in hit["only"]) + (f"; entries in the exploit database (names only, nothing was opened or run): {', '.join(hit['exploit_entries'][:3])}"
                                                     f"{' and more' if len(hit['exploit_entries']) > 3 else ''}" if hit["exploit_entries"] else "")
    return f"{hit['id']} ({score}): {hit['why']}{extra}. {hit['text'][:160]}{'...' if len(hit['text']) > 160 else ''}"


def match(case, root, programs: list, data: str, evidence_id: str | None = None) -> dict:
    index, lines, found, rows = cvedata.Index(data), [], [], []
    try:
        stamp = max((s.get("as_of", "") for s in index.info["sources"].values()), default="")[:10]
        lines.append(f"CVE list: {index.info['entries']} entries, as of {stamp}; {index.info['without_product_list']} of them name no product and version, "
                     "so no version match can find them.")
        for where, (vendor, product, version, update) in dict.fromkeys(programs):
            shown = f"{product} {version or 'without a version'}{' ' + update if update else ''}"
            res = index.match(vendor, product, version, update)
            known = any(index.db.execute("select 1 from product where vendor=? and product=? limit 1", n).fetchone() for n in cvedata.names(vendor, product))
            reading = index.only_in_text(product.replace("_", " ")) if product not in ("http_server",) else index.only_in_text("Apache HTTP Server")
            hits = res["hits"]
            second = secondlists.debian(index.db, vendor, product, version.split(" - ")[-1] + update) if secondlists.has(index.db, "deb") else None
            both = secondlists.against([h["id"] for h in hits], second) if second else None
            rows.append({"second_list": second and {**second, **both}, "where": where, "vendor": vendor, "product": product, "version": version, "update": update, **res, "named_in_text_only": reading, "product_known": known})
            title = f"{len(hits)} CVE entr{'y' if len(hits) == 1 else 'ies'} for {shown} on {where}: {cvedata.SAYS}"
            detail = [f"Compared with the entries for {', '.join('/'.join(n) for n in cvedata.names(vendor, product))} in an offline list as of {stamp}."]
            if not known:
                detail.append("This product name is not in the list at all; this says nothing about the program.")
            if not version:
                detail.append("The version is not known, so only entries for every version could match.")
            detail += [_entry(h) for h in hits[:40]] + ([f"and {len(hits) - 40} more (work file)"] if len(hits) > 40 else [])
            if res["without_version"]:
                detail.append(f"Entries that name the product without saying which versions: {', '.join(res['without_version'][:20])}.")
            if reading:
                detail.append(f"Entries that name it in their text only, to be read by a person: {', '.join(reading[:20])}{' and more' if len(reading) > 20 else ''}.")
            if second:
                detail.append(f"Second list, Debian security tracker, package {second['source']}: {len(second['later'])} entries were repaired in a later version than {version}{update}, "
                              f"{len(second['open'])} have no repair yet. It does not say since which version the fault exists.")
                detail.append(f"Both lists: {len(both['both'])}. Only NVD: {', '.join(both['only_nvd'][:15]) or 'none'}. Only Debian: {', '.join(both['only_debian'][:15]) or 'none'}"
                              f"{' and more (work file)' if max(len(both['only_nvd']), len(both['only_debian'])) > 15 else ''}.")
                if second["same"]:
                    detail.append("Repaired by Debian without a new version of the makers: " + ", ".join(c for c, _ in second["same"][:15]) + ".")
            if not hits:
                detail.append("No entry matched. This does not mean that the program has no weakness.")
            found.append(case.findings.add(title=title, detail="\n".join(detail), severity="low" if hits else "info", confidence="low", source=ADDON_ID, location=where,
                                           evidence_id=evidence_id, tags=["cve-match", "version-match"], not_checked=MATCH_NOT_CHECKED).id)
            lines.append(title)
            lines += [f"  {_entry(h)[:170]}" for h in hits[:5]]
        if not programs:
            lines.append("No program with a known product name was given, so nothing was compared.")
        info = index.info
    finally:
        index.close()
    return {"lines": lines, "findings": found, "rows": rows, "report_path": save(case, root, "match", {"list": info, "rows": rows}, found)}


# ------------------------------------------------------------------------------------------------ installed packages (va-04)
MAX_SYSTEM_FILE = 64 * 1024 * 1024
PACKAGE_NOT_CHECKED = [
    "whether the part with the weakness is switched on, used or reachable on this system",
    "programs that were not installed as packages of the distribution (flatpak, files copied by hand; snaps and Python packages are separate findings)",
    "entries published after the date of the list", "whether a running program is still the old one: after an update it must be started again",
]


def read_text(system: Path, name: str) -> str | None:
    """A file of the examined system, only read; None when it is not there."""
    path = Path(system) / name
    try:
        with open(path, "rb") as handle:                        # in small pieces: Linux refuses one large request for files under /proc/sys
            data = bytearray()
            while len(data) <= MAX_SYSTEM_FILE and (piece := handle.read(1 << 16)):
                data += piece
    except (FileNotFoundError, NotADirectoryError):
        return None
    except PermissionError:
        raise ValueError(f"{path} may not be read with the rights of this user") from None
    if len(data) > MAX_SYSTEM_FILE:
        raise ValueError(f"{path} is larger than {MAX_SYSTEM_FILE >> 20} MiB")
    return data.decode("utf-8", "replace")


def _about(entry: dict) -> str:
    rank = next((f", Ubuntu priority {c[1]}" for c in entry["cves"] if c[1]), "")
    score = max((float(c[2]) for c in entry["cves"] if c[2]), default=None)
    return f"{entry['id']}{rank}{f', highest CVSS score {score}' if score is not None else ''}: {entry['text'][:160]}{'...' if len(entry['text']) > 160 else ''}"


def _fitting(lists: list, release: str) -> str:
    """The list for this release among several; with only one, that one (the comparison itself refuses a wrong release)."""
    if len(lists) == 1:
        return str(lists[0])
    for path in lists:
        if f".{release}." in Path(path).name:
            return str(path)
    raise ValueError(f"none of the given lists carries the name of this release ({release or 'not named'}), such as com.ubuntu.{release or 'CODENAME'}.usn.oval.xml.bz2")


def check_packages(case, root, system: str, list_file) -> dict:
    """Installed packages of the system under this folder against the distribution's list."""
    status, release_text = read_text(Path(system), "var/lib/dpkg/status"), read_text(Path(system), "etc/os-release")
    if status is None:
        raise ValueError(f"no var/lib/dpkg/status under {system}: not a Debian or Ubuntu system, or not its top folder")
    release = installed.read_release(release_text or "")
    list_file = _fitting([list_file] if isinstance(list_file, str) else list_file, release.get("VERSION_CODENAME", ""))
    kernel = (read_text(Path(system), "proc/sys/kernel/osrelease") or "").strip()
    packages = installed.read_status(status)
    listed = installed.read_list(list_file)
    result = installed.check(listed, packages, release.get("VERSION_CODENAME", ""), kernel, installed.read_provided(status))
    digests = {"var/lib/dpkg/status": hash_bytes(status.encode("utf-8", "replace"))["sha256"], Path(list_file).name: hash_file(list_file)["sha256"]}
    stamp = listed["as_of"][:10]
    name = release.get("PRETTY_NAME", "system without a name")
    ready = [e for e in result["open"] if e["fix"]]
    waiting = [e for e in result["open"] if not e["fix"]]
    groups = {}
    for e in ready:
        for source in dict.fromkeys(w[3] for w in e["packages"]):
            groups.setdefault(source, []).append(e)
    lines = [f"{name}: {len(packages)} installed packages compared with {result['checked']} entries of the distribution's list as of {stamp}.",
             f"A repaired version exists, but an older one is installed: {len(ready)} entries in {len(groups)} source packages. No repaired version yet: {len(waiting)} entries. "
             f"Not decided: {result['unknown']}."]
    paid = sum(e["pro"] for e in ready)
    if paid:
        lines.append(f"{paid} of the {len(ready)} repaired versions come only with an Ubuntu Pro subscription.")
    if not kernel:
        lines.append("The running kernel is not known for this folder, so entries for the kernel were not decided.")
    found = [case.findings.add(title=f"Installed packages of {name}: {len(groups)} source packages have a newer, repaired version", detail="\n".join(lines),
                               severity="low" if ready else "info", confidence="medium", source=ADDON_ID, location=str(system), tags=["packages"],
                               not_checked=PACKAGE_NOT_CHECKED).id]
    for source, entries in sorted(groups.items(), key=lambda g: (-len(g[1]), g[0]))[:60]:
        # the highest repaired version answers all entries of this package
        goal = {}
        for e in entries:
            for package, have, want, origin in e["packages"]:
                if want and origin == source and (package not in goal or installed.compare(goal[package][1], want) < 0):
                    goal[package] = (have, want)
        detail = [f"{p}: installed {have}, repaired in {want}" for p, (have, want) in sorted(goal.items())[:25]]
        detail += [f"- {_about(e)}{' (the repaired version needs Ubuntu Pro)' if e['pro'] else ''}" for e in entries[:25]]
        if len(entries) > 25:
            detail.append(f"and {len(entries) - 25} more (work file)")
        paid = any("esm" in want for _have, want in goal.values())
        detail.append("Fix named by the distribution: install the repaired version" + (
            "; it comes only with an Ubuntu Pro subscription (esm), an ordinary apt upgrade does not bring it." if paid else " (sudo apt update, sudo apt upgrade), then start the program again."))
        found.append(case.findings.add(
            title=f"{source}: {len(entries)} known weakness entr{'y' if len(entries) == 1 else 'ies'}, repaired in a newer package than the installed one", detail="\n".join(detail),
            severity="low", confidence="medium", source=ADDON_ID, location=str(system), tags=["packages", "update-available"], not_checked=PACKAGE_NOT_CHECKED).id)
        lines.append(f"  {source}: {len(entries)} entries; " + "; ".join(detail[:2]))
    if waiting:
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "negligible": 4}
        waiting.sort(key=lambda e: (min((rank.get(c[1], 5) for c in e["cves"]), default=5), e["id"]))
        found.append(case.findings.add(
            title=f"{len(waiting)} entries name installed packages, and the list gives no repaired version", confidence="low", severity="info", source=ADDON_ID, location=str(system),
            detail="\n".join(["The list says: might be affected and may need fixing. The highest priorities first:"] + [
                f"- {_about(e)} [{', '.join(sorted({w[0] for w in e['packages']})[:4])}]" for e in waiting[:40]] + ([f"and {len(waiting) - 40} more (work file)"] if len(waiting) > 40 else [])),
            tags=["packages", "no-fix-yet"], not_checked=PACKAGE_NOT_CHECKED + ["whether these packages are affected at all: the distribution has not decided"]).id)
    body = {"system": str(system), "release": release, "kernel": kernel, "read_files_sha256": digests, "list_as_of": listed["as_of"], "result": result}
    return {"lines": lines, "findings": found, "report_path": save(case, root, "packages", body, found)}


# ------------------------------------------------------------------------------------------------ snaps, Python, Debian, RPM (va-11)
MORE_NOT_CHECKED = ["whether an entry can be reached here: only names and versions were compared", "packages of other languages than Python, npm, Ruby, Go and Rust, and libraries built into C and C++ programs",
                    "Python packages in folders other than the usual ones", "anything published after the date of the lists"]


SNAP_NOT_CHECKED = ["whether the snap uses the named package at all, and whether the weakness can be reached from inside its box",
                    "programs and libraries in a snap that did not come as Ubuntu packages (built by its maker, Go, Rust, Python or JavaScript modules)", "snaps whose maker wrote no list of packages"]


def check_snaps(case, root, system: str, lists: list, data: str | None) -> dict | None:
    """The Ubuntu packages inside each snap against the list of exactly that Ubuntu release; well-known programs also by their own version."""
    rows, notes = snapparts.read(system)
    if not rows:
        return None
    listed, found, lines, hits = {}, [], [], {}
    for path in lists:
        one = installed.read_list(path)
        listed[one["release"]] = one
    index = cvedata.Index(data) if data else None
    holds_cve = bool(index and index.db.execute("select 1 from product limit 1").fetchone())      # an index of OSV's lists alone says nothing about programs
    try:
        for s in rows:
            s["state"], s["entries"], s["by_version"] = "", [], None
            if not s["packages"]:
                s["state"] = "its maker wrote no list of packages into it"
            elif s["release"] not in listed:
                s["state"] = f"not compared: no list for Ubuntu {s['release'] or 'of unknown release'} was given (--list com.ubuntu.{s['release'] or 'CODENAME'}.usn.oval.xml.bz2)"
            else:
                result = installed.check(listed[s["release"]], s["packages"], s["release"])
                s["entries"] = [e for e in result["open"] if e["fix"]]
                s["state"] = f"{len(s['entries'])} entries are repaired in a newer package than the one inside"
            if index and s["name"] in snapparts.KNOWN and (version := versions.number(s["version"])):
                vendor, product = snapparts.KNOWN[s["name"]]
                s["by_version"] = {"product": f"{vendor} {product}", "version": version, "entries": [h["id"] for h in index.match(vendor, product, version)["hits"]] if holds_cve else None}
    finally:
        if index:
            index.close()
    behind = [s for s in rows if s["entries"]]
    detail = [f"{s['name']} {s['version'] or 'version not known'} (revision {s['revision']}, {len(s['packages'])} Ubuntu packages{' of ' + s['release'] if s['release'] else ''}): {s['state']}"
              + (f"; own version {s['by_version']['version']} as {s['by_version']['product']}: "
                 + (f"{len(s['by_version']['entries'])} entries in the CVE list" if s["by_version"]["entries"] is not None else "not compared: the index holds no CVE list")
                 + (f" ({', '.join(s['by_version']['entries'][:8])})" if s["by_version"]["entries"] else "") if s["by_version"] else "") for s in rows]
    compared = sum(bool(s["packages"]) and s["release"] in listed for s in rows)
    title = f"Snaps: {len(rows)} installed, {compared} compared, {len(behind)} hold packages with a newer, repaired version"
    found.append(case.findings.add(title=title, detail="\n".join(detail), severity="low" if behind else "info", confidence="medium", source=ADDON_ID, location=str(system), tags=["packages", "snap"],
                                   not_checked=[*SNAP_NOT_CHECKED, *notes[:10]]).id)
    lines += [title, *(f"  {d}" for d in detail)]
    for s in behind:
        goal = {}
        for e in s["entries"]:
            for package, have, want, _ in e["packages"]:
                if want and (package not in goal or installed.compare(goal[package][1], want) < 0):
                    goal[package] = (have, want)
        paid = sum(e["pro"] for e in s["entries"])
        body = [f"The snap was made from packages of Ubuntu {s['release']}; compared with the list of that release as of {listed[s['release']]['as_of'][:10]}."]
        body += [f"{p}: inside {have}, repaired in {want}" for p, (have, want) in sorted(goal.items())[:40]] + ([f"and {len(goal) - 40} more (work file)"] if len(goal) > 40 else [])
        body += [f"- {_about(e)}" for e in s["entries"][:25]] + ([f"and {len(s['entries']) - 25} more (work file)"] if len(s["entries"]) > 25 else [])
        body += [f"{paid} of the repaired versions come only with Ubuntu Pro."] if paid else []
        body.append(f"What helps: sudo snap refresh {s['name']}. When the newest revision still holds the old package, only its maker can repair it.")
        found.append(case.findings.add(title=f"Snap {s['name']}: {len(s['entries'])} known weakness entr{'y' if len(s['entries']) == 1 else 'ies'}, repaired in a newer package than the one inside", detail="\n".join(body),
                                       severity="low", confidence="medium", source=ADDON_ID, location=f"{system} snap {s['name']} revision {s['revision']}", tags=["packages", "snap", "update-available"],
                                       not_checked=SNAP_NOT_CHECKED).id)
    body = {"system": str(system), "lists": {r: v["as_of"] for r, v in listed.items()}, "snaps": rows, "notes": notes}
    return {"lines": lines, "findings": found, "report_path": save(case, root, "snaps", body, found)}


def packages(case, root, system: str, list_file, data: str | None) -> dict:
    """The Ubuntu list when it is given, then everything else that keeps packages on this system."""
    if not list_file and not data:
        raise ValueError("say what to compare with: --list (Ubuntu's OVAL file), --data (index made by vuln data) or both")
    lists = [list_file] if isinstance(list_file, str) else list(list_file or [])
    parts = [check_packages(case, root, system, lists)] if lists else []
    parts += [part] if (part := check_snaps(case, root, system, lists, data)) else []
    parts += [check_more_packages(case, root, system, data, bool(part))] if data else []
    return {"lines": [x for p in parts for x in p["lines"]], "findings": [x for p in parts for x in p["findings"]], "report_path": parts[-1]["report_path"]}


def check_more_packages(case, root, system: str, data: str, snaps_done: bool = False) -> dict:
    base, lines, found, notes = Path(system), [], [], []
    release = installed.read_release(read_text(base, "etc/os-release") or "")
    python, more = morepackages.python(base)
    notes += more
    rpm, more = morepackages.rpm(base)
    forms = [n for n in more if n.startswith("read in the ")]                # how it was read goes to the finding, not to what was not checked
    notes += [n for n in more if n not in forms]
    streams = morepackages.modules(base)
    if rpm is not None:
        forms += ["Module streams kept by dnf: " + "; ".join(f"{n}:{s or '?'} ({st or 'state not given'})" for n, s, st, _p in streams[:60]) if streams else "No module streams are kept by dnf (etc/dnf/modules.d)."]
    status = read_text(base, "var/lib/dpkg/status")
    (npm, more), (gems, rest) = morepackages.npm(base), morepackages.gems(base)
    notes += more + rest
    inside, more = insideparts.read(base)                                   # reva-final-11: libraries built into Go and Rust programs
    notes += more
    go, rust = insideparts.rows(inside, "Go"), insideparts.rows(inside, "Rust")
    body = {"system": str(system), "release": release, "python": python, "npm": npm, "gems": gems, "rpm": rpm, "modules": streams, "inside_programs": inside}

    def add(title, detail, severity="info", confidence="medium", tags=(), extra=()):
        found.append(case.findings.add(title=title, detail="\n".join(detail), severity=severity, confidence=confidence, source=ADDON_ID, location=str(system),
                                       tags=["packages", *tags], not_checked=[*MORE_NOT_CHECKED, *extra, *notes[:10]]).id)
        lines.append(title)
    index = cvedata.Index(data)
    try:
        stamps = {k: v.get("as_of", "") for k, v in index.info["sources"].items()}
        if release.get("ID") == "debian" and status is not None:
            if not secondlists.has(index.db, "debrelease"):
                raise ValueError("this index holds no Debian list; make it with: run.py vuln data --debian FILE")
            res = body["debian"] = morepackages.debian(index.db, status, release.get("VERSION_CODENAME", ""))
            rows = res["repaired"]
            names = sorted({r[0] for r in rows})
            add(f"Debian packages: {len(rows)} entries in {len(names)} source packages are repaired in a newer package than the installed one",
                [f"{release.get('PRETTY_NAME', 'Debian')}: {res['checked']} entries of Debian's security tracker for the installed packages were compared."]
                + [f"- {n}: installed {v}, repaired in {f}: {c}" for n, v, c, f, _u, _p in rows[:100]] + ([f"and {len(rows) - 100} more (work file)"] if len(rows) > 100 else [])
                + [f"Named without a repair for this release: {len(res['open'])} entries (work file)."], "low" if rows else "info", tags=["debian"],
                extra=["entries without a repair: Debian may have judged them as minor"])
        elif status is not None and release.get("ID") != "debian":
            lines.append(f"dpkg packages of {release.get('PRETTY_NAME', 'this system')} are compared with --list only; the Debian list does not fit another distribution.")
        for label, kind, rows, word in (("Python", "PyPI", python, "python"), ("npm", "npm", npm, "npm"), ("Ruby", "RubyGems", gems, "ruby"), ("Go", "Go", go, "go"),
                                        ("Rust", "crates.io", rust, "rust")):
            if not rows:
                continue
            if not secondlists.has_kind(index.db, kind):
                add(f"{label} packages: {len(rows)} found, not compared", [f"{p['name']} {p['version']}" for p in rows[:200]], tags=[word], extra=["the index holds no OSV list for them"])
                continue
            hits = morepackages.advisories(index.db, rows, kind)
            if kind in ("Go", "crates.io"):
                hits = [(p, insideparts.once(h)) for p, h in hits]
            body[f"{word}_entries"] = [{"package": p, "entries": h} for p, h in hits]
            detail = [f"{len(rows)} {label} packages compared by name and version with OSV's list."]
            for p, entries in hits[:60]:
                detail.append(f"{p['name']} {p['version']} ({p['where']}):")
                detail += [f"- {h['id']}{' ' + ' '.join(a for a in h['aliases'] if a.startswith('CVE-')) if h['aliases'] else ''}: {h['text'][:120]}"
                           f"{'; repaired in ' + h['fixed'] if h['fixed'] else '; no repaired version named'}" for h in entries[:10]]
            add(f"{label} packages: {len(hits)} of {len(rows)} are named in OSV's list (possible, based on the version)", detail, "low" if hits else "info", tags=[word],
                extra=["whether the program uses the weak part of a library: the program holds only names and versions; C programs hold no such list, and Rust programs only when they were built with cargo auditable"]
                if kind in ("Go", "crates.io") else
                ["packages of the distribution (usr/lib/python3/dist-packages, usr/share/nodejs, usr/share/rubygems-integration): the distribution may have repaired them without changing the version"])
        if rpm is not None:
            rpm_rows = [f"{p['name']} {p.get('epoch', '0') + ':' if p.get('epoch', '0') != '0' else ''}{p.get('version', '')}-{p.get('release', '')} {p.get('arch', '')}" for p in rpm]
            why = "the index holds no list for RPM packages (run.py vuln data --rpm FILE)"
            hits = None
            if secondlists.has(index.db, "rpmfix"):
                try:
                    hits = rpmlists.match(index.db, rpm, release)
                except ValueError as exc:
                    why = str(exc)
            if hits is None:
                add(f"RPM packages: {len(rpm)} installed, not compared", [*forms, *rpm_rows[:300]], "info", "high", ["rpm"], [f"weaknesses in RPM packages: {why}"])
            else:
                body["rpm_entries"] = hits
                names = {h["name"] for h in hits}
                add(f"RPM packages: {len(hits)} entries for {len(names)} of {len(rpm)} packages name a newer, repaired package",
                    [f"{release.get('PRETTY_NAME', '')}: compared by name and version with the list of the same distribution and release.", *forms,
                     *(["Packages of a module are compared only with entries for module packages; the lists do not say for which stream an entry is, so this is not checked."] if streams else [])]
                    + [f"- {h['name']} {h['installed']}, repaired in {h['fixed']}: {h['id']}{' (' + h['severity'] + ')' if h['severity'] else ''} {' '.join(h['cves'][:8])}{' and more' if len(h['cves']) > 8 else ''}".rstrip() for h in hits[:100]]
                    + ([f"and {len(hits) - 100} more (work file)"] if len(hits) > 100 else []), "low" if hits else "info", tags=["rpm"],
                    extra=["weaknesses that the distribution has not repaired yet: the lists name repaired ones only", "whether the running kernel is the newest installed one",
                           "packages from other sources than the distribution: they are compared by name only", "switched-on module streams"])
    finally:
        index.close()
    flat, more = flatpaks.read(base)                                    # vx-14: flatpak apps and runtimes, listed (no list of weaknesses for them)
    notes += more
    if flat:
        body["flatpak"] = flat
        apps, runtimes = [r for r in flat if r["kind"] == "app"], [r for r in flat if r["kind"] == "runtime"]
        add(f"Flatpak: {len(apps)} apps and {len(runtimes)} runtimes installed",
            [f"- {r['kind']} {r['id']}{' (' + r['name'] + ')' if r['name'] else ''} {r['version'] or 'version not named'}, branch {r['branch']}, {r['arch']}, from {r['origin']}"
             f"{' <' + r['url'] + '>' if r['url'] else ''}, {r['installation']}, commit {r['commit'][:12]}" for r in flat[:300]]
            + ([f"and {len(flat) - 300} more (work file)"] if len(flat) > 300 else []), "info", "high", ["flatpak"],
            ["weaknesses in flatpak apps and runtimes: there is no offline list for them; each app brings its own libraries",
             "names and versions come from the AppStream data of the remote at install time; an app without it has no version here", "whether an update is waiting on the remote"])
        old = [r for r in flat if r["eol"] or r["eol_rebase"]]
        if old:
            add(f"Flatpak: {len(old)} installed apps or runtimes are marked end of life by their maker",
                [f"- {r['kind']} {r['id']} branch {r['branch']} ({r['installation']}): {r['eol'] or 'replaced by ' + r['eol_rebase']}" for r in old[:100]]
                + ["End of life: the maker no longer repairs it; weaknesses found later stay open. What helps: install the replacement it names, then flatpak uninstall the old one."],
                "low", "high", ["flatpak", "end-of-life"], ["whether the remote marked it end of life after it was installed (only what was written at install time is read)"])
    if not found and not snaps_done:
        lines.append("No Debian, Python, snap or RPM packages were found under this folder.")
    lines += [f"  Note: {n}." for n in notes[:10]]
    return {"lines": lines, "findings": found, "report_path": save(case, root, "morepackages", {**body, "lists": stamps, "notes": notes}, found)}


# ------------------------------------------------------------------------------------------------ settings (va-05)
def _no_list(case, system, lines: list, where: str, what: str, why: str, tag: str, more: list, shown: list) -> str:
    """Keys were found, but the list of Debian's weak keys of 2008 is not installed: say so, and claim nothing about the keys."""
    lines.append(f"  Weak Debian keys of 2008{where}: not checked ({what} found, the list is not installed).")
    return case.findings.add(
        title=f"Weak Debian keys of 2008{where}: not checked, {what} found but the list is not installed", severity="info", confidence="high", source=ADDON_ID,
        detail="\n".join(shown + [f"The keys were found, but not compared with anything. About the list: {why}."]), location=str(system), tags=["settings", tag, "debian-weak-keys"],
        not_checked=["whether any of these keys is one of the weak keys: the list is not installed", *more]).id


def check_settings(case, root, system: str, sshd_t: str | None = None, lstat=os.lstat, services: list | None = None, rules: str | None = None, every_file: float = 0.0,
                   level: int = 1, auditctl: str | None = None, given: dict | None = None) -> dict:
    """SSH settings, rights of important files, accounts and open ports of the system under this folder. Only read."""
    base = Path(system)
    if not (base / "etc").is_dir():
        raise ValueError(f"no etc folder under {system}: not the top folder of a Linux system")
    ssh, facts, notes = settings.check_ssh(base)
    if sshd_t:
        real = sshlists.rows(sshlists.from_sshd_t(read_text(Path(sshd_t).parent, Path(sshd_t).name) or ""))
        ssh = [r for r in ssh if r["wanted"] not in {x["wanted"] for x in real}] + real
        notes.append("ciphers, MACs and key exchanges were taken from the given output of sshd -T, which may be from another day than the files")
    files, more = settings.check_files(base, lstat)
    people, rest = settings.check_accounts(base)
    ports = settings.open_ports(base)
    notes += more + rest + ([] if ports is not None else ["open ports were not read: there is no proc/net under this folder (a copy of a disk has none)"])
    not_checked = ["everything else in the benchmark: only the points listed here were compared", "whether another layer (firewall, network) already covers a point",
                   "whether the running SSH server uses the files as they are now: changes work only after a restart"] + notes
    kernel, texts, passwords, groups = (f(base) for f in (benchmark.check_kernel, benchmark.check_texts, benchmark.check_passwords, benchmark.check_groups))
    for _rows, more in (kernel, texts, passwords, groups):
        not_checked += [n for n in more if n not in notes]
        notes += [n for n in more if n not in notes]
    people = people + groups[0]
    further, more = cismore.check(base, lstat, services, rules, every_file, given)
    if not every_file:
        more = more + ["whether files can be changed by everybody or belong to nobody (7.1.11, 7.1.12) was not looked at; on the computer itself --every-file does it"]
    not_checked += [n for n in more if n not in notes]
    notes += [n for n in more if n not in notes]
    if level >= 2:                                                       # vx-13: the points that Level 2 adds
        given = dict(given or {})
        if auditctl:                                                     # vx-18: a saved list of the running rules (sudo auditctl -l)
            given["auditctl"] = read_text(Path(auditctl).parent, Path(auditctl).name) or ""
            notes.append("the running audit rules were taken from the given output of auditctl -l, which may be from another day than the files")
        second, more = cislevel2.check(base, lstat, services, rules, every_file or 60.0, given)
        further = further + second
        not_checked += [n for n in more if n not in notes]
        notes += [n for n in more if n not in notes]
    rows, lines, found = ssh + files + people + passwords[0] + kernel[0] + texts[0] + [r for _, part in further for r in part], [], []
    differs, unknown = [r for r in rows if r["state"] == "differs"], [r for r in rows if r["state"] == "not known"]
    lines.append(f"{len(rows)} points compared with the {settings.GUIDE}: {len(rows) - len(differs) - len(unknown)} as recommended, {len(differs)} differ, {len(unknown)} not known.")
    if facts:
        lines.append("SSH server, for information: " + ", ".join(f"{k} {v}" for k, v in facts.items()) + ".")
    found.append(case.findings.add(title=f"Settings check: {len(rows)} points could be compared", detail="\n".join([*lines, *(f"Note: {n}." for n in notes)]), severity="info",
                                   confidence="high", source=ADDON_ID, location=str(system), tags=["settings"], not_checked=not_checked).id)
    for title, part in (("SSH server settings", ssh), ("Rights of important files", files), ("Accounts and groups", people), ("Password rules", passwords[0]),
                        ("Kernel network values", kernel[0]), ("Login texts", texts[0]), *further):
        if not part:
            continue
        bad = [r for r in part if r["state"] == "differs"]
        detail = [f"[{r['state']}] {r['wanted']}: {r['seen']} [{r['source']}]" for r in sorted(part, key=lambda r: ("differs", "not known", "as recommended").index(r["state"]))]
        detail.append("\"Differs\" means: not as the list recommends. It does not show that anybody can get in.")
        found.append(case.findings.add(title=f"{title}: {len(bad)} of {len(part)} points differ from the {settings.GUIDE}", detail="\n".join(detail), severity="low" if bad else "info",
                                       confidence="high", source=ADDON_ID, location=str(system), tags=["settings", "cis"], not_checked=not_checked).id)
        lines += [f"  {title}: {r['wanted']}: {r['seen']} [{r['source']}]" for r in bad]
    keys, more = weakkeys.scan(base)                                   # vx-15: weak Debian keys of 2008 among host keys and people's keys
    if keys and weakkeys.lists() is None:
        found.append(_no_list(case, system, lines, "", f"{len(keys)} SSH key{'' if len(keys) == 1 else 's'}", weakkeys.MISSING, "ssh", more,
                              [f"- {k['file']}: {k['group'] or 'other type'} {weakkeys.md5_text(k['md5'])}: {k['state']}" for k in keys[:200]]))
    elif keys:
        bad = [k for k in keys if k["state"] == "weak"]
        shown = [f"- {k['file']}: {k['group'] or 'other type'} {weakkeys.md5_text(k['md5'])}{' ' + repr(k['comment']) if k['comment'] else ''}: "
                 f"{'WEAK (in the list)' if k['state'] == 'weak' else k['state']}" for k in sorted(keys, key=lambda k: k["state"] != "weak")[:200]]
        found.append(case.findings.add(
            title=f"Weak Debian keys of 2008: {len(bad)} of {len(keys)} SSH keys found are in the list", severity="high" if bad else "info", confidence="high", source=ADDON_ID,
            detail="\n".join(shown + [f"List: {weakkeys.SOURCE}. A key in it was made while Debian's OpenSSL made only about 32,768 different keys of each kind; anyone can make the private key again (CVE-2008-0166)."]
                             + (["What helps: make new keys (host keys: ssh-keygen -A after moving the old ones away; people: new key pairs) and remove the old public keys from authorized_keys and known_hosts."] if bad else [])),
            location=str(system), tags=["settings", "ssh", "debian-weak-keys"],
            not_checked=["keys of other types and sizes (the list holds RSA 1024, 2048, 4096 and DSA 1024 only; ECDSA and Ed25519 did not exist in OpenSSH then)",
                         "private keys and keys in other places than /etc/ssh and each person's .ssh folder", "OpenVPN, TLS and other keys made with the same broken OpenSSL",
                         "a key in the list only by its fingerprint (64 of 128 bits of MD5 are compared)", *more]).id)
        lines.append(f"  Weak Debian keys of 2008: {len(bad)} of {len(keys)} SSH keys.")
    elif more:
        notes += more
    tls, more = weaktls.from_login(given["tlskeys"]) if given and given.get("tlskeys") is not None else weaktls.scan(base)    # vx-19
    if tls and weaktls.lists() is None:
        found.append(_no_list(case, system, lines, " in TLS and OpenVPN files", f"{len(tls)} key{'' if len(tls) == 1 else 's'}", weaktls.MISSING, "tls", more,
                              [f"- {k['file']}: {k['what']}, {k['group']}, fingerprint ...{k['fingerprint'][-20:]}: {k['state']}" for k in tls[:200]]))
    elif tls:
        bad = [k for k in tls if k["state"] == "weak"]
        shown = [f"- {k['file']}: {k['what']}, {k['group']}, fingerprint ...{k['fingerprint'][-20:]}: {'WEAK (in the list)' if k['state'] == 'weak' else k['state']}"
                 for k in sorted(tls, key=lambda k: k["state"] != "weak")[:200]]
        found.append(case.findings.add(
            title=f"Weak Debian keys of 2008 in TLS and OpenVPN files: {len(bad)} of {len(tls)} keys found are in the list", severity="high" if bad else "info", confidence="high", source=ADDON_ID,
            detail="\n".join(shown + [f"Lists: {weaktls.SOURCE}. A key in them was made while Debian's OpenSSL made only about 32,768 different keys of each kind and size; anyone can make the private key again and read or fake what it protects (CVE-2008-0166)."]
                             + (["What helps: make new keys (and new certificates for them), replace the files and restart the services; revoke certificates a public issuer signed for the old keys."] if bad else [])),
            location=str(system), tags=["settings", "tls", "debian-weak-keys"],
            not_checked=["RSA keys of other sizes than 512, 1024, 2048 and 4096 bits, and other kinds (EC, DSA): the lists hold only these", "keys outside the usual folders (" + ", ".join("/" + f for f in weaktls.FOLDERS[:6]) + " and more)",
                         "private keys locked with a password (their certificate is checked if it stands beside them)", "the trust list of the system (/etc/ssl/certs): certificates of others",
                         "a key in the list only by its fingerprint (64 of 80 bits kept in the lists are compared)", *more]).id)
        lines.append(f"  Weak Debian keys of 2008 in TLS and OpenVPN files: {len(bad)} of {len(tls)}.")
    elif more:
        notes += more
    if ports is not None:
        wide = [p for p in ports if settings.reachable(p[1])]
        shown = [f"{proto} {address} port {number}, user number {user}" for proto, address, number, user in ports]
        found.append(case.findings.add(
            title=f"Open ports: {len(ports)} waiting sockets, {len(wide)} of them on addresses that other computers may reach", severity="info", confidence="high", source=ADDON_ID,
            detail="\n".join(shown[:100] + ["Compare this list by hand with the services that are wanted on this computer."]), location=str(system), tags=["settings", "ports"],
            not_checked=["which program waits behind a port", "whether a firewall stops connections"]).id)
        lines.append(f"  Open ports: {len(ports)}; may be reached from outside: " + (", ".join(sorted({f"{p[0]} {p[2]}" for p in wide})) or "none") + ".")
    lines += [f"  Note: {n}." for n in notes]
    return {"lines": lines, "findings": found, "report_path": save(case, root, "settings", {"system": str(system), "guide": settings.GUIDE, "rows": rows, "ports": ports,
                                                                                                "facts": facts, "notes": notes}, found)}
