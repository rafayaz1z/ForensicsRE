"""Reports of other scanners, only read (va-23, gap G58): Nessus files (NessusClientData_v2) and the XML reports of OpenVAS/Greenbone.

Analogy: a second opinion that somebody brings along in an envelope. We copy what it says and write whose opinion it is; we did not examine the patient for it.
"""
from __future__ import annotations

import re
from io import BytesIO
from xml.etree import ElementTree

MAX_RESULTS, MAX_TEXT = 200_000, 4000
LEVELS = ("info", "low", "medium", "high", "critical")
CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def _text(node, name: str) -> str:
    return (node.findtext(name) or "").strip()


def _score(*texts) -> float | None:
    for text in texts:
        try:
            value = float(text)
        except (TypeError, ValueError):
            continue
        if 0 <= value <= 10:
            return value
    return None


def level(score: float | None) -> str:
    """The steps of CVSS version 3."""
    return "info" if not score else "low" if score < 4 else "medium" if score < 7 else "high" if score < 9 else "critical"


def _nessus(root) -> dict:
    hosts, notes, count = [], [], 0
    for h in root.iter("ReportHost"):
        tags = {t.get("name"): (t.text or "").strip() for t in h.iter("tag")}
        rows = []
        for i in h.iter("ReportItem"):
            count += 1
            if count > MAX_RESULTS:
                notes.append(f"more than {MAX_RESULTS} results: the rest was not read")
                break
            kind = i.get("severity") or ""
            if kind not in ("0", "1", "2", "3", "4"):
                notes.append("a result without a known severity is kept as info")
            rows.append({"id": i.get("pluginID") or "", "title": i.get("pluginName") or "", "family": i.get("pluginFamily") or "", "port": int(i.get("port")) if (i.get("port") or "").isdigit() else 0,
                         "protocol": i.get("protocol") or "", "service": i.get("svc_name") or "", "severity": LEVELS[int(kind)] if kind in ("0", "1", "2", "3", "4") else "info",
                         "score": _score(_text(i, "cvss3_base_score"), _text(i, "cvss_base_score")), "cve": sorted({c for x in i.iter("cve") for c in CVE.findall(x.text or "")}), "quality": None,
                         "solution": _text(i, "solution")[:MAX_TEXT], "output": _text(i, "plugin_output")[:MAX_TEXT]})
        hosts.append({"host": tags.get("host-ip") or h.get("name") or "", "names": sorted({x for x in (h.get("name"), tags.get("host-fqdn"), tags.get("hostname")) if x} - {tags.get("host-ip")}), "system": tags.get("operating-system", ""),
                      "login": {"true": True, "false": False}.get(tags.get("Credentialed_Scan", "").lower()), "start": tags.get("HOST_START", ""), "end": tags.get("HOST_END", ""), "results": rows})
    return {"scanner": "Nessus", "hosts": hosts, "notes": notes}


def _openvas(root) -> dict:
    notes, hosts, count = [], {}, 0
    inner = next((r for r in root.iter("report") if r.find("results") is not None), None)
    if inner is None:
        raise ValueError("the report holds no list of results")
    for h in inner.findall("host"):
        address = _text(h, "ip")
        details = {_text(d, "name"): _text(d, "value") for d in h.findall("detail")}
        hosts[address] = {"host": address, "names": [details["hostname"]] if details.get("hostname") else [], "system": details.get("best_os_txt", ""), "login": True if "SUCCESS" in details.get("Auth-SSH-Success", "").upper() else None,
                          "start": _text(h, "start"), "end": _text(h, "end"), "results": []}
    for r in inner.find("results").findall("result"):
        count += 1
        if count > MAX_RESULTS:
            notes.append(f"more than {MAX_RESULTS} results: the rest was not read")
            break
        host, nvt = r.find("host"), r.find("nvt")
        address = (host.text or "").strip() if host is not None else ""
        here = hosts.setdefault(address, {"host": address, "names": [], "system": "", "login": None, "start": "", "end": "", "results": []})
        name = _text(host, "hostname") if host is not None else ""
        if name and name not in here["names"]:
            here["names"].append(name)
        nvt = nvt if nvt is not None else ElementTree.Element("nvt")
        port, _, protocol = _text(r, "port").partition("/")
        score, threat, quality = _score(_text(r, "severity"), _text(nvt, "cvss_base")), _text(r, "threat"), _text(r, "qod/value")
        if threat.lower() == "false positive":
            notes.append("results that the other scanner's user marked as false positive were left out")
            continue
        cves = {c for x in nvt.iter("ref") if (x.get("type") or "").lower() == "cve" for c in CVE.findall(x.get("id") or "")} | set(CVE.findall(_text(nvt, "cve")))
        tags = dict(t.split("=", 1) for t in _text(nvt, "tags").split("|") if "=" in t)
        found = re.search(r"\((\d+)\)|^(\d+)$", port)                       # "443/tcp", in old reports "https (443/tcp)"
        here["results"].append({"id": nvt.get("oid") or "", "title": _text(r, "name") or _text(nvt, "name"), "family": _text(nvt, "family"), "port": int(found[1] or found[2]) if found else 0, "protocol": protocol.strip(")"), "service": "",
                                "severity": level(score), "score": score, "cve": sorted(cves), "quality": int(quality) if quality.isdigit() else None,
                                "solution": (_text(nvt, "solution") or tags.get("solution", ""))[:MAX_TEXT], "output": _text(r, "description")[:MAX_TEXT]})
    return {"scanner": "OpenVAS/Greenbone", "hosts": list(hosts.values()), "notes": notes}


def read(data: bytes) -> dict:
    """{"scanner", "hosts": [{"host", "results": [...]}], "notes"}; ValueError with a plain reason when it is neither form."""
    if b"\0" in data[:200]:
        raise ValueError("the file is not plain UTF-8 text; it was not read")
    if re.search(rb"<!(?:DOCTYPE|ENTITY)", data):
        raise ValueError("the file declares its own entities; it was not read")
    try:
        root = ElementTree.parse(BytesIO(data)).getroot()
    except (ElementTree.ParseError, LookupError, ValueError) as exc:
        raise ValueError(f"the file is damaged or no XML ({exc})") from None
    if root.tag == "NessusClientData_v2":
        out = _nessus(root)
    elif root.tag in ("report", "get_reports_response"):
        out = _openvas(root)
    else:
        raise ValueError(f"neither a Nessus file nor an OpenVAS report (it starts with <{str(root.tag)[:60]}>)")
    out["notes"] = list(dict.fromkeys(out["notes"]))
    return out


# ------------------------------------------------------------------------------------------------ the comparison
def ours(body: dict) -> dict:
    """{CVE: how we found it} from one of our own work files; entries that we only list as undecided are named as such."""
    out: dict = {}

    def put(cves, how):
        for c in cves:
            if CVE.fullmatch(c):
                out.setdefault(c, how)
    for r in body.get("checks", []):
        if r.get("state") == "seen":
            put(r.get("cve", []), f"check {r['id']}")
    result = body.get("result")
    if isinstance(result, dict):
        for e in result.get("open", []):
            put([c[0] for c in e.get("cves", [])], "package, repaired version exists" if e.get("fix") else "package, no repaired version yet")
    for r in body.get("rows", []) if isinstance(body.get("rows"), list) else []:
        put([h["id"] for h in r.get("hits", []) if isinstance(h, dict)], "version match")
    for key in ("python_entries", "npm_entries", "ruby_entries"):
        for e in body.get(key, []):
            put([a for h in e["entries"] for a in [h["id"], *h.get("aliases", [])]], "package of a language, version match")
    for e in body.get("rpm_entries", []):
        put(e.get("cves", []), "package, repaired version exists")
    debian = body.get("debian") or {}
    put([r[2] for r in debian.get("repaired", [])], "package, repaired version exists")
    put([r[2] for r in debian.get("open", [])], "package, no repaired version yet")
    return out


def compare(host: dict, mine: dict) -> dict:
    """Same, only ours, only theirs: by CVE id. Results without an id cannot be compared in this way and are counted apart."""
    theirs: dict = {}
    for r in host["results"]:
        for c in r["cve"]:
            theirs.setdefault(c, []).append(r)
    both = sorted(set(mine) & set(theirs))
    return {"same": [{"cve": c, "ours": mine[c], "theirs": theirs[c][0]["title"]} for c in both], "only_ours": [{"cve": c, "ours": mine[c]} for c in sorted(set(mine) - set(theirs))],
            "only_theirs": [{"cve": c, "theirs": theirs[c][0]["title"], "family": theirs[c][0]["family"], "severity": theirs[c][0]["severity"], "quality": theirs[c][0]["quality"]} for c in sorted(set(theirs) - set(mine))],
            "without_cve": sum(not r["cve"] for r in host["results"])}
