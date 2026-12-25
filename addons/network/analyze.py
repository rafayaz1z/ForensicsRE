"""Network add-on 0.1.0: one recording (pcap or pcapng) in, findings out.

The recording is read once, read-only, after its fingerprint was checked. Nothing is captured live, no name is looked up
and no address is contacted. The findings say who talked to whom and which names were used; they never judge it.
Passwords, cookies and tokens are not written to findings or work files (forensicsre/engines/net/apps.py).
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

from forensicsre import TOOL_NAME, __version__
from forensicsre.core import packs
from forensicsre.core.custody import utc_now
from forensicsre.core.hashing import hash_file
from forensicsre.engines.net import capture, flows
from forensicsre.engines.net.apps import RCODES
from forensicsre.engines.net.decode import LINKS, OTHER_LINKS

ADDON_ID = "network"
SHOWN, MAX_SAVED = 30, 50_000
NOT_CHECKED = [
    "whether the traffic is wanted or harmful: names and addresses were not looked up anywhere",
    "who used the computers: an address belongs to a device or a router, not to a person",
    "whether the clock of the recording computer was right; all times come from it",
    "traffic that the recording did not catch (other cables, other times, packets lost while recording)",
    "encrypted content (TLS, SSH, VPN), HTTP/2 and QUIC (HTTP/3): only a TLS server name sent in the open is read",
    "HTTP answers, page contents and transferred files; other protocols (mail, file sharing, FTP) only as connections",
    "names on unusual paths: DNS is read on ports 53, 5353 and 5355 only; DNS inside HTTPS or TLS is not visible",
    "IP fragments after the first (they are counted, not joined), tunnels (GRE, IP in IP, VXLAN) and Wi-Fi frames",
    "packet checksums, and whether an address was forged",
]


def _n(number: int, one: str, many: str | None = None) -> str:
    return f"{number:,} {one if number == 1 else many or one + 's'}"


def _time(ns) -> str:
    text = flows.when(ns)
    return text.replace("T", " ").replace("+00:00", " UTC") if text else "time not known"


def _end(pair) -> str:
    host, port = pair
    return host if port is None else f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _more(total: int) -> str:
    return "" if total <= SHOWN else f" (the first {SHOWN} of {total:,}; more are in the work file)"


def _overview(t) -> dict:
    count = Counter(k[0] for k in t.flows)
    detail = [f"File: {t.info['kind']}, " + ", ".join(sorted({LINKS.get(i["link"]) or OTHER_LINKS.get(i["link"]) or
              f"link type {i['link']}" for i in t.info["interfaces"]}) or ["no interface described"]) + ".",
              f"Packets: {t.packets:,}, {t.bytes:,} bytes on the network, {t.captured:,} bytes in the recording.",
              f"First packet: {_time(t.first)}; last: {_time(t.last)}.",
              "Connections (one pair of addresses and ports, both directions): " +
              (", ".join(f"{p} {n:,}" for p, n in count.most_common()) or "none") + "."]
    if t.other:
        detail.append("Frames without IP, counted only: " + ", ".join(f"{k} {n:,}" for k, n in t.other.most_common(12))
                      + ".")
    big = sorted(t.flows.values(), key=lambda f: -(f["bytes_out"] + f["bytes_in"]))[:SHOWN]
    if big:
        detail.append(f"Largest connections by bytes{_more(len(t.flows))}; the side that started is on the left:")
    for f in big:
        what = f" [{', '.join(f['names'])}]" if f["names"] else ""
        start = "" if f["proto"] != "TCP" or f["start_seen"] else "; its start is not in the recording"
        detail.append(f"  {_time(f['first'])}  {f['proto']} {_end(f['client'])} -> {_end(f['server'])}{what}: "
                      f"{f['bytes_out']:,} bytes out, {f['bytes_in']:,} back, "
                      f"{_n(f['packets_out'] + f['packets_in'], 'packet')}{start}")
    quic = sum(1 for k in t.flows if k[0] == "UDP" and 443 in (k[1][1], k[2][1]))
    if quic:
        detail.append(f"{_n(quic, 'UDP connection')} on port 443: probably QUIC (by the port only); names in it were not "
                      "read.")
    return {"title": f"Network recording read: {_n(t.packets, 'packet')}, {_n(len(t.flows), 'connection')}",
            "severity": "info", "confidence": "high", "detail": "\n".join(detail), "event_time": flows.when(t.first),
            "tags": ["summary", "network", "attention:none found"]}


def _table(rows, first_time) -> list:
    """rows: {text: [count, first time]} as lines, by first time."""
    return [f"  {_time(first_time[k])}  {k}" + (f"  ({n:,} times)" if n > 1 else "") for k, n in
            sorted(rows.items(), key=lambda kv: (first_time[kv[0]] is None, first_time[kv[0]] or 0))[:SHOWN]]


def _names(rows, text_of) -> tuple:
    count, first = Counter(), {}
    for r in rows:
        k = text_of(r)
        count[k] += 1
        first.setdefault(k, r["time"])
    return count, first


def _dns(t) -> dict | None:
    asked = [dict(time=m["time"], q=q, src=m["src"]) for m in t.dns if not m["response"] for q in m["questions"]]
    answers: dict = {}
    codes = Counter()
    for m in t.dns:
        if m["response"]:
            codes[RCODES.get(m["rcode"], f"code {m['rcode']}")] += 1
            for q in m["questions"][:1]:
                answers.setdefault(q[0].lower(), set()).update(a[2] for a in m["answers"] if a[2])
    if not t.dns:
        return None
    count, first = _names(asked, lambda r: f"{r['q'][0]} ({r['q'][1]}), asked by {r['src']}")
    names = {r["q"][0].lower() for r in asked}
    detail = [f"{_n(len(t.dns), 'DNS message')}. Names asked for{_more(len(count))}:"] + _table(count, first)
    rows = [f"  {n}: {', '.join(sorted(a)[:6])}" for n, a in sorted(answers.items()) if a]
    if rows:
        detail += [f"Answers in the recording{_more(len(rows))}:"] + rows[:SHOWN]
    if codes:
        detail.append("Answer codes: " + ", ".join(f"{k} {n:,}" for k, n in codes.most_common()) + ".")
    detail.append("A name that was asked for does not show that a connection followed, or that a person typed it.")
    return {"title": f"DNS names in the recording: {_n(len(names), 'name')} asked for", "severity": "info",
            "confidence": "high", "detail": "\n".join(detail), "event_time": flows.when(t.dns[0]["time"]),
            "tags": ["network", "dns"]}


def _http(t) -> dict | None:
    if not t.http:
        return None
    count, first = _names(t.http, lambda r: f"{r['method']} {r['host'] or '(no host sent)'} {r['path']}  "
                                            f"from {r['src']} to {_end((r['dst'], r['dport']))}")
    hosts = {(r["host"] or "").lower() for r in t.http} - {""}
    detail = [f"{_n(len(t.http), 'request')} without encryption. Method, host and path{_more(len(count))}:"]
    detail += _table(count, first)
    lost = sum(r["after_loss"] for r in t.http)
    if lost:
        detail.append(f"{_n(lost, 'request')} came after bytes that are missing in the recording. Such a line can also be "
                      "text inside a file that was sent, not a request of its own.")
    detail.append("The host is the one the client sent; it was not compared with DNS. Values of parameters with "
                  "secret-looking names are replaced by [hidden].")
    return {"title": f"HTTP requests in the recording: {len(t.http):,} to {_n(len(hosts), 'host')}", "severity": "info",
            "confidence": "high", "detail": "\n".join(detail), "event_time": flows.when(t.http[0]["time"]),
            "tags": ["network", "http"]}


def _tls(t) -> dict | None:
    if not t.tls:
        return None
    count, first = _names(t.tls, lambda r: f"{r['name'] or '(no server name sent)'}  from {r['src']} to "
                                           f"{_end((r['dst'], r['dport']))}")
    detail = [f"{_n(len(t.tls), 'TLS connection')} began in the recording. Server names{_more(len(count))}:"]
    detail += _table(count, first)
    ech = sum(r["ech"] for r in t.tls)
    if ech:
        detail.append(f"{_n(ech, 'connection')} carried an encrypted-name field (ECH) or a filler for it: the name shown "
                      "can be a stand-in.")
    detail.append("The client sends this name in the open and can send any name; the certificate was not read.")
    names = {(r["name"] or "").lower() for r in t.tls} - {""}
    return {"title": f"TLS server names in the recording: {_n(len(names), 'name')}", "severity": "info",
            "confidence": "high", "detail": "\n".join(detail), "event_time": flows.when(t.tls[0]["time"]),
            "tags": ["network", "tls"]}


def _logins(t) -> dict | None:
    rows = []
    for r in t.http:
        what = [f"{r['authorization']} login header"] if r["authorization"] else []
        what += ["cookie"] if r["cookie"] else []
        what += ["secret-looking value in the address"] if r["secret_in_address"] else []
        if what:
            rows.append(dict(r, what=", ".join(what)))
    if not rows:
        return None
    count, first = _names(rows, lambda r: f"{r['host'] or _end((r['dst'], r['dport']))} from {r['src']}: {r['what']}")
    strong = any(r["authorization"] in ("Basic", "Bearer") or r["secret_in_address"] for r in rows)
    return {"title": f"Login data or cookies sent without encryption: {_n(len(rows), 'HTTP request')}",
            "severity": "low" if strong else "info", "confidence": "high", "event_time": flows.when(rows[0]["time"]),
            "detail": f"Anyone who could record this traffic can read these values{_more(len(count))}:\n"
                      + "\n".join(_table(count, first))
                      + "\nThe values are not shown here and are not in the work file. They are still in the recording, so "
                        "handle that file with care.",
            "tags": ["network", "http", "unencrypted-login"]}


def _incomplete(t) -> dict | None:
    lines = list(t.problems) + ([t.stopped] if t.stopped else [])
    info = t.info
    for number, line in (
            (t.cut, "packets were stored only in part (recording size limit); names in the missing part are lost"),
            (sum(t.bad.values()), "packets with damaged or cut-off headers: "
             + ", ".join(f"{k} ({n:,})" for k, n in t.bad.most_common(8))),
            (t.gaps, "places where bytes of a TCP connection are missing; what was in them was not read"),
            (t.fragments, "IP fragments were counted, not joined"),
            (t.dns_bad, "messages on DNS ports could not be read, or only in part"),
            (t.tls_incomplete, "TLS starts could not be read completely"),
            (sum(t.lost_names.values()), "names over the limit were not kept"),
            (t.over_limit, "packets belong to connections over the limit and were only counted"),
            (t.no_time, "packets have no time in the file"),
            (t.back_in_time, "packets have an earlier time than the packet before them"),
            (info["dropped"], "packets were lost while recording (the recording program says so)"),
            (info["skipped_blocks"], "blocks of the file were not understood or damaged and were skipped"),
            (info["secrets_blocks"], "blocks with decryption keys are in the file; they were not used or shown")):
        if number:
            lines.append(f"{number:,} {line}")
    if not lines:
        return None
    return {"title": "Parts of the recording could not be read or are missing", "severity": "info",
            "confidence": "high", "detail": "\n".join(lines) + "\nNothing was guessed for these parts.",
            "tags": ["network"] + (["could-not-parse"] if t.problems or t.bad else [])}


def _flow_rows(t) -> list:
    rows = sorted(t.flows.values(), key=lambda f: (f["first"] is None, f["first"] or 0))
    return [dict(f, client=list(f["client"]), server=list(f["server"]), first=flows.when(f["first"]),
                 last=flows.when(f["last"])) for f in rows[:MAX_SAVED]]


def run(case, evidence_id: str, root=None, manifest: dict | None = None, chosen_by: str = "examiner") -> dict:
    root = Path(root or case.root)
    addon = {"id": ADDON_ID, "version": (manifest or {}).get("version", "unknown")}
    item = next((e for e in case.evidence.all() if e["id"] == evidence_id), None)
    if item is None:
        raise FileNotFoundError(f"evidence {evidence_id} is not registered in case {case.case_id}")
    path = Path(item["path"])
    sha256 = hash_file(path)["sha256"]
    if sha256 != item["sha256"]:
        case.custody.record("analysis_refused", {
            "evidence_id": evidence_id, "addon": addon, "reason": "fingerprint changed since registration",
            "sha256_registered": item["sha256"], "sha256_now": sha256})
        raise ValueError(f"evidence {evidence_id} has changed since it was registered. Analysis refused.")
    case.custody.record("analysis_started", {
        "evidence_id": evidence_id, "addon": addon, "sha256_verified": sha256,
        "mode": "static, read-only (a recording is read; nothing is captured, looked up or contacted)",
        "addon_chosen_by": chosen_by})
    problem, traffic = None, None
    try:
        t = traffic = flows.Traffic(path)
    except capture.NotReadable as exc:
        problem = str(exc)
        found = [{"title": "Network recording not analyzed", "severity": "info", "confidence": "high",
                  "tags": ["network", "not-analyzed"],
                  "detail": f"Reason: {problem}.\nThis add-on reads pcap and pcapng files. Nothing was guessed."}]
        skipped, lines = ["the content of this file"], [f"Not analyzed. Reason: {problem}."]
    else:
        found = [f for f in (_overview(t), _dns(t), _http(t), _tls(t), _logins(t), _incomplete(t)) if f]
        skipped = NOT_CHECKED
        lines = [found[0]["title"]] + [f"  {f['title']}" for f in found[1:]]
        lines.append("Names and connections are listed, not judged; passwords and cookies are never shown.")
    created = [case.findings.add(source=ADDON_ID, evidence_id=evidence_id, location=str(path), not_checked=skipped,
                                 **f).id for f in found]
    result = None
    if traffic:
        def rows(items):
            return [dict(r, time=flows.when(r["time"])) for r in items[:MAX_SAVED]]
        result = {"info": t.info, "problems": t.problems, "stopped": t.stopped, "packets": t.packets, "bytes": t.bytes,
                  "captured_bytes": t.captured, "first": flows.when(t.first), "last": flows.when(t.last),
                  "protocols": dict(t.protocols), "other_frames": dict(t.other), "bad_packets": dict(t.bad),
                  "cut_packets": t.cut, "fragments": t.fragments, "tcp_gaps": t.gaps, "flows_total": len(t.flows),
                  "dns_total": len(t.dns), "http_total": len(t.http), "tls_total": len(t.tls),
                  "saved_per_list": MAX_SAVED, "flows": _flow_rows(t), "dns": rows(t.dns), "http": rows(t.http),
                  "tls": rows(t.tls)}
    work = case.dir / "work"
    work.mkdir(exist_ok=True)
    run_no = len(list(work.glob(f"{evidence_id}-{ADDON_ID}-[0-9][0-9][0-9].json"))) + 1
    report_path = work / f"{evidence_id}-{ADDON_ID}-{run_no:03d}.json"
    raw = json.dumps({"tool": {"name": TOOL_NAME, "version": __version__}, "addon": addon, "packs": packs.snapshot(root),
                      "analyzed_at": utc_now(), "evidence": item, "problem": problem, "traffic": result,
                      "findings": created}, indent=1, ensure_ascii=False).encode("utf-8", "replace")
    report_path.write_bytes(raw)
    case.custody.record("analysis_finished", {
        "evidence_id": evidence_id, "addon": addon, "findings": created,
        "outputs": {report_path.name: {"sha256": hashlib.sha256(raw).hexdigest()}}})
    return {"report_path": str(report_path), "findings": created, "summary_text": "\n".join(lines),
            "attention": None if problem else "none found", "warnings": []}
