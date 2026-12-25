"""GUI v2 step 5: the Vulnerability workspace.

Scope lock (the addresses and networks this GUI session may check for this case; the same lock as the classic GUI),
authorization tick, targets, profile; Start runs `run.py vuln run ... --authorized` as a job, whose printed lines are
shown while it runs. The results are shown as host -> service -> CVE, read from the work files of run.py vuln run
(services and safe checks) and of imported Nmap XML files (add-on vulnerability_check, the vulners script's list).

Honesty: versions are matched, nothing is attacked; a CVE id next to a version is "possible", not "vulnerable"
(distributions back-port fixes without changing the version). Only the targets inside the scope are contacted, and
run.py's own checks (private addresses only) run as well.
"""
from __future__ import annotations

import html as _html
import re

from ...core.codes import code_text
from ..gui import Refused, attr, esc, parse_scope
from ..gui_case import check_input_file
from ..gui_view import work_files
from ..gui_vuln import NAME, _need, _num, _targets
from . import batch as batches
from . import route
from . import workbench as wb
from .layout import as_json, empty, icon, page, sev_badge
from .source import batch_card
from .start import field, open_case

CASE = r"c/([A-Za-z0-9][A-Za-z0-9_-]{1,63})"
SCAN_RX = r"vuln-scan-[0-9]{3}\.json"
IMPORT_RX = r"E[0-9]{3,6}-vulnerability_check-[0-9]{3}\.json"
PROFILES = [("quick", "Quick", "22 well-known TCP ports"), ("normal", "Normal", "the usual ports (default)"),
            ("full", "Full", "all 65,535 TCP ports (slow)")]
MEANING = ("CVE ids are listed by version match (from the offline list or the vulners script of an imported Nmap file), "
           "not tested on the target: a listed id is \"possible\", not \"vulnerable\"; distributions such as Ubuntu "
           "back-port fixes without changing the version. Safe checks ask the service; nothing is attacked.")


def _float(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return -1.0


def model(case) -> list:
    """Hosts -> services -> CVE ids, exploits and checks, from the work files (read only)."""
    hosts = {}

    def host(addr):
        return hosts.setdefault(addr, {"address": addr, "names": [], "sources": [], "services": {}})

    def svc(h, port, proto):
        return h["services"].setdefault((port, proto), {"port": port, "proto": proto, "service": "", "product": "",
                                                        "version": "", "extra": "", "sources": [], "cves": {},
                                                        "exploits": [], "checks": []})
    for name in work_files(case, SCAN_RX):
        try:
            d = wb.cached_json(case, name)
        except Refused:
            continue
        for s in d.get("services") or []:
            if not isinstance(s, dict) or not isinstance(s.get("port"), int):
                continue
            h = host(str(s.get("address")))
            v = svc(h, s["port"], str(s.get("protocol") or "tcp"))
            for k_from, k_to in (("service", "service"), ("product", "product"), ("version", "version"), ("extra", "extra")):
                if s.get(k_from) and not v[k_to]:
                    v[k_to] = str(s[k_from])
            if name not in v["sources"]:
                v["sources"].append(name)
            if name not in h["sources"]:
                h["sources"].append(name)
        for c in d.get("checks") or []:
            if not isinstance(c, dict):
                continue
            m = re.fullmatch(r"(.+):([0-9]{1,5})/([a-z]+)", str(c.get("place") or ""))
            if not m:
                continue
            h = host(m.group(1))
            v = svc(h, int(m.group(2)), m.group(3))
            v["checks"].append({k: c.get(k) for k in ("id", "title", "severity", "confidence", "how", "fix", "not_checked",
                                                      "state", "cve")} | {"from": name})
            if c.get("state") != "seen":        # "not seen" and "not checked" give no CVE id (a check that was not
                continue                         # done says nothing either way)
            for cid in c.get("cve") or []:
                v["cves"].setdefault(cid, {"id": cid, "score": None, "source": f"check {c.get('id')}", "from": name})
    for name in work_files(case, IMPORT_RX):
        try:
            d = wb.cached_json(case, name)
        except Refused:
            continue
        for hh in ((d.get("scan") or {}).get("hosts") or []):
            if not isinstance(hh, dict):
                continue
            h = host(str(hh.get("address")))
            h["names"] = sorted(set(h["names"]) | {str(n) for n in hh.get("names") or [] if isinstance(n, str)})
            if name not in h["sources"]:
                h["sources"].append(name)
            for p in hh.get("ports") or []:
                if not isinstance(p, dict) or p.get("state") != "open" or not isinstance(p.get("number"), int):
                    continue
                v = svc(h, p["number"], str(p.get("protocol") or "tcp"))
                for k in ("service", "product", "version", "extra"):
                    if p.get(k) and not v[k]:
                        v[k] = str(p[k])
                if name not in v["sources"]:
                    v["sources"].append(name)
                for c in p.get("cves") or []:
                    if isinstance(c, dict) and c.get("id"):
                        v["cves"].setdefault(c["id"], {"id": c["id"], "score": c.get("score"),
                                                       "source": f"vulners ({c.get('source')})", "from": name})
                v["exploits"] += [{"id": e.get("id"), "score": e.get("score"), "source": e.get("source"), "from": name}
                                  for e in p.get("exploits") or [] if isinstance(e, dict)]
    out = []
    for addr in sorted(hosts):
        h = hosts[addr]
        services = []
        for key in sorted(h["services"]):
            v = h["services"][key]
            v["cves"] = sorted(v["cves"].values(), key=lambda c: (-_float(c["score"]), c["id"]))
            services.append(v)
        out.append({**h, "services": services})
    return out


@route("GET", CASE + r"/api/vuln/tree")
def api_tree(ctx, m):
    if open_case(ctx, m.group(1)) is None:
        return None
    return as_json({"hosts": model(ctx.case), "meaning": MEANING})


# ------------------------------------------------------------------------------------------------- the workspace
def _scope(ctx):
    return (ctx.session.get("scopes") or {}).get(ctx.case.case_id)


@route("GET", CASE + r"/vuln")
def workspace(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    base = ctx.url(f"v2/c/{case.case_id}/")
    scope = _scope(ctx)
    scope_html = (f'<p>{icon("lock")} Locked to <strong class="mono">{esc(", ".join(map(str, scope)))}</strong>. '
                  'Only these addresses can be checked in this GUI session.</p>' if scope else
                  f'<p class="notice warn">{icon("lock")} No scope set: nothing can be checked until you set it.</p>')
    radios = "".join(f'<label class="check"><input type="radio" name="profile" value="{v}"{" checked" if v == "normal" else ""}>'
                     f'<span><strong>{lbl}</strong> <span class="hint">{_html.escape(h)}</span></span></label>'
                     for v, lbl, h in PROFILES)
    body = [f'<h1>{icon("bug", size=22)} Vulnerability workspace</h1>',
            '<p class="notice warn">Versions are matched and safe checks ask the services; nothing is attacked. '
            'A CVE id next to a version is "possible", not "vulnerable". Check only computers you are allowed to check.</p>',
            '<div class="cards">',
            f'<div class="card"><h2 style="margin-top:0">{icon("lock")} Scope lock</h2>{scope_html}'
            f'<form method="post" action="{base}vuln/scope">{ctx.csrf_field()}'
            '<label class="f" for="scope">Addresses and networks (comma or space separated, at most 16)</label>'
            f'<input type="text" id="scope" name="scope" maxlength="400" value="{attr(", ".join(map(str, scope or [])))}" '
            'placeholder="For example 192.168.56.0/24">'
            '<div class="row" style="margin-top:8px"><button class="btn" type="submit">Set the scope</button>'
            '<label class="toggle"><input type="checkbox" name="clear" value="on"> clear it</label></div></form></div>',
            f'<div class="card"><h2 style="margin-top:0">{icon("target")} Run a check</h2>'
            f'<form method="post" action="{base}vuln/run" id="vuln-form">{ctx.csrf_field()}'
            '<label class="f" for="targets">Targets (addresses or private networks inside the scope)</label>'
            '<input type="text" id="targets" name="targets" required maxlength="400" placeholder="192.168.56.101">',
            f'<div style="margin-top:8px">{radios}</div>',
            '<details><summary>More options</summary>'
            '<label class="f" for="vname">Server name that clients use (optional)</label>'
            '<input type="text" id="vname" name="name" maxlength="120">'
            '<label class="f" for="vdata">Offline CVE list made by run.py vuln data (optional, full path)</label>'
            '<input type="text" id="vdata" name="data" maxlength="1024">'
            '<div class="row"><label>Timeout s <input type="number" name="timeout" min="0.2" max="60" step="0.1"></label>'
            '<label>Connections per second <input type="number" name="rate" min="0.2" max="1000" step="0.1"></label></div>'
            '</details>',
            '<label class="check"><input type="checkbox" name="authorized" value="on" required><span>I am authorized to '
            'connect to these targets (the owner allowed it in writing). Written to the custody log.</span></label>',
            f'<button class="btn primary" type="submit">{icon("play")} Start (run.py vuln run)</button></form></div>',
            "</div>"]
    bid = ctx.q("batch")
    b = batches.get(ctx.gui, bid) if re.fullmatch(r"B[0-9]{4,6}", bid or "") else None
    if b is not None:
        jid = b.jobs[0] if b.jobs else ""
        body += ['<h2>Live progress</h2>', batch_card(ctx, b),
                 f'<pre class="card mono" id="live-output" data-job="{attr(jid)}" style="max-height:18em;overflow:auto">'
                 f'{esc(ctx.gui.jobs.get(jid).output()[-6000:] if jid and ctx.gui.jobs.get(jid) else "", single_line=False)}</pre>']
    hosts = model(case)
    body.append(f'<h2>Results: host {icon("chevron", size=14)} service {icon("chevron", size=14)} CVE</h2>')
    if not hosts:
        body.append('<div class="card">' + empty("bug", "No results yet",
                                                 "Run a check above, or add a scanner file (Nmap XML with the vulners script, "
                                                 ".nessus, OpenVAS) as a data source and choose the Vulnerability Check "
                                                 "analysis. \"No results\" never means \"no vulnerabilities\".",
                                                 f'<a class="btn" href="{base}add">{icon("plus")} Add Data Source</a>') + "</div>")
    for h in hosts:
        n_cve = sum(len(s["cves"]) for s in h["services"])
        body.append(f'<details class="card" open style="margin:10px 0"><summary><strong class="mono">{esc(h["address"])}</strong>'
                    f'{(" (" + esc(", ".join(h["names"])) + ")") if h["names"] else ""} · {len(h["services"])} service'
                    f'{"s" if len(h["services"]) != 1 else ""} · {n_cve} CVE id{"s" if n_cve != 1 else ""} (possible)</summary>')
        for s in h["services"]:
            what = " ".join(x for x in (s["product"], s["version"]) if x) or s["service"] or "unknown service"
            body.append(f'<details style="margin:6px 0 6px 16px" open><summary>'
                        f'<span class="mono">{s["port"]}/{esc(s["proto"])}</span> {esc(s["service"])} · <strong>{esc(what)}</strong>'
                        f' <span class="muted">({esc(", ".join(s["sources"]))})</span></summary>')
            if s["cves"]:
                rows = "".join(f'<tr><td class="mono">{esc(c["id"])}</td><td>{esc(c["score"] or "-")}</td>'
                               f'<td>possible</td><td>{esc(c["source"])}</td></tr>' for c in s["cves"][:300])
                body.append('<table class="grid" style="margin:6px 0"><thead><tr><th>CVE</th><th>Score</th><th>State</th>'
                            f'<th>Source</th></tr></thead><tbody>{rows}</tbody></table>')
            if s["exploits"]:
                body.append(f'<p class="muted">{len(s["exploits"])} exploit ids listed by the vulners script '
                            '(listed, not tried).</p>')
            for c in s["checks"]:
                if c.get("state") == "seen":
                    body.append(f'<p>{sev_badge(c.get("severity"))} {esc(c.get("title"))} <span class="muted">'
                                f'({esc(c.get("how"))}; confidence {esc(c.get("confidence"))}; not checked: '
                                f'{esc(c.get("not_checked") or "-")})</span></p>')
            other = [c for c in s["checks"] if c.get("state") != "seen"]
            if other:
                n_ns = sum(1 for c in other if c.get("state") == "not seen")
                body.append(f'<p class="muted">{n_ns} check{"s" if n_ns != 1 else ""} did not see the sign; '
                            f'{len(other) - n_ns} could not be done (facts missing): neither says the service is safe.</p>')
            body.append("</details>")
        body.append("</details>")
    body.append(f'<p class="limits">{_html.escape(MEANING)} Packages, settings and kernel (vuln run with --ssh) and other '
                'scanners\' reports are in the findings and in the classic GUI\'s Vulnerability page.</p>')
    return page(ctx, "Vulnerability workspace", body, case=case)


@route("POST", CASE + r"/vuln/scope")
def set_scope(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    scopes = ctx.session.setdefault("scopes", {})
    if field(ctx, "clear") == "on":
        scopes.pop(case.case_id, None)
    else:
        scopes[case.case_id] = parse_scope(field(ctx, "scope"))
    return ("redirect", ctx.url(f"v2/c/{case.case_id}/vuln"))


@route("POST", CASE + r"/vuln/run")
def run(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    fields = dict(ctx.fields or {})
    fields["target"] = fields.get("targets") or [""]
    targets = _targets(fields, many=True)
    _need(ctx, fields, targets)
    profile = field(ctx, "profile", "normal")
    if profile not in dict((p, 1) for p, _, _ in PROFILES):
        raise Refused("Choose a profile: quick, normal or full. Nothing was contacted.")
    argv = ["vuln", "run", "--case", case.case_id, *sum((["--target", t] for t in targets), []), "--profile", profile]
    name = field(ctx, "name").strip()
    if name:
        if not NAME.fullmatch(name):
            raise Refused("The server name may use letters, numbers, . _ and -.")
        argv += ["--name", name]
    if field(ctx, "data").strip():
        argv += ["--data", check_input_file(field(ctx, "data"), "CVE list file")]
    argv += _num(fields, "rate", 0.2, 1000, "--rate") + _num(fields, "timeout", 0.2, 60, "--timeout") + ["--authorized"]
    b = batches.start(ctx.gui, f"Vulnerability check ({profile}) of {', '.join(targets)}", case.case_id,
                      [(f"vuln run {profile}", argv)])
    if field(ctx, "fmt") == "json":
        return as_json({"batch": b.id})
    return ("redirect", ctx.url(f"v2/c/{case.case_id}/vuln?batch={b.id}"))


# ------------------------------------------------------------------------------------- in the workbench's panes
def flat(case) -> list:
    rows = []
    for h in model(case):
        for s in h["services"]:
            what = " ".join(x for x in (s["product"], s["version"]) if x) or s["service"]
            base = {"host": h["address"], "port": f'{s["port"]}/{s["proto"]}', "service": what}
            for c in s["cves"]:
                rows.append({**base, "cve": c["id"], "score": c["score"] or "", "state": "possible", "source": c["source"],
                             "_kind": "cve", "_data": c})
            for c in s["checks"]:
                if c.get("state") != "seen":
                    continue
                rows.append({**base, "cve": ", ".join(c.get("cve") or []), "score": c.get("severity") or "",
                             "state": c.get("title") or "", "source": f"check {c.get('id')}", "_kind": "check", "_data": c})
            if not s["cves"] and not any(c.get("state") == "seen" for c in s["checks"]):
                rows.append({**base, "cve": "", "score": "", "state": "open port, no CVE id listed", "source": ", ".join(s["sources"]),
                             "_kind": "service", "_data": s})
    for i, r in enumerate(rows):
        r["_row"] = f"vs:{i}"
    return rows


def top(ctx, nodes):
    for n in nodes:
        if n["id"] == "cat:vulns":
            n["count"] = len(flat(ctx.case))


def view(ctx, node, q):
    if node != "cat:vulns":
        return None
    rows = [{k: v for k, v in r.items() if k not in ("_kind", "_data")} for r in flat(ctx.case)]
    cols = [wb.col("host", "Host"), wb.col("port", "Port"), wb.col("service", "Service"), wb.col("cve", "CVE"),
            wb.col("score", "Score or severity"), wb.col("state", "State or check"), wb.col("source", "Source")]
    return ("Vulnerabilities (host, service, CVE)", cols, rows,
            "No results yet: open the Vulnerability workspace (top of this page: Vulnerabilities) or import a scanner file. "
            "\"No results\" never means \"no vulnerabilities\".")


def row(ctx, r):
    m = re.fullmatch(r"vs:([0-9]{1,7})", r)
    if not m:
        return None
    rows = flat(ctx.case)
    i = int(m.group(1))
    if i >= len(rows):
        raise wb.NotFound()
    x = rows[i]
    meta = [["Host", x["host"]], ["Port", x["port"]], ["Service", x["service"]], ["CVE", x["cve"] or "-"],
            ["Score or severity", x["score"] or "-"], ["State", x["state"]], ["Source", x["source"]]]
    d = x["_data"]
    if x["_kind"] == "check":
        meta += [["How", d.get("how")], ["Confidence", d.get("confidence")], ["Fix", d.get("fix")],
                 ["Not checked", d.get("not_checked")], ["Work file", d.get("from")]]
    elif x["_kind"] == "cve":
        meta += [["Work file", d.get("from")], ["Meaning", MEANING]]
    return {"kind": "vuln", "title": code_text(f"{x['host']} {x['port']} {x['cve'] or x['state']}"), "content": None,
            "meta": meta, "evidence": None, "match": [x["cve"]] if x["cve"] else [x["host"]]}


wb.EXT_TOP.append(top)
wb.EXT_VIEW.append(view)
wb.EXT_ROW.append(row)
