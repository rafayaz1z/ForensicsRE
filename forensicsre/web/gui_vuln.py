"""GUI step 4 (branch gui-04): Vulnerability Assessment. Every check is one run.py vuln command, started as a job.

Two locks before anything is contacted, on top of run.py's own checks (this computer and private addresses only):
  1. the scope lock: the examiner sets the addresses and networks of this case for this GUI session; a target or an
     SSH name whose address is outside it is refused before run.py is started;
  2. the authorization tick box on every form that connects to a target.
Results are shown as run.py made them: "possible, based on the version" for CVE ids (nothing is tried out on the
target), with the source (how) and confidence of every row."""
from __future__ import annotations

import re
from collections import OrderedDict

from .gui import Refused, attr, esc, in_scope, link, options, parse_scope, table
from .gui_case import check_input_file, evidence_ids
from .gui_pages import field, ok, register, ticked
from .gui_view import file_picker, load_json, render, work_files

PORTS = re.compile(r"(all|[0-9][0-9,\- ]{0,400})")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,120}")
ENV = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,60}")
VULN_WORK = r"vuln-[a-z]+-[0-9]{3}\.json"
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}")


def _scope(ctx):
    return (ctx.session.get("scopes") or {}).get(ctx.case.case_id)


def _need(ctx, fields, targets):
    """The authorization tick and the scope lock, for every target (address or network)."""
    scope = _scope(ctx)
    if not scope:
        raise Refused("Set the scope of this case first (the addresses and networks you may check). Nothing was contacted.")
    for t in targets:
        if not in_scope(scope, t):
            raise Refused(f"{t} is outside the scope of this case ({', '.join(map(str, scope))}). Nothing was contacted.")
    if not ticked(fields, "authorized"):
        raise Refused("Authorization first: tick the box to confirm that you may connect to these targets. Nothing was contacted.")


def _targets(fields, name="target", many=False) -> list:
    items = [t for t in re.split(r"[,\s]+", field(fields, name)) if t]
    if not items:
        raise Refused("Give a target address.")
    if not many and len(items) > 1:
        raise Refused("Give one address here.")
    if len(items) > 16:
        raise Refused("At most 16 targets.")
    for t in items:
        if not re.fullmatch(r"[0-9a-fA-F.:/]{2,49}", t):
            raise Refused(f"{t!r} is not an address or network.")
    return items


def _num(fields, name, low, high, flag, kind=float) -> list:
    text = field(fields, name).strip()
    if not text:
        return []
    try:
        v = kind(text)
    except ValueError:
        raise Refused(f"{name}: not a number.") from None
    if not low <= v <= high:
        raise Refused(f"{name} must be from {low} to {high}.")
    return [flag, text]


def _ports(fields, name, flag) -> list:
    text = field(fields, name).strip()
    if not text:
        return []
    if not PORTS.fullmatch(text):
        raise Refused(f"{name}: ports such as 22,80,8000-8010 (or all).")
    return [flag, text.replace(" ", "")]


def _ssh_name(ctx, fields, name="ssh") -> list:
    text = field(fields, name).strip()
    if not text:
        return []
    from ..engines.scan import remote
    try:
        there = remote.target(text)
    except ValueError as exc:
        raise Refused(f"{exc}. Nothing was contacted.")
    _need(ctx, fields, [there["address"]])
    return text


def _data(fields) -> list:
    out = []
    if field(fields, "data").strip():
        out += ["--data", check_input_file(field(fields, "data"), "CVE list file")]
    for line in field(fields, "lists").splitlines():
        if line.strip():
            out += ["--list", check_input_file(line, "OVAL file")]
    return out


def _job(ctx, label, argv):
    return ctx.gui.start_job(ctx, label, ["vuln", *argv], ctx.case.case_id)


# ------------------------------------------------------------------------------------------------------------ actions
def set_scope(ctx, fields):
    text = field(fields, "scope")
    scopes = ctx.session.setdefault("scopes", {})
    if ticked(fields, "clear"):
        scopes.pop(ctx.case.case_id, None)
    else:
        scopes[ctx.case.case_id] = parse_scope(text)
    return ("redirect", ctx.curl("vuln"))


def run_all(ctx, fields):
    targets = _targets(fields, many=True)
    _need(ctx, fields, targets)
    profile = field(fields, "profile", "normal")
    if profile not in ("quick", "normal", "full"):
        raise Refused("Choose a profile.")
    argv = ["run", "--case", ctx.case.case_id, *sum((["--target", t] for t in targets), []), "--profile", profile]
    ssh = _ssh_name(ctx, fields)
    if ssh:
        argv += ["--ssh", ssh] + (["--sudo"] if ticked(fields, "sudo") else [])
    name = field(fields, "name").strip()
    if name:
        if not NAME.fullmatch(name):
            raise Refused("The server name may use letters, numbers, . _ and -.")
        argv += ["--name", name]
    argv += _data(fields) + _num(fields, "rate", 0.2, 1000, "--rate") + _num(fields, "timeout", 0.2, 60, "--timeout")
    return _job(ctx, f"Vulnerability check ({profile}) of {', '.join(targets)}", argv + ["--authorized"])


def scan(ctx, fields):
    targets = _targets(fields, many=True)
    _need(ctx, fields, targets)
    argv = ["scan", "--case", ctx.case.case_id, *sum((["--target", t] for t in targets), [])]
    argv += _ports(fields, "ports", "--ports")
    if ticked(fields, "udp"):
        argv += ["--udp"] if not field(fields, "udp_ports").strip() else _ports(fields, "udp_ports", "--udp")
    if ticked(fields, "default_logins"):
        argv.append("--default-logins")
    name = field(fields, "name").strip()
    if name:
        if not NAME.fullmatch(name):
            raise Refused("The server name may use letters, numbers, . _ and -.")
        argv += ["--name", name]
    argv += _num(fields, "rate", 0.2, 1000, "--rate") + _num(fields, "timeout", 0.2, 60, "--timeout")
    return _job(ctx, f"Port scan and safe checks of {', '.join(targets)}", argv + ["--authorized"])


def services(ctx, fields):
    t = _targets(fields)
    _need(ctx, fields, t)
    argv = ["services", "--case", ctx.case.case_id, "--target", t[0]] + _ports(fields, "ports", "--ports")
    if ticked(fields, "udp"):
        argv += ["--udp"] if not field(fields, "udp_ports").strip() else _ports(fields, "udp_ports", "--udp")
    return _job(ctx, f"Service greetings of {t[0]}", argv + _num(fields, "timeout", 0.2, 60, "--timeout") + ["--authorized"])


def os_guess(ctx, fields):
    t = _targets(fields)
    _need(ctx, fields, t)
    argv = ["os", "--case", ctx.case.case_id, "--target", t[0]] + _ports(fields, "ports", "--ports")
    return _job(ctx, f"Operating system guess of {t[0]}", argv + _num(fields, "timeout", 0.2, 60, "--timeout") + ["--authorized"])


def ssh_lists(ctx, fields):
    t = _targets(fields)
    _need(ctx, fields, t)
    argv = ["ssh", "--case", ctx.case.case_id, "--target", t[0]] + _num(fields, "port", 1, 65535, "--port", int)
    return _job(ctx, f"SSH lists of {t[0]}", argv + ["--authorized"])


def web(ctx, fields):
    t = _targets(fields)
    _need(ctx, fields, t)
    argv = ["web", "--case", ctx.case.case_id, "--target", t[0]] + _num(fields, "port", 1, 65535, "--port", int)
    if ticked(fields, "tls"):
        argv.append("--tls")
    start = field(fields, "start").strip()
    if start:
        if not re.fullmatch(r"/[A-Za-z0-9/._~%-]{0,300}", start):
            raise Refused("The first path must begin with / and use plain characters.")
        argv.append(f"--start={start}")
    if ticked(fields, "probe"):
        argv.append("--probe")
    argv += (_num(fields, "rate", 0.2, 20, "--rate") + _num(fields, "pages", 1, 5000, "--pages", int)
             + _num(fields, "minutes", 0.1, 120, "--minutes") + _data(fields))
    return _job(ctx, f"Web walk of {t[0]}", argv + ["--authorized"])


def snmp(ctx, fields):
    t = _targets(fields)
    _need(ctx, fields, t)
    argv = ["snmp", "--case", ctx.case.case_id, "--target", t[0]] + _num(fields, "port", 1, 65535, "--port", int)
    community, user = field(fields, "community").strip(), field(fields, "user").strip()
    if community:
        if not NAME.fullmatch(community):
            raise Refused("The community name may use letters, numbers, . _ and -.")
        argv.append(f"--community={community}")
    if user:
        if not NAME.fullmatch(user):
            raise Refused("The user name may use letters, numbers, . _ and -.")
        argv.append(f"--user={user}")
    for name, flag in (("password_env", "--password-env"), ("privacy_env", "--privacy-env")):
        v = field(fields, name).strip()
        if v:
            if not ENV.fullmatch(v):
                raise Refused("Give the NAME of an environment variable (the password itself is never typed here).")
            argv += [flag, v]
    auth, privacy = field(fields, "auth"), field(fields, "privacy")
    if auth:
        if auth not in ("MD5", "SHA", "SHA-256", "SHA-512"):
            raise Refused("Choose an authentication method.")
        argv += ["--auth", auth]
    if privacy:
        if privacy not in ("DES", "AES", "AES-192", "AES-256"):
            raise Refused("Choose an encryption method.")
        argv += ["--privacy", privacy]
    return _job(ctx, f"SNMP system page of {t[0]}", argv + ["--authorized"])


def login(ctx, fields):
    ssh = _ssh_name(ctx, fields)
    if not ssh:
        raise Refused("Give the SSH name (user@address or a name from the SSH settings).")
    argv = ["login", "--case", ctx.case.case_id, "--ssh", ssh] + (["--sudo"] if ticked(fields, "sudo") else []) + _data(fields)
    return _job(ctx, f"Check from the inside over SSH: {ssh}", argv + ["--authorized"])


def _system(fields) -> list:
    from pathlib import Path
    text = field(fields, "system").strip().strip('"')
    if not text:
        return []
    p = Path(text)
    if not p.is_absolute() or not p.is_dir() or len(text) > 1024:
        raise Refused("The system folder must be the full path of a folder (a mounted copy, or / on Linux).")
    return ["--system", text]


def packages(ctx, fields):
    argv = ["packages", "--case", ctx.case.case_id] + _system(fields) + _data(fields)
    return _job(ctx, "Installed packages against the offline lists", argv)


def settings(ctx, fields):
    argv = ["settings", "--case", ctx.case.case_id] + _system(fields)
    if field(fields, "sshd_t").strip():
        argv += ["--sshd-t", check_input_file(field(fields, "sshd_t"), "sshd -T output")]
    return _job(ctx, "Settings (CIS) of a Linux system", argv)


def import_report(ctx, fields):
    eid = field(fields, "evidence")
    if eid not in evidence_ids(ctx.case):
        raise Refused("Choose evidence of this case (add the report on the Evidence page first).")
    return _job(ctx, f"Import the scanner report {eid}", ["import", "--case", ctx.case.case_id, "--evidence", eid])


def compare(ctx, fields):
    eid = field(fields, "evidence")
    if eid not in evidence_ids(ctx.case):
        raise Refused("Choose the other scanner's report.")
    ours = [o for o in fields.get("ours", []) if o]
    if not ours:
        raise Refused("Choose at least one of our own work files.")
    allowed = set(work_files(ctx.case, VULN_WORK))
    if any(o not in allowed for o in ours):
        raise Refused("Choose work files of this case.")
    argv = ["compare", "--case", ctx.case.case_id, "--evidence", eid] + sum((["--ours", o] for o in ours), [])
    host = field(fields, "host").strip()
    if host:
        if not NAME.fullmatch(host.replace(":", ".")):
            raise Refused("The host is an address or a name.")
        argv += ["--host", host]
    return _job(ctx, f"Compare our results with {eid}", argv)


def match_argv(ctx, fields) -> tuple:
    """(job label, run.py vuln arguments without "vuln") from a CVE match form, checked (both GUIs)."""
    argv = ["match", "--case", ctx.case.case_id, "--data", check_input_file(field(fields, "data"), "CVE list file")]
    eid = field(fields, "evidence")
    if eid:
        if eid not in evidence_ids(ctx.case):
            raise Refused("Choose evidence of this case.")
        argv += ["--evidence", eid]
    if ticked(fields, "services"):
        argv.append("--services")
    for c in field(fields, "cpe").split():
        if not re.fullmatch(r"cpe:[A-Za-z0-9:._/*~%+-]{3,200}", c):
            raise Refused(f"{c!r} is not a CPE name.")
        argv += ["--cpe", c]
    if len(argv) == 5:
        raise Refused("Say what to compare: an Nmap XML file, the last service check or a CPE name.")
    return "Versions against the offline CVE list", argv


def match(ctx, fields):
    return _job(ctx, *match_argv(ctx, fields))


# -------------------------------------------------------------------------------------------------------------- page
AUTH = ('<p><label><input type="checkbox" name="authorized" value="on"> I am authorized to connect to these targets '
        '(my own lab or written permission)</label></p>')


def vuln_page(ctx):
    from ..report import scanpart
    scope = _scope(ctx)
    found, _ = ctx.case.findings.read()
    body = ["<h2>Scope lock</h2>"]
    if scope:
        body.append(f"<p>Scope of this case in this session: <strong>{esc(', '.join(map(str, scope)))}</strong>. "
                    "Targets outside it are refused before anything starts.</p>")
    else:
        body.append('<p class="bad">No scope set: every network check is refused until you set one.</p>')
    body.append(ctx.post(ctx.curl("do/vuln_scope"),
                         f'<label>Addresses and networks (for example 192.168.20.128 or 192.168.20.0/24): '
                         f'<input type="text" name="scope" maxlength="800" value="{attr(", ".join(map(str, scope or [])))}"></label>'
                         '<label><input type="checkbox" name="clear" value="on"> clear</label>', "Set the scope"))
    prof = options([("quick", "quick: 22 ports"), ("normal", "normal: the usual ports"), ("full", "full: all 65,535 ports")], "normal")
    body += ["<h2>Results</h2>"]
    runs = scanpart.runs(found)
    if not runs:
        body.append("<p>No results of run.py vuln run or vuln scan yet (imported reports and single checks are in "
                    "the findings and in the work files below).</p>")
    for top, rows in runs:
        body += [f"<h3>{esc(top.id)}: {esc(top.title)}</h3>", f"<p>Made {esc(top.event_time or top.created)}; scope {esc(top.location or '-')}</p>"]
        by_host = OrderedDict()
        for r in rows:
            hosts = sorted({p.split(":")[0] for p in re.split(r",\s*", r["place"] or "-")}) or ["-"]
            for h in hosts:
                by_host.setdefault(h, []).append(r)
        for h, rs in by_host.items():
            body.append(f"<h4>Host {esc(h)}</h4>")
            body.append(table(["Finding", "Severity", "Confidence", "How it was found", "Title", "Service"],
                              [[link(ctx.curl(f"findings/{r['id']}"), r["id"]), esc(r["severity"]), esc(r["confidence"]),
                                esc(r["how"]), esc(r["title"]), esc(r["place"] or "-")] for r in rs], raw_cols=(0, 1, 2, 3, 4, 5)))
        body += ["<p>Not checked in this run:</p><ul>"] + [f"<li>{esc(n)}</li>" for n in top.not_checked] + ["</ul>"]
    cves = OrderedDict()
    for f in found:
        for c in CVE.findall(f"{f.title} {f.detail}"):
            cves.setdefault(c, []).append(f.id)
    if cves:
        body += ["<h3>By CVE id (possible, based on the version: nothing was tried out on the target)</h3>",
                 f"<details><summary>{len(cves)} CVE ids named by {len({i for ids in cves.values() for i in ids})} "
                 "findings (open the list)</summary>",
                 table(["CVE id", "Findings that name it"],
                       [[esc(c), ", ".join(link(ctx.curl(f"findings/{i}"), i) for i in sorted(set(ids)))]
                        for c, ids in sorted(cves.items())], raw_cols=(0, 1)), "</details>"]
    names = work_files(ctx.case, VULN_WORK)
    if names:
        chosen = ctx.q("w") if ctx.q("w") in names else names[-1]
        body += ["<h3>Work files of the checks (OS guess, UDP, SSH, TLS, web, SNMP, CIS, packages, imports, comparisons)</h3>",
                 file_picker(ctx, "vuln", names, chosen),
                 f"<details open><summary>{esc(chosen)}</summary>{render(load_json(ctx.case, chosen))}</details>"]
    ev_opts = options([("", "none")] + [(e, e) for e in evidence_ids(ctx.case)], "")
    body += ["<h2>Run a check</h2>",
             "<p>Every form needs the scope and the authorization tick. run.py's own limits stay on: only this "
             "computer and private addresses are contacted; checks are safe (no attack, no change on the target).</p>",
             "<h3>The whole check (vuln run): ports, services, TLS, safe checks, versions</h3>",
             ctx.post(ctx.curl("do/vuln_run"),
                      '<p><label>Targets: <input type="text" name="target" required maxlength="800"></label>'
                      f'<label>Profile: <select name="profile">{prof}</select></label></p>'
                      '<p><label>Also from the inside over SSH (name): <input type="text" name="ssh" maxlength="120"></label>'
                      '<label><input type="checkbox" name="sudo" value="on"> with sudo</label>'
                      '<label>Server name for certificates: <input type="text" name="name" maxlength="120"></label></p>'
                      '<p><label>Offline CVE list (vuln data file, optional): <input type="text" name="data" size="50" maxlength="1024"></label></p>'
                      '<p><label>Rate (connections/s): <input type="number" name="rate" step="any"></label>'
                      '<label>Timeout (s): <input type="number" name="timeout" step="any"></label></p>' + AUTH,
                      "Run the check (run.py vuln run)", cls="block"),
             "<details><summary>Single checks: scan, services and UDP, OS guess, SSH lists, web, SNMP, login</summary>",
             "<h3>Port scan and safe checks (vuln scan)</h3>",
             ctx.post(ctx.curl("do/vuln_scan"),
                      '<p><label>Targets: <input type="text" name="target" required></label>'
                      '<label>Ports (or all): <input type="text" name="ports"></label>'
                      '<label><input type="checkbox" name="udp" value="on"> UDP too</label>'
                      '<label>UDP ports: <input type="text" name="udp_ports"></label>'
                      '<label><input type="checkbox" name="default_logins" value="on"> try the manuals\' default logins '
                      '(only services you set up yourself)</label></p>' + AUTH, "Scan (run.py vuln scan)", cls="block"),
             "<h3>Service greetings (vuln services)</h3>",
             ctx.post(ctx.curl("do/vuln_services"),
                      '<p><label>Target: <input type="text" name="target" required></label>'
                      '<label>Ports: <input type="text" name="ports"></label>'
                      '<label><input type="checkbox" name="udp" value="on"> UDP (the 31 ports with their own question)</label></p>'
                      + AUTH, "Read greetings (run.py vuln services)", cls="block"),
             "<h3>Operating system guess (vuln os): candidates with points, never a certain answer</h3>",
             ctx.post(ctx.curl("do/vuln_os"), '<p><label>Target: <input type="text" name="target" required></label></p>' + AUTH,
                      "Guess (run.py vuln os)", cls="block"),
             "<h3>SSH lists (vuln ssh): ciphers, MACs, key exchanges, host keys (no login)</h3>",
             ctx.post(ctx.curl("do/vuln_ssh"), '<p><label>Target: <input type="text" name="target" required></label>'
                      '<label>Port: <input type="number" name="port" value="22"></label></p>' + AUTH,
                      "Read the lists (run.py vuln ssh)", cls="block"),
             "<h3>Web walk (vuln web): GET only; signs, not confirmed</h3>",
             ctx.post(ctx.curl("do/vuln_web"), '<p><label>Target: <input type="text" name="target" required></label>'
                      '<label>Port: <input type="number" name="port" value="80"></label>'
                      '<label><input type="checkbox" name="tls" value="on"> HTTPS</label>'
                      '<label>First path: <input type="text" name="start" value="/"></label>'
                      '<label><input type="checkbox" name="probe" value="on"> harmless markers (--probe)</label>'
                      '<label>Pages: <input type="number" name="pages" value="200"></label>'
                      '<label>Minutes: <input type="number" name="minutes" value="15" step="any"></label></p>' + AUTH,
                      "Walk (run.py vuln web)", cls="block"),
             "<h3>SNMP system page (vuln snmp)</h3>",
             ctx.post(ctx.curl("do/vuln_snmp"), '<p><label>Target: <input type="text" name="target" required></label>'
                      '<label>Community (v1, v2c): <input type="text" name="community"></label>'
                      '<label>User (v3): <input type="text" name="user"></label>'
                      f'<label>Authentication: <select name="auth">{options([("", "default (SHA)"), ("MD5", "MD5"), ("SHA", "SHA"), ("SHA-256", "SHA-256"), ("SHA-512", "SHA-512")], "")}</select></label>'
                      f'<label>Encryption: <select name="privacy">{options([("", "none"), ("DES", "DES"), ("AES", "AES"), ("AES-192", "AES-192"), ("AES-256", "AES-256")], "")}</select></label></p>'
                      '<p><label>NAME of the environment variable with the password: <input type="text" name="password_env"></label>'
                      '<label>NAME of the variable with the encryption password: <input type="text" name="privacy_env"></label> '
                      '(passwords are never typed here or written to the case)</p>' + AUTH, "Read (run.py vuln snmp)", cls="block"),
             "<h3>From the inside over SSH (vuln login): packages, settings, kernel; read only</h3>",
             "<p>This starts the SSH program of this computer (the one documented exception to \"own code only\"); the "
             "finding and the custody log say so.</p>",
             ctx.post(ctx.curl("do/vuln_login"), '<p><label>SSH name: <input type="text" name="ssh" required></label>'
                      '<label><input type="checkbox" name="sudo" value="on"> with sudo</label></p>' + AUTH,
                      "Log in and read (run.py vuln login)", cls="block"),
             "</details>",
             "<details><summary>Offline checks: packages, settings (CIS), versions against the CVE list, imports, compare</summary>",
             "<h3>Installed packages (vuln packages)</h3>",
             ctx.post(ctx.curl("do/vuln_packages"),
                      '<p><label>System folder (a mounted copy; / on Linux): <input type="text" name="system"></label></p>'
                      '<p><label>Ubuntu OVAL files, one full path on each line: <textarea name="lists" rows="2"></textarea></label></p>'
                      '<p><label>Offline CVE list (optional): <input type="text" name="data" size="50"></label></p>',
                      "Compare packages (run.py vuln packages)", cls="block"),
             "<h3>Settings (vuln settings): SSH, file rights, accounts, CIS Level 1 items</h3>",
             ctx.post(ctx.curl("do/vuln_settings"),
                      '<p><label>System folder: <input type="text" name="system"></label>'
                      '<label>Saved sshd -T output (optional): <input type="text" name="sshd_t" size="40"></label></p>',
                      "Read settings (run.py vuln settings)", cls="block"),
             "<h3>Versions against the offline CVE list (vuln match)</h3>",
             ctx.post(ctx.curl("do/vuln_match"),
                      '<p><label>CVE list file (made by run.py vuln data): <input type="text" name="data" size="50" required></label></p>'
                      f'<p><label>Nmap XML (evidence): <select name="evidence">{ev_opts}</select></label>'
                      '<label><input type="checkbox" name="services" value="on"> the last service check</label>'
                      '<label>CPE names (spaces between): <input type="text" name="cpe"></label></p>',
                      "Match (run.py vuln match)", cls="block"),
             "<h3>Import another scanner's report (vuln import): .nessus or OpenVAS/Greenbone XML</h3>",
             ctx.post(ctx.curl("do/vuln_import"), f'<label>Report (evidence): <select name="evidence">{ev_opts}</select></label>',
                      "Import (run.py vuln import)"),
             "<h3>Compare with another scanner (vuln compare), by CVE id</h3>",
             ctx.post(ctx.curl("do/vuln_compare"),
                      f'<p><label>Their report (evidence): <select name="evidence">{ev_opts}</select></label>'
                      f'<label>Our work files: <select name="ours" multiple size="4">{options([(n, n) for n in names], "")}</select></label>'
                      '<label>Host in their report: <input type="text" name="host"></label></p>',
                      "Compare (run.py vuln compare)", cls="block"),
             "</details>", "<h2>Checks of the installed check packs</h2>", _checks(ctx)]
    return ok(ctx, "Vulnerability Assessment", body, current="vuln",
              limits="CVE ids are possible matches based on the version a service or package names; nothing is tried "
                     "out on the target, and a version can be patched without changing its number. \"No result\" "
                     "never means that there is no weakness. Every row shows how it was found and its confidence; "
                     "every run lists what it did not check. Only addresses inside the scope lock are contacted.")


def _checks(ctx) -> str:
    from ..engines.scan import checks
    rows, problems = checks.load(ctx.gui.root)
    out = f"<details><summary>{len(rows)} checks (run.py vuln checks)</summary>" + table(
        ["Id", "Kind", "Severity", "Title", "Reference"],
        [[c["id"], c["type"], c["severity"], c["title"],
          ", ".join(c.get("cve", []) + ["CIS " + x for x in c.get("cis", [])]) or c["source"]] for c in rows]) + "</details>"
    if problems:
        out += "".join(f'<p class="bad">{esc(p)}</p>' for p in problems)
    return out


register(pages={"vuln": vuln_page},
         actions={"vuln_scope": set_scope, "vuln_run": run_all, "vuln_scan": scan, "vuln_services": services,
                  "vuln_os": os_guess, "vuln_ssh": ssh_lists, "vuln_web": web, "vuln_snmp": snmp, "vuln_login": login,
                  "vuln_packages": packages, "vuln_settings": settings, "vuln_import": import_report,
                  "vuln_compare": compare, "vuln_match": match},
         built={"vuln": "Vulnerability Assessment"})
