"""The GUI: `run.py serve --gui [--port N]`, a local web page for every built feature (branch gui-01 and later).

Analogy: the same locked reading room as `run.py serve` (web/server.py), now with a clerk's desk. You fill in a form,
the clerk types exactly the run.py command you would type (web/gui_jobs.py), and you watch the result. The room has
no other powers: every button calls cli.run_args(), the same parser and command function as run.py.

Security (kept from web/server.py, decisions of sessions 2026-12-12c and d):
  * binds ONLY to 127.0.0.1; a random 256-bit key is the first path part, compared with hmac.compare_digest; a wrong
    key, an unknown route and a path that does not fit a fixed pattern all give the same 404; nothing in the path is
    decoded, so "..", %2e%2e, backslashes and encoded slashes never match;
  * the Host header must be 127.0.0.1:PORT or localhost:PORT (421); every POST needs the same Origin (or Referer)
    (403), a session cookie (HttpOnly, SameSite=Strict) and the session's CSRF token in the form (403);
  * no scripts at all: Content-Security-Policy default-src 'none' (progress pages reload with a meta refresh);
  * every text from a case is coded (core/codes.py) and HTML-escaped; request log lines show the method, the route
    name and the status only;
  * paths: an evidence path must be a regular file (no link, no device, no folder); inside the cases folder only the
    files of this case's work folder may be added; downloads are only by name from this case's work, exports and
    reports folders (fixed patterns, no links, resolved inside the folder);
  * network checks need the authorization tick box AND a target inside the scope of this session (the scope lock);
    run.py's own checks (private addresses only) run as well.
"""
from __future__ import annotations

import hashlib
import hmac
import html as _html
import ipaddress
import json
import re
import secrets
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote

from .. import TOOL_NAME, __version__
from ..core.case import CASE_ID_RE, Case, is_link
from ..core.codes import code_text
from . import gui_jobs
from .server import BUSY, HOST, MAX_BODY, MAX_HEADERS, MAX_LINE, MAX_PATH, MAX_THREADS, MESSAGES, PAGE_CSP, TIMEOUT, \
    _close_gently

DEADLINE = 30.0                     # seconds a whole connection may take (pages of big work files take longer)
COOKIE = "fre_gui"
TOKEN_PART = r"([A-Za-z0-9_-]{1,128})"
CASE_PART = r"([A-Za-z0-9][A-Za-z0-9_-]{1,63})"
NAME_PART = r"([A-Za-z0-9][A-Za-z0-9_.-]{0,150})"
V2_PART = r"[A-Za-z0-9_./-]{0,400}"     # GUI v2 (web/v2/): checked again there part by part (no "", "." or "..")
MAX_FIELD = 4096                    # characters in one form field
MAX_DOWNLOAD = 512 * 1024 * 1024    # bytes of one work file sent
SEVERITIES = ("info", "low", "medium", "high", "critical")

HONESTY = ("Honesty rules: results are indicators with a source and a confidence, never proof. "
           "\"Not found\" never means safe or clean. Every finding lists what was not checked. "
           "The evidence is opened read-only and every step is written to the custody log.")

# What the GUI does not offer (shown on the home page). Everything else that run.py offers has a page.
NOT_IN_GUI = [
    ("AI wording and AI chat (ask --ai, ask --ai-chat)", "stays off the page, as decided; command line only (EXPERIMENTAL)"),
    ("vuln data (make the offline CVE list from downloaded NVD files)", "a one-time lab step; command line only"),
    ("packs install", "installing knowledge packs changes the tool; command line only"),
    ("vuln settings --every-file", "minutes of reading on this computer; command line only"),
    ("collect (live response: list what is running)", "it lists the computer it runs on; command line only"),
    ("copy --device (copy a real disk)", "Linux only and not yet tested on a real disk; command line only"),
    ("vuln os --raw", "needs Linux and root rights; command line only"),
]

STYLE = """
:root { color-scheme: light dark; --bg:#ffffff; --fg:#111; --muted:#555; --line:#bbb; --panel:#f3f4f6; --link:#0645ad;
        --accent:#1f4e99; --warn-bg:#fff4d6; --warn-fg:#5a4300; --bad:#a00000; --ok:#116611; }
@media (prefers-color-scheme: dark) {
  body.auto { --bg:#16181c; --fg:#e8e8e8; --muted:#aaa; --line:#555; --panel:#23262c; --link:#8ab4f8; --accent:#8ab4f8;
              --warn-bg:#3a3110; --warn-fg:#f3dc8c; --bad:#ff8080; --ok:#7fd67f; } }
body.dark { --bg:#16181c; --fg:#e8e8e8; --muted:#aaa; --line:#555; --panel:#23262c; --link:#8ab4f8; --accent:#8ab4f8;
            --warn-bg:#3a3110; --warn-fg:#f3dc8c; --bad:#ff8080; --ok:#7fd67f; }
body { font-family: "Segoe UI", "Noto Sans", "DejaVu Sans", Arial, sans-serif; margin: 0; color: var(--fg);
       background: var(--bg); line-height: 1.45; }
a { color: var(--link); } a:focus, button:focus, input:focus, select:focus, textarea:focus, summary:focus {
  outline: 3px solid var(--accent); outline-offset: 2px; }
.skip { position: absolute; left: -999px; } .skip:focus { left: 1em; top: 1em; background: var(--bg); padding: .3em; }
header.top { display: flex; flex-wrap: wrap; align-items: center; gap: .3em 1.2em; padding: .6em 1em;
             background: var(--panel); border-bottom: 1px solid var(--line); }
header.top strong { font-size: 1.1em; }
.wrap { display: flex; align-items: flex-start; }
nav.side { min-width: 12em; padding: .8em 1em; border-right: 1px solid var(--line); }
nav.side ul { list-style: none; padding: 0; margin: 0; } nav.side li { margin: .25em 0; }
nav.side a[aria-current] { font-weight: bold; text-decoration: none; color: var(--fg); }
main { padding: .5em 1.5em 2em; flex: 1; min-width: 0; max-width: 90em; }
h1 { font-size: 1.45em; border-bottom: 2px solid var(--line); } h2 { font-size: 1.2em; border-bottom: 1px solid var(--line); }
h1, h2, h3, p, td, th { overflow-wrap: anywhere; }
.honesty { background: var(--warn-bg); color: var(--warn-fg); padding: .5em .8em; border-radius: 4px; margin: .6em 0; }
.limits { border-left: 4px solid var(--line); padding: .2em .8em; color: var(--muted); margin: .6em 0; }
table { border-collapse: collapse; margin: .5em 0; width: 100%; }
th, td { border: 1px solid var(--line); padding: .25em .5em; text-align: left; vertical-align: top; font-size: .93em; }
th { background: var(--panel); }
pre, code, .mono { font-family: Consolas, "DejaVu Sans Mono", monospace; font-size: .9em; }
pre { background: var(--panel); padding: .6em; overflow: auto; max-height: 40em; white-space: pre-wrap; }
pre.code { white-space: pre; }
.cols { display: flex; gap: 1em; } .cols > div { flex: 1; min-width: 0; }
form.inline { display: inline-block; margin: .2em .4em .2em 0; }
fieldset { border: 1px solid var(--line); margin: .6em 0; } legend { font-weight: bold; }
label { display: inline-block; margin: .2em .6em .2em 0; }
input[type=text], input[type=number], select, textarea { background: var(--bg); color: var(--fg); border: 1px solid var(--line);
  padding: .25em; } input[type=text] { min-width: 18em; } textarea { width: 100%; }
button { padding: .3em .8em; cursor: pointer; }
.bad { color: var(--bad); font-weight: bold; } .ok { color: var(--ok); font-weight: bold; }
.sev-high, .sev-critical { color: var(--bad); font-weight: bold; } .sev-medium { font-weight: bold; }
details { margin: .3em 0; } summary { cursor: pointer; }
mark { background: #ffe066; color: #111; }
footer { color: var(--muted); font-size: .85em; padding: 1em 1.5em; border-top: 1px solid var(--line); }
"""


def esc(text, single_line=True) -> str:
    """Text from a case, coded once (core/codes.py) and HTML-escaped."""
    return _html.escape(code_text(text if isinstance(text, str) else str(text), single_line=single_line), quote=True)


def attr(text) -> str:
    """A value the GUI made itself (ids, names it checked), escaped for an attribute."""
    return _html.escape(str(text), quote=True)


class Refused(Exception):
    """A form or path that the GUI does not accept; the message is shown on the page (400)."""


# ----------------------------------------------------------------------------------------------- path and scope checks
def check_evidence_path(root, case_id, text) -> str:
    """The path an examiner typed for evidence add: a regular file, no link, no device, no folder. Inside the project's
    cases folder only files of this case's work folder. Returns the path as typed (run.py gets the same string)."""
    if not isinstance(text, str) or not text.strip():
        raise Refused("Type the full path of the evidence file.")
    text = text.strip().strip('"')
    if len(text) > 1024 or "\x00" in text or any(ord(c) < 32 for c in text):
        raise Refused("This path is not accepted (too long or with control characters).")
    if text.startswith(("\\\\.\\", "\\\\?\\", "//./", "/dev/", "/proc/", "/sys/")):
        raise Refused("Devices and special paths are not accepted here; add a disk image file.")
    p = Path(text)
    if not p.is_absolute():
        raise Refused("Give the full path (for example D:\\evidence\\disk.img), not a relative one.")
    try:
        if any(is_link(q) for q in [p, *p.parents]):
            raise Refused("The path goes through a link; give the real path of the file.")
        if not p.is_file():
            raise Refused("No file at this path (folders are not accepted).")
        real = p.resolve(strict=True)
    except OSError as exc:
        raise Refused(f"The path could not be checked: {exc.strerror or type(exc).__name__}.")
    cases = (Path(root) / "cases").resolve()
    work = (cases / case_id / "work").resolve()
    if real.is_relative_to(cases) and not real.is_relative_to(work):
        raise Refused("Inside the cases folder only files from this case's own work folder can be added.")
    return text


def work_file(case, name, folders=("work",)) -> Path:
    """A file by name, directly in one of the case's folders, or one level down in a sub-folder of work (for example
    E001-disk-001-files/V1-0048.bin). No links; it must resolve inside that folder."""
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,150}(/[A-Za-z0-9][A-Za-z0-9_.-]{0,150})?", name) \
            or ".." in name:
        raise Refused("This file name is not accepted.")
    for folder in folders:
        base = case.dir / folder
        p = base.joinpath(*name.split("/"))
        if is_link(base) or not base.is_dir():
            continue
        if any(is_link(q) for q in (p, p.parent)) or not p.is_file():
            continue
        if not p.resolve().is_relative_to(base.resolve()):
            continue
        return p
    raise Refused("No such file in this case.")


def parse_scope(text) -> list:
    """The scope lock: addresses and networks, separated by commas or spaces (at most 16, IPv4 or IPv6)."""
    items = [t for t in re.split(r"[,\s]+", text or "") if t]
    if not items:
        raise Refused("Give at least one address or network for the scope.")
    if len(items) > 16:
        raise Refused("At most 16 addresses or networks in the scope.")
    out = []
    for t in items:
        try:
            out.append(ipaddress.ip_network(t, strict=False))
        except ValueError:
            raise Refused(f"{t!r} is not an address or network.") from None
    return out


def in_scope(scope, target) -> bool:
    """Every address of target (an address or network) inside the scope."""
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return False
    return any(net.version == s.version and net.subnet_of(s) for s in scope)


# ------------------------------------------------------------------------------------------------------------ layout
CASE_PAGES = [("", "Overview"), ("evidence", "Evidence"), ("copy", "Copy evidence"), ("analyze", "Analyze"),
              ("findings", "Findings"), ("search", "Search"),
              ("timeline", "Timeline"), ("disk", "Disk explorer"), ("pictures", "Pictures"),
              ("windows", "Windows traces"), ("browser", "Browser history"), ("network", "Network recordings"), ("programs", "Programs"),
              ("code", "Code Viewer"), ("vuln", "Vulnerability Assessment"), ("reports", "Reports"),
              ("custody", "Custody log"), ("ask", "Ask")]


class Ctx:
    """One request's view of the GUI: token, session, case (or None)."""

    def __init__(self, gui, session, case=None, query=None):
        self.gui, self.session, self.case, self.query = gui, session, case, query or {}

    @property
    def base(self):
        return f"/{self.gui.token}/"

    def url(self, rest="") -> str:
        return self.base + rest

    def curl(self, rest="") -> str:
        return self.url(f"c/{self.case.case_id}/{rest}")

    def q(self, name, default="") -> str:
        v = self.query.get(name)
        return v[0] if v else default

    def csrf_field(self) -> str:
        return f'<input type="hidden" name="csrf" value="{attr(self.gui.csrf_for(self.session))}">'

    def post(self, action, inner, label, cls="inline") -> str:
        return (f'<form class="{cls}" method="post" action="{attr(action)}">{self.csrf_field()}{inner}'
                f'<button type="submit">{_html.escape(label)}</button></form>')


def page(ctx, title, body, current=None, refresh=None, limits=None) -> bytes:
    """A full page: header, case navigation (when a case is open), honesty rules, the page's limits, footer."""
    theme = ctx.session.get("theme", "auto") if ctx.session else "auto"
    head = ['<!DOCTYPE html>', '<html lang="en">', '<head>', '<meta charset="utf-8">',
            f'<meta http-equiv="Content-Security-Policy" content="{PAGE_CSP}">',
            '<meta name="referrer" content="same-origin">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">']
    if refresh:
        head.append(f'<meta http-equiv="refresh" content="{int(refresh)}">')
    head += [f"<title>{esc(title)} - {TOOL_NAME}</title>", f"<style>{STYLE}</style>", "</head>",
             f'<body class="{attr(theme)}">', '<a class="skip" href="#main">Skip to the content</a>',
             '<header class="top">', f'<strong>{TOOL_NAME} {attr(__version__)}</strong>',
             f'<a href="{ctx.url()}">Home and cases</a>', f'<a href="{ctx.url("board")}">Coverage Board</a>',
             f'<a href="{ctx.url("jobs")}">Jobs</a>']
    if ctx.case is not None:
        head.append(f'<span>Case: <strong>{esc(ctx.case.case_id)}</strong></span>')
    nxt = {"auto": "light", "light": "dark", "dark": "auto"}[theme if theme in ("auto", "light", "dark") else "auto"]
    head.append(ctx.post(ctx.url("theme"), f'<input type="hidden" name="theme" value="{nxt}">',
                         f"Theme: {theme} (switch to {nxt})"))
    head.append("</header>")
    out = head + ['<div class="wrap">']
    if ctx.case is not None:
        out.append('<nav class="side" aria-label="Case pages"><ul>')
        for rest, label in CASE_PAGES:
            cur = ' aria-current="page"' if rest == current else ""
            out.append(f'<li><a href="{ctx.curl(rest)}"{cur}>{label}</a></li>')
        out.append("</ul></nav>")
    out += ['<main id="main">', f"<h1>{esc(title)}</h1>", f'<p class="honesty">{_html.escape(HONESTY)}</p>']
    if limits:
        out.append('<div class="limits"><strong>Limits of this page:</strong> ' + _html.escape(limits) + "</div>")
    out += body
    out += ["</main>", "</div>",
            f"<footer>{TOOL_NAME} {attr(__version__)} on 127.0.0.1 only. Every button runs the same code as run.py; "
            "the command is shown on each job page. No scripts are used on these pages.</footer>", "</body>", "</html>", ""]
    return "\n".join(out).encode("utf-8")


def table(headers, rows, raw_cols=()) -> str:
    """rows: lists of values; columns in raw_cols are HTML the GUI made itself, all others are escaped."""
    h = "".join(f"<th scope=\"col\">{_html.escape(x)}</th>" for x in headers)
    body = []
    for r in rows:
        body.append("<tr>" + "".join(f"<td>{v if i in raw_cols else esc(v if v is not None else '-')}</td>"
                                     for i, v in enumerate(r)) + "</tr>")
    return f"<table><thead><tr>{h}</tr></thead><tbody>{''.join(body)}</tbody></table>"


def options(values, chosen) -> str:
    return "".join(f'<option value="{attr(v)}"{" selected" if v == chosen else ""}>{esc(lbl)}</option>'
                   for v, lbl in values)


def link(href, label) -> str:
    return f'<a href="{attr(href)}">{esc(label)}</a>'


# --------------------------------------------------------------------------------------------------------- the GUI
class Gui:
    def __init__(self, root, token, case_id=None):
        self.root = Path(root)
        self.token = token
        self.key = secrets.token_bytes(32)                   # CSRF tokens are HMACs of the session id with this key
        self.sessions = {}
        self._slock = threading.Lock()
        self.jobs = gui_jobs.Jobs(self.root)
        self.first_case = case_id

    # sessions and CSRF
    def new_session(self) -> tuple:
        sid = secrets.token_urlsafe(32)
        with self._slock:
            if len(self.sessions) > 200:
                self.sessions.pop(next(iter(self.sessions)))
            self.sessions[sid] = {"theme": "auto", "scope": None}
        return sid, self.sessions[sid]

    def session(self, sid):
        return self.sessions.get(sid) if isinstance(sid, str) else None

    def csrf_for(self, session) -> str:
        sid = next((k for k, v in self.sessions.items() if v is session), "")
        return hmac.new(self.key, sid.encode("ascii"), hashlib.sha256).hexdigest()

    def csrf_ok(self, sid, value) -> bool:
        if not isinstance(value, str) or sid not in self.sessions:
            return False
        want = hmac.new(self.key, sid.encode("ascii"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(want.encode(), value.encode("utf-8", "replace"))

    def case(self, case_id):
        if not CASE_ID_RE.fullmatch(case_id or ""):
            return None
        try:
            return Case(self.root, case_id)
        except (FileNotFoundError, OSError, ValueError, KeyError, json.JSONDecodeError):
            return None

    def case_names(self) -> list:
        base = self.root / "cases"
        if not base.is_dir() or is_link(base):
            return []
        return sorted(p.parent.name for p in base.glob("*/case.json") if CASE_ID_RE.fullmatch(p.parent.name))

    def start_job(self, ctx, label, argv, case_id=None, password_text=None, shown=None):
        """Start run.py's own function in the background; the answer is a redirect to the job page."""
        try:
            job = self.jobs.start(label, argv, case_id, password_text=password_text, shown=shown)
        except gui_jobs.Busy as exc:
            raise Refused(f"Wait until the running job has finished: {exc}.")
        return ("redirect", ctx.url(f"jobs/{job.id}"))


from . import gui_pages  # noqa: E402  (pages use the helpers above)

ROUTES_GET = [
    ("home", rf"/{TOKEN_PART}/"),
    ("board", rf"/{TOKEN_PART}/board"),
    ("jobs", rf"/{TOKEN_PART}/jobs"),
    ("job", rf"/{TOKEN_PART}/jobs/(J[0-9]{{4,6}})"),
    ("case", rf"/{TOKEN_PART}/c/{CASE_PART}/"),
    ("case_page", rf"/{TOKEN_PART}/c/{CASE_PART}/([a-z]{{3,10}})"),
    ("finding", rf"/{TOKEN_PART}/c/{CASE_PART}/findings/(F[0-9]{{4,6}})"),
    ("file", rf"/{TOKEN_PART}/c/{CASE_PART}/file/(work|exports)/{NAME_PART}"),
    ("report_file", rf"/{TOKEN_PART}/c/{CASE_PART}/reports/(R[0-9]{{4,9}})/(report\.html|report\.pdf|honesty-notes\.json)"),
    ("v2", rf"/{TOKEN_PART}/v2(?:/({V2_PART}))?"),
]
ROUTES_POST = [
    ("theme", rf"/{TOKEN_PART}/theme"),
    ("new_case", rf"/{TOKEN_PART}/cases/new"),
    ("cancel", rf"/{TOKEN_PART}/jobs/(J[0-9]{{4,6}})/cancel"),
    ("case_action", rf"/{TOKEN_PART}/c/{CASE_PART}/do/([a-z_]{{3,24}})"),
    ("v2", rf"/{TOKEN_PART}/v2(?:/({V2_PART}))?"),
]
_GET = [(n, re.compile(p)) for n, p in ROUTES_GET]
_POST = [(n, re.compile(p)) for n, p in ROUTES_POST]


def make_gui_server(root, port=0, case_id=None, deadline=DEADLINE, quiet=False):
    """The GUI server (not started), its token and the Gui object. Binds to HOST only."""
    token = secrets.token_urlsafe(32)
    gui = Gui(root, token, case_id)
    secret = token.encode("ascii")
    timeout, slots = min(TIMEOUT, deadline), threading.BoundedSemaphore(MAX_THREADS)

    class Handler(BaseHTTPRequestHandler):
        server_version = "ForensicsRE"
        sys_version = ""
        protocol_version = "HTTP/1.0"
        route = "not_found"

        def setup(self):
            self.timeout = timeout
            self._until = time.monotonic() + deadline
            self._timer = threading.Timer(deadline, self._cut)
            self._timer.daemon = True
            self._timer.start()
            super().setup()

        def _cut(self):
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        def finish(self):
            try:
                super().finish()
                _close_gently(self.connection, until=self._until)
            finally:
                self._timer.cancel()

        def version_string(self):
            return "ForensicsRE"

        def log_request(self, code="-", size="-"):
            if quiet:
                return
            method = self.command if self.command in ("GET", "POST") else "other"
            from ..core.terminal import say
            say(f"GUI {method} {self.route} {code}")

        def log_error(self, *args):
            pass

        def log_message(self, *args):
            pass

        def _send(self, code, body, ctype="text/html; charset=utf-8", csp=PAGE_CSP, extra=()):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Security-Policy", csp)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "same-origin")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            for k, v in extra:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def send_error(self, code, message=None, explain=None):
            if self.route == "not_found" and code != 404:
                self.route = "error"
            self.close_connection = True
            text = MESSAGES.get(code, "Error.")
            body = ("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>" + _html.escape(text) +
                    "</title></head><body><main><h1>" + _html.escape(text) + "</h1></main></body></html>").encode()
            try:
                self._send(code, body)
            except OSError:
                pass

        def handle_one_request(self):
            try:
                self.raw_requestline = self.rfile.readline(MAX_LINE + 1)
                if len(self.raw_requestline) > MAX_LINE:
                    self.requestline, self.request_version, self.command = "", "HTTP/1.0", ""
                    self.send_error(414)
                    return
                if not self.raw_requestline:
                    self.close_connection = True
                    return
                if not self.parse_request():
                    return
                if len(self.headers) > MAX_HEADERS:
                    self.send_error(431)
                    return
                if self.command not in ("GET", "POST"):
                    self.send_error(405)
                    return
                self.dispatch()
                self.wfile.flush()
            except (TimeoutError, socket.timeout, ConnectionError, OSError):
                self.close_connection = True

        # ----- checks
        def _host_ok(self):
            host = self.headers.get("Host")
            port_ = self.server.server_address[1]
            if not isinstance(host, str) or len(self.headers.get_all("Host") or []) != 1:
                return None
            for allowed in (f"127.0.0.1:{port_}", f"localhost:{port_}"):
                if host.lower() == allowed:
                    return host.lower()
            return None

        def _origin_ok(self, host):
            origin = self.headers.get("Origin")
            if origin is not None:
                return origin.lower() == f"http://{host}"
            referer = self.headers.get("Referer")
            return isinstance(referer, str) and referer.lower().startswith(f"http://{host}/")

        def _target(self):
            words = self.requestline.split()
            target = words[1] if len(words) == 3 else ""
            if len(target) > MAX_PATH:
                return None, ""
            path, _, query = target.partition("?")
            return path, query

        def _match(self, table_, path):
            for name, rx in table_:
                m = rx.fullmatch(path)
                if m:
                    if not hmac.compare_digest(m.group(1).encode("ascii"), secret):
                        return None, None
                    return name, m.groups()[1:]
            return None, None

        def _cookie(self):
            raw = self.headers.get("Cookie") or ""
            for part in raw.split(";"):
                k, _, v = part.strip().partition("=")
                if k == COOKIE and re.fullmatch(r"[A-Za-z0-9_-]{20,64}", v):
                    return v
            return None

        def _query(self, text):
            if not text:
                return {}
            try:
                q = parse_qs(text, keep_blank_values=False, max_num_fields=20)
            except ValueError:
                return {}
            return {k: [v[:500] for v in vals[:5]] for k, vals in q.items() if len(k) <= 40}

        # ----- dispatch
        def dispatch(self):
            host = self._host_ok()
            if host is None:
                self.route = "wrong_host"
                self.send_error(421)
                return
            path, query = self._target()
            if path is None:
                self.send_error(404)
                return
            name, groups = self._match(_POST if self.command == "POST" else _GET, path)
            if name is None:
                self.route = "not_found"
                self.send_error(404)
                return
            self.route = name
            sid = self._cookie()
            session = gui.session(sid)
            extra = []
            if self.command == "POST":
                if not self._origin_ok(host) or session is None:
                    self.route = name + "_forbidden"
                    self.send_error(403)
                    return
                fields = self._form()
                if fields is None:
                    return
                if not gui.csrf_ok(sid, (fields.get("csrf") or [None])[0]):
                    self.route = name + "_csrf"
                    self.send_error(403)
                    return
            else:
                fields = None
                if session is None:
                    sid, session = gui.new_session()
                    extra.append(("Set-Cookie", f"{COOKIE}={sid}; Path=/{token}/; HttpOnly; SameSite=Strict"))
            try:
                result = gui_pages.handle(gui, name, groups, session, self._query(query), fields, self.command)
            except Refused as exc:
                ctx = Ctx(gui, session)
                body = page(ctx, "Not done", [f'<p class="bad">{esc(str(exc))}</p>',
                                              "<p>Nothing was run and nothing was changed. Go back and correct the form.</p>"])
                self._send(400, body, extra=extra)
                return
            if result is None:
                self.route = "not_found"
                self.send_error(404)
                return
            kind = result[0]
            if kind == "redirect":
                self.send_response(303)
                self.send_header("Location", result[1])
                self.send_header("Content-Length", "0")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                for k, v in extra:
                    self.send_header(k, v)
                self.end_headers()
                return
            if kind == "raw":                       # GUI v2: JSON, its script, pages with their own policy
                _, code, blob, ctype, csp = result
                self._send(code, blob, ctype=ctype, csp=csp, extra=extra)
                return
            if kind == "file":
                _, blob, ctype, filename, csp = result
                self._send(200, blob, ctype=ctype, csp=csp,
                           extra=extra + [("Content-Disposition", f"attachment; filename=\"{filename}\"")]
                           if filename else extra)
                return
            _, code, body = result
            self._send(code, body, extra=extra)

        def _form(self):
            if self.headers.get("Transfer-Encoding") is not None:
                self.send_error(400)
                return None
            length = self.headers.get("Content-Length")
            if length is None:
                self.send_error(411)
                return None
            if not length.isdigit():
                self.send_error(400)
                return None
            if int(length) > MAX_BODY:
                self.send_error(413)
                return None
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype != "application/x-www-form-urlencoded":
                self.send_error(400)
                return None
            raw = self.rfile.read(int(length))
            try:
                fields = parse_qs(raw.decode("utf-8"), keep_blank_values=True, max_num_fields=40)
            except (UnicodeDecodeError, ValueError):
                self.send_error(400)
                return None
            if any(len(v) > MAX_FIELD for vals in fields.values() for v in vals):
                self.send_error(413)
                return None
            return fields

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        block_on_close = False
        allow_reuse_address = False

        def server_bind(self):
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            super().server_bind()

        def process_request(self, request, client_address):
            if not slots.acquire(blocking=False):
                try:
                    request.sendall(BUSY)
                except OSError:
                    pass
                _close_gently(request, wait=0.2)
                self.shutdown_request(request)
                return
            try:
                super().process_request(request, client_address)
            except Exception:
                slots.release()
                raise

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                slots.release()

        def handle_error(self, request, client_address):
            pass

    httpd = Server((HOST, port), Handler)
    gui_jobs.install()                      # job output goes to its job page (uninstall() when the GUI stops)
    return httpd, token, gui


def serve_gui(root, port=0, case_id=None, ready=None) -> int:
    """Run the GUI until Ctrl+C. Prints the full address (with the key) once."""
    from ..core.terminal import say
    httpd, token, gui = make_gui_server(root, port=port, case_id=case_id)
    real_port = httpd.server_address[1]
    start = f"c/{case_id}/" if case_id else ""
    say(f"GUI on this computer only. Open: http://{HOST}:{real_port}/{token}/{start}")
    say("Keep this address private (it is the key). Press Ctrl+C to stop.")
    sys.stdout.flush()
    if ready is not None:
        ready(httpd, token)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        gui_jobs.uninstall()
    say("Stopped.")
    return 0


__all__ = ["make_gui_server", "serve_gui", "check_evidence_path", "parse_scope", "in_scope", "quote"]
