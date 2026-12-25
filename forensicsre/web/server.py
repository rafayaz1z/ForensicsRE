"""Local web page for one case (Stage 3, checkpoint 3i): `run.py serve --case ID [--port N]`.

Analogy: a reading room with one locked door on this computer only. The door opens only for someone who has the long
random key printed on the terminal; behind it are copies to read (findings, saved reports, the Coverage Board) and a
question desk that gives the same answers as `run.py ask`. Nothing in the room can run, install, delete or change
anything; the only thing written is the custody line that says a question was answered.

Design (owner, session 2026-12-12c), standard library only (http.server):
  * binds ONLY to HOST = 127.0.0.1 (a constant; there is no host option); the port is chosen by --port (0 = a free one);
  * a random token from secrets.token_urlsafe(32) (256 bits) is the first part of every path; the full address
    http://127.0.0.1:PORT/<token>/ is printed once; request log lines show only the method, the route name and the
    status, through terminal.say(), never the path, the token or a header;
  * a wrong token, an unknown route and every other path give the SAME 404 body; paths are matched against fixed
    patterns on the raw request target (nothing is decoded), so "..", %2e%2e, backslashes, encoded slashes, absolute
    forms and very long paths can never match and are 404; a query string (from the first "?", also the bare "?" a
    browser adds when a button is a GET form) is cut off and never read (branch fix-serve-links, 2026-12-17);
  * the Host header must be 127.0.0.1:PORT or localhost:PORT, else 421 (against DNS rebinding);
  * POST needs an Origin (or, without Origin, a Referer) of the same host, else 403 (against cross-site forms);
  * routes: the start page, the findings list, one finding, the saved reports (R0001-style folders; only report.html,
    report.pdf and honesty-notes.json, by fixed names, never a path from the request), the Coverage Board, and the
    chat page (GET: a form; POST: the question goes to helper.chat.ask(), the same function run.py ask uses, which
    writes the ask_answered custody entry);
  * every text from the case is coded with core/codes.py and HTML-escaped; pages use only the report's tags plus
    form, input, textarea and button; every response has Content-Security-Policy, X-Content-Type-Options nosniff,
    Referrer-Policy and Cache-Control no-store; saved reports keep their own strict policy;
  * limits: request line MAX_LINE, header count MAX_HEADERS (and the standard library's 65,536 bytes per header
    line), body MAX_BODY (64 KB, 413), socket timeout TIMEOUT, at most MAX_THREADS connections at once (503 above).
Session 2026-12-12d (owner's review):
  * the token is compared with hmac.compare_digest; the route patterns only take a token-shaped first part, never a
    pattern built from the token;
  * every connection has a total DEADLINE (request, answer and closing together); when it passes, the socket is shut
    down, so a slow client (silent or one byte at a time) cannot hold one of the MAX_THREADS slots;
  * a saved report file is served only when its SHA-256 equals the one in the report_created custody entry of that
    report id (the entry itself must still match its own entry_hash); a changed file, a missing entry or an unreadable
    log gives 409 and a page that says the file does not match its custody entry. The reports page shows the result
    next to every file. The bytes that are hashed are the bytes that are sent.
Decision C6 (docs/RUN_LOG_2026-12-12c.md): pages with the question form are sent with "Referrer-Policy: same-origin",
all others with "no-referrer". With no-referrer a browser sends "Origin: null" on a form POST (Fetch standard), which
the Origin check must refuse, so the form could never be used; same-origin sends the origin only back to this server.
"""
from __future__ import annotations

import hashlib
import hmac
import html as _html
import re
import secrets
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from ..core import coverage
from ..core.case import is_link
from ..core.codes import code_text
from ..core.custody import _entry_hash
from ..core.terminal import safe_parts, say
from ..report import scanpart
from ..report.html import CSP as REPORT_CSP

HOST = "127.0.0.1"
MAX_LINE = 8192                 # bytes in the request line (414 above)
MAX_PATH = 1024                 # characters in the request target (404 above)
MAX_HEADERS = 50                # header lines (431 above)
MAX_BODY = 64 * 1024            # bytes in a POST body (413 above)
MAX_FILE = 64 * 1024 * 1024     # bytes of a saved report file served
TIMEOUT = 10.0                  # seconds a socket may stay silent
MAX_THREADS = 8                 # connections handled at the same time (503 above)
DEADLINE = 10.0                 # seconds a whole connection may take (session d); then the socket is shut down
TOKEN_PART = r"([A-Za-z0-9_-]{1,128})"     # token-shaped first path part; compared with hmac.compare_digest
FILE_STATUS = {"matches": "matches custody entry", "changed": "CHANGED since it was logged",
               "no_entry": "no custody entry", "log_unreadable": "custody log could not be read",
               "entry_changed": "custody entry was changed after it was written",
               "several_entries": "more than one custody entry", "not_logged": "not listed in its custody entry",
               "too_large": "too large to check"}
PAGE_CSP = ("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; "
            "frame-ancestors 'none'")
FILE_CSP = REPORT_CSP + "; frame-ancestors 'none'"
REPORT_FILES = {"report.html": "text/html; charset=utf-8", "report.pdf": "application/pdf",
                "honesty-notes.json": "application/json; charset=utf-8"}
REPORT_ID = r"R[0-9]{4,9}"
FINDING_ID = r"F[0-9]{4,6}"
STYLE = """
body { font-family: "Segoe UI", "Noto Sans", "DejaVu Sans", Arial, sans-serif; margin: 2em auto; max-width: 60em;
       padding: 0 1em; color: #111; background: #fff; line-height: 1.45; }
h1 { font-size: 1.5em; border-bottom: 2px solid #333; } h2 { font-size: 1.2em; border-bottom: 1px solid #999; }
h1, h2, h3, p { overflow-wrap: anywhere; unicode-bidi: plaintext; }
p { margin: .25em 0; white-space: pre-wrap; }
form { display: inline-block; margin: .2em .4em .2em 0; }
section { border-left: 3px solid #bbb; padding-left: .8em; margin: 1em 0; }
p.answer { font-family: Consolas, "DejaVu Sans Mono", monospace; font-size: .92em; }
textarea { width: 100%; }
"""
MESSAGES = {400: "Bad request.", 403: "Forbidden: the request did not come from this page.", 404: "Not found.",
            405: "Method not allowed.", 408: "Request timeout.", 409: "Conflict.", 411: "Length required.",
            413: "Request body too large.", 414: "Request line too long.", 421: "Wrong host.",
            431: "Request headers too large.", 500: "Internal error.", 501: "Not supported.",
            503: "Busy: too many connections, try again."}
BUSY = (b"HTTP/1.0 503 Service Unavailable\r\nContent-Type: text/html; charset=utf-8\r\n"
        b"Content-Security-Policy: " + PAGE_CSP.encode() + b"\r\nX-Content-Type-Options: nosniff\r\n"
        b"Referrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")


def esc(text, single_line=True) -> str:
    """Text from the case, coded once (core/codes.py) and HTML-escaped."""
    return _html.escape(code_text(text if isinstance(text, str) else str(text), single_line=single_line), quote=True)


def page(title, body_parts, form_page=False) -> tuple:
    """A full page: (bytes, form_page). Only the report's tags plus form, input, textarea and button."""
    head = ['<!DOCTYPE html>', '<html lang="en">', '<head>', '<meta charset="utf-8">',
            f'<meta http-equiv="Content-Security-Policy" content="{PAGE_CSP}">',
            f'<meta name="referrer" content="{"same-origin" if form_page else "no-referrer"}">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            f"<title>{esc(title)}</title>", f"<style>{STYLE}</style>", "</head>", "<body>"]
    return ("\n".join(head + body_parts + ["</body>", "</html>", ""]).encode("utf-8"), form_page)


def nav(token) -> list:
    """Navigation as GET forms (the report's tags have no links)."""
    out = ["<header>"]
    for label, rest in (("Start", ""), ("Findings", "findings"), ("Reports", "reports"),
                        ("Coverage Board", "board"), ("Ask a question", "ask")):
        out.append(f'<form method="get" action="/{token}/{rest}"><button type="submit">{label}</button></form>')
    out.append("</header>")
    return out


def button(token, rest, label) -> str:
    return f'<form method="get" action="/{token}/{rest}"><button type="submit">{esc(label)}</button></form>'


class Pages:
    """Builds every page from the case. Reads only, except ask() (one ask_answered custody entry)."""

    def __init__(self, case, root, token):
        self.case, self.root, self.token = case, root, token

    def _h1(self, text):
        return f"<h1>{esc(text)}</h1>"

    def start(self):
        c = self.case
        body = nav(self.token) + ["<main>", self._h1(f"Case {c.case_id}"), "<section>",
                                  f"<p>Case name: {esc(c.meta.get('title') or 'not recorded')}</p>",
                                  f"<p>Examiner: {esc(c.meta.get('examiner') or 'not recorded')}</p>",
                                  "<p>This page only reads the case. Asking a question adds one ask_answered entry to "
                                  "the custody log; nothing else is written, run or installed.</p>",
                                  "</section>", *([button(self.token, "scan", "Vulnerability scans")] if scanpart.runs(c.findings.read()[0]) else []), "</main>"]
        return page(f"Case {c.case_id}", body)

    def findings(self):
        found, problems = self.case.findings.read()
        body = nav(self.token) + ["<main>", self._h1(f"Findings of case {self.case.case_id}")]
        if problems:
            body.append(f"<p>{len(problems)} line(s) of the findings file could not be read and are left out.</p>")
        if not found:
            body.append("<p>No findings yet.</p>")
        for f in found:
            body += ["<section>", f"<h3>{esc(f.id)} · {esc(f.severity)} · confidence "
                                  f"{esc(f.confidence or 'not recorded')} · source {esc(f.source)}</h3>",
                     f"<p>{esc(f.title)}</p>", button(self.token, f"findings/{f.id}", f"Open {f.id}"), "</section>"]
        return page("Findings", body + ["</main>"])

    def scan(self):
        """The runs of "vuln run", the newest first (va-24)."""
        found, _ = self.case.findings.read()
        runs = scanpart.runs(found)
        body = nav(self.token) + ["<main>", self._h1(f"Vulnerability scans of case {self.case.case_id}")]
        if not runs:
            body.append("<p>No scan yet. Make one with: run.py vuln run --case ID --target ADDRESS --authorized</p>")
        else:
            body.append("<p>Results are indicators with a source and a confidence. Nothing was tried out on the target. No result never means that there is no weakness.</p>")
        for top, rows in runs:
            body += [f"<h2>{esc(top.id)}: {esc(top.title)}</h2>", f"<p>Made: {esc(top.event_time or top.created)}. Scope: {esc(top.location or '-')}</p>"]
            for r in rows:
                body += ["<section>", f"<h3>{esc(r['severity'])} · confidence {esc(r['confidence'])} · {esc(r['how'])}</h3>", f"<p>{esc(r['title'])}</p>", f"<p>Place: {esc(r['place'] or '-')}</p>",
                         button(self.token, f"findings/{r['id']}", f"Open {r['id']}"), "</section>"]
            body += ["<h3>Not checked in this run</h3>", *(f"<p>- {esc(n)}</p>" for n in top.not_checked)]
        return page("Vulnerability scans", body + ["</main>"])

    def finding(self, fid):
        store = self.case.findings
        f = store.get(fid)
        if f is None:
            return None
        rows = [("Id", f.id), ("Title", f.title), ("Severity", f.severity),
                ("Confidence", f.confidence or "not recorded"), ("Source", f.source),
                ("Evidence", f.evidence_id or "-"), ("Location", f.location or "-"),
                ("Event time", f.event_time or "not known"), ("Recorded", f.created), ("Tags", ", ".join(f.tags) or "-")]
        if f.corrects:
            rows.append(("Corrects", f.corrects))
        later = [c.id for c in store.corrected_by(f.id)]
        if later:
            rows.append(("Corrected by", ", ".join(later)))
        body = nav(self.token) + ["<main>", self._h1(f"Finding {f.id}"), "<section>"]
        body += [f"<p>{esc(name)}: {esc(value)}</p>" for name, value in rows]
        body += ["</section>", "<h2>Detail</h2>", f"<p>{esc(f.detail or '(none)', single_line=False)}</p>",
                 "<h2>Not checked</h2>"]
        if f.not_checked:
            body += [f"<p>- {esc(n)}</p>" for n in f.not_checked]
        else:
            body.append("<p>not recorded (this does not mean everything was checked)</p>")
        return page(f"Finding {f.id}", body + ["</main>"])

    def _report_folders(self):
        reports = self.case.dir / "reports"
        if is_link(reports) or not reports.is_dir():
            return []
        return sorted(p for p in reports.iterdir()
                      if re.fullmatch(REPORT_ID, p.name) and p.is_dir() and not is_link(p))

    def reports(self):
        body = nav(self.token) + ["<main>", self._h1(f"Saved reports of case {self.case.case_id}")]
        folders = self._report_folders()
        if not folders:
            body.append("<p>No saved reports. Make one with: run.py report --case ID</p>")
        else:
            body.append("<p>Each file is compared with the SHA-256 recorded in the report_created custody entry of its "
                        "report; a file that differs is not shown.</p>")
        for folder in folders:
            body += ["<section>", f"<h3>{esc(folder.name)}</h3>"]
            for name in REPORT_FILES:
                p = folder / name
                if p.is_file() and not is_link(p):
                    status = self.file_status(folder.name, name)[0]
                    body.append(button(self.token, f"reports/{folder.name}/{name}", f"{folder.name} {name}"))
                    body.append(f"<p>{esc(name)}: {esc(FILE_STATUS[status])}</p>")
            body.append("</section>")
        return page("Reports", body + ["</main>"])

    def _logged_files(self, rid):
        """({file name: {"sha256", "size"}}, None) from the one report_created entry of report rid, or (None, why)."""
        try:
            rows = self.case.custody.lines()
        except OSError:
            return None, "log_unreadable"
        found = [r["entry"] for r in rows if r["entry"] is not None and r["entry"].get("action") == "report_created"
                 and isinstance(r["entry"].get("detail"), dict) and r["entry"]["detail"].get("report_id") == rid]
        if not found:
            return None, "no_entry"
        if len(found) > 1:
            return None, "several_entries"
        entry = found[0]
        try:
            same = _entry_hash({k: v for k, v in entry.items() if k != "entry_hash"}) == entry.get("entry_hash")
        except (TypeError, ValueError):
            same = False
        files = entry["detail"].get("files")
        if not same:
            return None, "entry_changed"
        if not isinstance(files, dict):
            return None, "no_entry"
        return files, None

    def file_status(self, rid, name):
        """(status key, bytes or None) for one saved report file; the bytes are returned only when they match."""
        path = self.case.dir / "reports" / rid / name
        if path.stat().st_size > MAX_FILE:
            return "too_large", None
        blob = path.read_bytes()
        files, why = self._logged_files(rid)
        if why:
            return why, None
        info = files.get(name)
        if not isinstance(info, dict) or not isinstance(info.get("sha256"), str):
            return "not_logged", None
        if not hmac.compare_digest(hashlib.sha256(blob).hexdigest(), info["sha256"]):
            return "changed", None
        return "matches", blob

    def report_file(self, rid, name):
        """(bytes, content type), ("refused", status key) or None. Names come from fixed patterns only."""
        if name not in REPORT_FILES:
            return None
        folder = self.case.dir / "reports" / rid
        path = folder / name
        if is_link(self.case.dir / "reports") or is_link(folder) or is_link(path) or not path.is_file():
            return None
        status, blob = self.file_status(rid, name)
        if blob is None:
            return "refused", status
        return blob, REPORT_FILES[name]

    def refused_file(self, rid, name, status):
        text = f"{rid} {name} does not match its custody entry ({FILE_STATUS[status]}), so it is not shown."
        body = nav(self.token) + ["<main>", self._h1("File not shown"), f"<p>{esc(text)}</p>",
                                  "<p>The file in the case folder is left as it is. Check the custody log with: "
                                  "run.py custody verify --case ID</p>", "</main>"]
        return page("File not shown", body)

    def board(self):
        text = coverage.render_text(coverage.build_board(self.root))
        body = nav(self.token) + ["<main>", self._h1("Coverage Board"), f"<p>{esc(text, single_line=False)}</p>",
                                  "</main>"]
        return page("Coverage Board", body)

    def ask_form(self, answer=None):
        body = nav(self.token) + ["<main>", self._h1(f"Ask about case {self.case.case_id}"),
                                  "<p>The answer comes from the rule table and the guides (no AI). Your question is "
                                  "not shown again and not stored; the custody log records only the kind of question, "
                                  "the finding ids used and a fingerprint of the answer. Suggestions are text only.</p>",
                                  "<p>AI answers are not on this page. The optional, EXPERIMENTAL command run.py ask "
                                  "--ai-chat asks a model on this computer. Its answer can have a wrong meaning, also "
                                  "when every check passes: check it against the findings.</p>",
                                  f'<form method="post" action="/{self.token}/ask">',
                                  '<textarea name="question" rows="3" cols="80" maxlength="20000"></textarea>',
                                  '<button type="submit">Ask</button>', "</form>"]
        if answer is not None:
            body += ["<h2>Answer</h2>", "<section>"]
            body += [f'<p class="answer">{_html.escape(safe_parts(line), quote=True)}</p>' for line in answer["lines"]]
            body.append("</section>")
            if not answer["logged"]:
                body.append(f"<p>Warning: the question could not be logged in the custody log: "
                            f"{esc(answer['log_error'])}</p>")
        return page("Ask", body + ["</main>"], form_page=True)

    def ask(self, question):
        from ..helper.chat import ask
        return self.ask_form(ask(self.case, question, root=self.root))


def _close_gently(sock, wait=0.5, limit=1024 * 1024, until=None):
    """Say "no more data" and read what the client still sends (up to `limit` bytes, `wait` seconds per read, and never
    past the monotonic time `until`), so closing never resets the connection before the client has read the answer
    (for example after a 413)."""
    try:
        sock.shutdown(socket.SHUT_WR)
        sock.settimeout(wait)
        total = 0
        while total < limit and (until is None or time.monotonic() < until):
            chunk = sock.recv(65536)
            if not chunk:
                break
            total += len(chunk)
    except OSError:
        pass


def make_server(case, port=0, root=None, deadline=DEADLINE):
    """The server (not started) and its token. Binds to HOST only. `deadline`: seconds per connection."""
    root = case.root if root is None else root
    token = secrets.token_urlsafe(32)
    pages = Pages(case, root, token)
    tok = TOKEN_PART
    routes = [
        ("start", re.compile(rf"/{tok}/")),
        ("findings", re.compile(rf"/{tok}/findings")),
        ("finding", re.compile(rf"/{tok}/findings/({FINDING_ID})")),
        ("reports", re.compile(rf"/{tok}/reports")),
        ("report_file", re.compile(rf"/{tok}/reports/({REPORT_ID})/(report\.html|report\.pdf|honesty-notes\.json)")),
        ("scan", re.compile(rf"/{tok}/scan")),
        ("board", re.compile(rf"/{tok}/board")),
        ("ask", re.compile(rf"/{tok}/ask")),
    ]
    timeout, slots = min(TIMEOUT, deadline), threading.BoundedSemaphore(MAX_THREADS)
    secret = token.encode("ascii")

    class Handler(BaseHTTPRequestHandler):
        server_version = "ForensicsRE"
        sys_version = ""
        protocol_version = "HTTP/1.0"           # one request per connection
        route = "not_found"

        def setup(self):
            self.timeout = timeout
            self._until = time.monotonic() + deadline
            self._timer = threading.Timer(deadline, self._cut)       # total deadline for the whole connection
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

        # ----- logging: method, route name and status only -----------------------------------------------------
        def log_request(self, code="-", size="-"):
            method = self.command if self.command in ("GET", "POST") else "other"
            say(f"{method} {self.route} {code}")
            sys.stdout.flush()

        def log_error(self, *args):
            pass                                  # never prints the request line (it holds the token)

        def log_message(self, *args):
            pass

        # ----- responses ---------------------------------------------------------------------------------------
        def _send(self, code, body, ctype="text/html; charset=utf-8", csp=PAGE_CSP, form_page=False):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Security-Policy", csp)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "same-origin" if form_page else "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def send_error(self, code, message=None, explain=None):
            """One fixed body per status; never repeats anything from the request."""
            if self.route == "not_found" and code != 404:
                self.route = "error"
            self.close_connection = True
            text = MESSAGES.get(code, "Error.")
            body, _ = page(text, ["<main>", f"<h1>{esc(text)}</h1>", "</main>"])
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
            except (TimeoutError, socket.timeout):
                self.close_connection = True
            except (ConnectionError, OSError):
                self.close_connection = True

        # ----- checks ------------------------------------------------------------------------------------------
        def _host_ok(self):
            host = self.headers.get("Host")
            port = self.server.server_address[1]
            if not isinstance(host, str) or len(self.headers.get_all("Host") or []) != 1:
                return None
            for allowed in (f"127.0.0.1:{port}", f"localhost:{port}"):
                if host.lower() == allowed:
                    return host.lower()
            return None

        def _origin_ok(self, host):
            origin = self.headers.get("Origin")
            if origin is not None:
                return origin.lower() == f"http://{host}"
            referer = self.headers.get("Referer")
            return isinstance(referer, str) and referer.lower().startswith(f"http://{host}/")

        def _match(self):
            words = self.requestline.split()      # the raw target: parse_request() turns a leading // into /
            target = words[1] if len(words) == 3 else ""
            if len(target) > MAX_PATH:
                return None, None
            path = target.partition("?")[0]       # a GET form without fields sends a bare "?"; no page uses a query
            for name, rx in routes:
                m = rx.fullmatch(path)
                if m:
                    if not hmac.compare_digest(m.group(1).encode("ascii"), secret):
                        return None, None
                    return name, m.groups()[1:]
            return None, None

        # ----- dispatch ----------------------------------------------------------------------------------------
        def dispatch(self):
            host = self._host_ok()
            if host is None:
                self.route = "wrong_host"
                self.send_error(421)
                return
            name, groups = self._match()
            if name is None or (self.command == "POST" and name != "ask"):
                self.route = "not_found"
                self.send_error(404)
                return
            self.route = name
            if self.command == "POST":
                self._post_ask(host)
                return
            if name == "report_file":
                got = pages.report_file(*groups)
                if got is None:
                    self.route = "not_found"
                    self.send_error(404)
                    return
                if got[0] == "refused":
                    self.route = "report_refused"
                    body, _ = pages.refused_file(groups[0], groups[1], got[1])
                    self._send(409, body)
                    return
                blob, ctype = got
                self._send(200, blob, ctype=ctype, csp=FILE_CSP)
                return
            if name == "finding":
                built = pages.finding(groups[0])
            else:
                built = {"start": pages.start, "findings": pages.findings, "reports": pages.reports, "scan": pages.scan,
                         "board": pages.board, "ask": pages.ask_form}[name]()
            if built is None:
                self.route = "not_found"
                self.send_error(404)
                return
            body, form_page = built
            self._send(200, body, form_page=form_page)

        def _post_ask(self, host):
            if not self._origin_ok(host):
                self.route = "ask_forbidden"
                self.send_error(403)
                return
            if self.headers.get("Transfer-Encoding") is not None:
                self.send_error(400)
                return
            length = self.headers.get("Content-Length")
            if length is None:
                self.send_error(411)
                return
            if not length.isdigit():
                self.send_error(400)
                return
            if int(length) > MAX_BODY:
                self.send_error(413)
                return
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype != "application/x-www-form-urlencoded":
                self.send_error(400)
                return
            raw = self.rfile.read(int(length))
            try:
                fields = parse_qs(raw.decode("utf-8"), keep_blank_values=True, strict_parsing=False,
                                  max_num_fields=5)
            except (UnicodeDecodeError, ValueError):
                self.send_error(400)
                return
            question = fields.get("question")
            if not question or len(question) != 1:
                self.send_error(400)
                return
            body, form_page = pages.ask(question[0])
            self._send(200, body, form_page=form_page)

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        block_on_close = False
        allow_reuse_address = False               # never share the port with another program

        def server_bind(self):
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):          # Windows: no other socket may bind this port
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
            pass                                  # no traceback with request data on the terminal

    httpd = Server((HOST, port), Handler)
    return httpd, token


def serve(case, port=0, root=None, ready=None) -> int:
    """Run the server until Ctrl+C. Prints the full address (with the token) once."""
    httpd, token = make_server(case, port=port, root=root)
    real_port = httpd.server_address[1]
    say(f"Serving case {case.case_id} on this computer only. Open: http://{HOST}:{real_port}/{token}/")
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
    say("Stopped.")
    return 0
