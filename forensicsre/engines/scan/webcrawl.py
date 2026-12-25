"""A walk through a web site and what its pages show (vx-09, gap G58). Only GET requests (and one TRACE), only on the given address and port.

Analogy: a careful visitor of an open house. They walk through every open door, read what hangs on the walls and note loose steps. They do not open drawers, do not fill in
papers, and stay away from doors with "delete", "reset" or "log out" on them. Only when asked (probe) they call a harmless made-up word into a room and listen whether it
comes back unchanged.
No form is ever sent with POST, no login, no password is guessed, no data is taken. Everything found here is a sign, not a confirmed weakness.
"""
from __future__ import annotations

import re
import secrets
import time
from html import unescape
from html.parser import HTMLParser
from urllib.parse import parse_qsl, quote, unquote, urlencode, urljoin, urlsplit

from .weblook import LISTS, NOWHERE, _ask, _cookies

# doors with such words are named in the report and not opened: a GET there may change something
ACTIONS = re.compile(r"(?i)(?:^|[^a-z])(?:log-?out|sign-?out|log-?off|de(?:lete|stroy|activate)|remove|reset|drop|truncate|purge|empty|clear|un-?install|re-?install|set-?up|create|add|edit|save|store|update|upload|import|export|rename|move|attach"
                     r"|toggle|capture|send|submit|post|vote|buy|order|pay|subscribe|shutdown|restart|reboot|kill|exec|run|backup|restore|enable|disable|approve|grant|revoke|lock|unlock|regist(?:er|ration)|manage)(?:$|[^a-z])")
PASSING = re.compile(r"(?i)^(?:token|.*sess(?:ion)?_?id|sid|phpsessid|phpmyadmin|csrf.*|nonce|_|t|time(?:stamp)?|rand|lang|convcharset|collation_connection|c|o)$")     # values that change without showing another page
FILES = re.compile(r"(?i)\.(?:pdf|zip|gz|tgz|bz2|7z|rar|exe|msi|iso|png|jpe?g|gif|ico|svg|webp|bmp|mp[34]|avi|mov|woff2?|ttf|eot|css|docx?|xlsx?|pptx?)$")
MAX_PAGE, MAX_LINKS = 512 << 10, 3000

# (name, pattern, CWE): texts of programs that stumbled
ERRORS = [
    ("PHP", r"<b>(?:Warning|Notice|Fatal error|Parse error|Deprecated)</b>:\s.{0,400}?\bon line\s*<b>\d+</b>", "CWE-209"), ("PHP", r"(?m)^(?:PHP )?(?:Warning|Fatal error|Parse error):\s.{0,300}? in /\S+ on line \d+", "CWE-209"),
    ("MySQL", r"You have an error in your SQL syntax|supplied argument is not a valid MySQL|mysql_(?:fetch|num|query)\w*\(\)|MySQL server version for the right syntax", "CWE-209"),
    ("PostgreSQL", r"pg_(?:query|exec)\(\)[^<]{0,80}ERROR|PG::SyntaxError|unterminated quoted string at or near", "CWE-209"), ("Oracle", r"\bORA-\d{5}\b", "CWE-209"),
    ("Microsoft SQL Server", r"Unclosed quotation mark after the character string|Microsoft OLE DB Provider for (?:SQL Server|ODBC)|\[SQL Server\]", "CWE-209"), ("SQLite", r"SQLite3?::(?:SQL)?Exception|near \"[^\"]{0,40}\": syntax error", "CWE-209"),
    ("Java", r"(?m)^\s*at [\w$.]+\([\w$]+\.java:\d+\)|<h1>HTTP Status 500", "CWE-209"), ("ASP.NET", r"Server Error in '[^']*' Application", "CWE-209"), ("Python", r"Traceback \(most recent call last\)", "CWE-209"),
    ("Perl", r"(?:Can't locate \S+\.pm in @INC|Software error:</h1>)", "CWE-209"), ("Ruby", r"\b(?:ActionView|ActiveRecord)::\w+Error\b", "CWE-209"),
]
DATABASE = {"MySQL", "PostgreSQL", "Oracle", "Microsoft SQL Server", "SQLite"}
INCLUDE = r"(?:include|require)(?:_once)?\([^)]{0,200}\)(?:[^<]|<[^<>]{0,120}>){0,160}?failed to open stream|Failed opening '[^']{0,200}' for inclusion"
SECRET = re.compile(r"(?i)pass(?:word|wd|phrase)?|pwd|pin|secret")       # values of a login: no marker is ever put there
# place: (what it is, pattern that the answer must hold, severity)
PLACES = {
    "/robots.txt": ("a list of places for search engines", r"(?im)^(?:user-agent|disallow)\s*:", "info"), "/phpinfo.php": ("all settings of PHP", r"<title>phpinfo\(\)", "medium"), "/info.php": ("all settings of PHP", r"<title>phpinfo\(\)", "medium"),
    "/test.php": ("all settings of PHP", r"<title>phpinfo\(\)", "medium"), "/phpinfo": ("all settings of PHP", r"<title>phpinfo\(\)", "medium"), "/.env": ("a file with settings and often passwords", r"(?m)^[A-Z][A-Z0-9_]+=", "high"),
    "/.svn/entries": ("the history of a Subversion folder", r"^(?:\d+\s|<\?xml)", "medium"), "/.hg/requires": ("the history of a Mercurial folder", r"(?m)^revlogv1|^store$", "medium"), "/.DS_Store": ("names of files, left by macOS", r"^\x00\x00\x00\x01Bud1", "low"),
    "/.htpasswd": ("names and password hashes", r"(?m)^[^:\s]+:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|[./0-9A-Za-z]{13}$)", "high"), "/WEB-INF/web.xml": ("the inner settings of a Java application", r"<web-app", "medium"), "/server-info": ("the settings of Apache", r"<title>Server Information", "medium"),
    "/phpMyAdmin/": ("the door to the database (phpMyAdmin)", r"(?i)<title>[^<]*phpMyAdmin", "low"), "/phpmyadmin/": ("the door to the database (phpMyAdmin)", r"(?i)<title>[^<]*phpMyAdmin", "low"), "/pma/": ("the door to the database (phpMyAdmin)", r"(?i)<title>[^<]*phpMyAdmin", "low"),
    "/adminer.php": ("the door to the database (Adminer)", r"(?i)<title>[^<]*Adminer", "low"), "/manager/html": ("the manager of Tomcat", r"(?i)tomcat.{0,40}manager|401 Unauthorized", "low"), "/wp-login.php": ("the login of WordPress", r"wp-submit", "info"),
    "/wp-config.php.bak": ("the settings of WordPress with the database password", r"DB_PASSWORD", "high"), "/config.php.bak": ("a copy of a settings file", r"<\?php", "high"), "/index.php.bak": ("a copy of a program", r"<\?php", "medium"), "/index.php~": ("a copy of a program", r"<\?php", "medium"),
    "/actuator": ("the inner view of a Spring application", r"\"_links\"", "medium"), "/elmah.axd": ("the error list of an ASP.NET application", r"Error Log for", "medium"), "/trace.axd": ("the trace of an ASP.NET application", r"Application Trace", "medium"),
    "/crossdomain.xml": ("the rule for Flash from other sites, open for all", r"<allow-access-from[^>]+domain=\"\*\"", "low"), "/phpMyAdmin/setup/": ("the set-up page of phpMyAdmin", r"(?i)phpMyAdmin.{0,20}setup", "medium"), "/doc/": ("a list of files", LISTS, "low"),
    "/test/": ("a list of files", LISTS, "low"), "/backup/": ("a list of files", LISTS, "medium"), "/uploads/": ("a list of files", LISTS, "low"), "/dav/": ("a list of files", LISTS, "low"), "/tmp/": ("a list of files", LISTS, "low"),
    "/icons/README": ("a file that Apache brings along", r"(?i)icons? ", "info"), "/cgi-bin/": ("a list of files", LISTS, "medium"), "/tikiwiki/": ("TikiWiki", r"(?i)tikiwiki", "info"), "/CHANGELOG.txt": ("the list of changes, which tells the version", r"(?i)^\s*(?:drupal|version|change)", "low"),
}
# programs that name themselves in a page: (product, vendor and product of the CVE list, pattern with the version, where: page or link)
PROGRAMS = [
    ("jQuery", ("jquery", "jquery"), r"(?i)jquery[-.@/](\d+\.\d+(?:\.\d+)?)(?:\.min|\.slim|\.pack|/jquery)?(?:\.js|\b)", "link"), ("jQuery", ("jquery", "jquery"), r"(?:jQuery (?:JavaScript Library )?v|jQuery )(\d+\.\d+(?:\.\d+)?)", "script"),
    ("jQuery UI", ("jqueryui", "jquery_ui"), r"(?i)jquery-ui[-.@/](\d+\.\d+(?:\.\d+)?)", "link"), ("Bootstrap", ("getbootstrap", "bootstrap"), r"(?i)bootstrap[-.@/](\d+\.\d+(?:\.\d+)?)", "link"), ("AngularJS", ("angularjs", "angular.js"), r"(?i)angular(?:js)?[-.@/](1\.\d+(?:\.\d+)?)", "link"),
    ("Moment.js", ("momentjs", "moment"), r"(?i)moment(?:\.js)?[-.@/](\d+\.\d+(?:\.\d+)?)", "link"), ("Lodash", ("lodash", "lodash"), r"(?i)lodash(?:\.js)?[-.@/](\d+\.\d+(?:\.\d+)?)", "link"), ("Prototype", ("prototypejs", "prototype"), r"(?i)prototype[-.@/](1\.\d+(?:\.\d+)?)", "link"),
    ("WordPress", ("wordpress", "wordpress"), r"(?i)<meta[^>]+generator[^>]+WordPress (\d+\.\d+(?:\.\d+)?)", "page"), ("Joomla", ("joomla", "joomla\\!"), r"(?i)<meta[^>]+generator[^>]+Joomla! (\d+\.\d+(?:\.\d+)?)", "page"),
    ("Drupal", ("drupal", "drupal"), r"(?i)<meta[^>]+generator[^>]+Drupal (\d+(?:\.\d+)*)", "page"), ("phpMyAdmin", ("phpmyadmin", "phpmyadmin"), r"(?i)<title>\s*phpMyAdmin (\d+\.\d+(?:\.\d+){0,2})", "page"),
    ("TWiki", ("twiki", "twiki"), r"(?i)TWiki(?:-| (?:version |release )?)(\d+\.\d+\.\d+)\b|TWiki version:?\s*(?:</?[^>]+>\s*)*(?:TWiki-)?(\d+\.\d+(?:\.\d+)?)", "page"), ("PHP", ("php", "php"), r"<title>phpinfo\(\).*?PHP Version (\d+\.\d+\.\d+)", "page"),
    ("Apache Tomcat", ("apache", "tomcat"), r"Apache Tomcat/(\d+\.\d+(?:\.\d+)?)", "page"), ("DVWA", None, r"Damn Vulnerable Web App(?:lication)? \(DVWA\) v(\d+\.\d+(?:\.\d+)?)", "page"), ("Mutillidae", None, r"(?i)mutillidae.{0,200}?Version:?\s*(\d+\.\d+(?:\.\d+)?)", "page"),
]
SERVER = [("Apache httpd", ("apache", "http_server"), r"\bApache/(\d+\.\d+(?:\.\d+)?)"), ("nginx", ("f5", "nginx"), r"\bnginx/(\d+\.\d+(?:\.\d+)?)"), ("PHP", ("php", "php"), r"\bPHP/(\d+\.\d+\.\d+)"), ("OpenSSL", ("openssl", "openssl"), r"\bOpenSSL/(\d+\.\d+\.\d+[a-z]*)"),
          ("mod_perl", ("apache", "mod_perl"), r"\bmod_perl/(\d+\.\d+(?:\.\d+)?)"), ("Apache Tomcat", ("apache", "tomcat"), r"\b(?:Apache-Coyote|Tomcat)/(\d+\.\d+\.\d+)")]


class _Page(HTMLParser):
    """Links, forms, scripts and remarks of one page."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.forms, self.scripts, self.remarks, self.base = [], [], [], [], ""

    def handle_starttag(self, tag, attrs):
        at = {k: v or "" for k, v in attrs}
        for key in ("href", "src", "background", "data"):
            if at.get(key) and not (tag == "base") and len(self.links) < MAX_LINKS:
                self.links.append((tag, at[key]))
        if tag == "base":
            self.base = at.get("href", "")
        elif tag == "meta" and at.get("http-equiv", "").lower() == "refresh" and (found := re.search(r"(?i)url\s*=\s*['\"]?([^'\"]+)", at.get("content", ""))):
            self.links.append((tag, found[1].strip()))
        elif tag == "script" and at.get("src"):
            self.scripts.append({"src": at["src"], "integrity": bool(at.get("integrity"))})
        elif tag == "form":
            self.forms.append({"action": at.get("action", ""), "method": at.get("method", "get").lower() or "get", "kind": at.get("enctype", ""), "fields": []})
        elif tag in ("input", "textarea", "select", "button") and self.forms and at.get("name"):
            self.forms[-1]["fields"].append({"name": at["name"][:200], "type": at.get("type", "text" if tag == "input" else tag).lower(), "value": at.get("value", "")[:500]})

    def handle_comment(self, data):
        if len(self.remarks) < 500:
            self.remarks.append(data[:2000])


def look_at(body: str) -> _Page:
    page = _Page()
    try:
        page.feed(body)
    except (AssertionError, ValueError, RecursionError):                     # odd markup: what was read until then counts
        pass
    return page


def clean(path: str) -> str:
    """A path that may stand in a request line."""
    parts = urlsplit(path)
    out = quote(unquote(parts.path, "latin-1"), safe="/~!$&'()*+,;=:@-._", encoding="latin-1") or "/"
    return out + ("?" + quote(parts.query, safe="/?~!$&'()*+,;=:@-._%[]") if parts.query else "")


class Walk:
    """All requests go through ask(): scope, pace, number and time are kept there."""

    def __init__(self, row: dict, name: str = "", per_second: float = 5.0, most: int = 200, seconds: float = 8.0, limit: float = 900.0, ask=_ask):
        self.row, self.name, self.gap, self.most, self.seconds, self.ask_, self.end = row, name, 1.0 / max(per_second, 0.1), most, seconds, ask, time.monotonic() + limit
        self.sent, self.last, self.problems, self.hosts = 0, 0.0, [], {row["address"], f"[{row['address']}]", name.lower()} - {""}
        self.port = row["port"]

    def ask(self, path: str, method: str = "GET") -> dict | None:
        if self.sent >= self.most * 4 or time.monotonic() > self.end:
            return None
        time.sleep(max(0.0, self.last + self.gap - time.monotonic()))
        self.last, self.sent = time.monotonic(), self.sent + 1
        try:
            return self.ask_(self.row, method, path, self.name, self.seconds)
        except (OSError, ValueError) as exc:
            self.problems.append(f"{path[:150]}: {exc or type(exc).__name__}")
            return None

    def inside(self, link: str, page: str) -> str | None:
        """The path of a link when it stays on this address and port; None for everything else."""
        whole = urljoin(f"{'https' if self.row['tls'] else 'http'}://{self.row['address']}:{self.port}{page}", link.strip())
        try:
            parts = urlsplit(whole)
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError:
            return None
        if parts.scheme != ("https" if self.row["tls"] else "http") or (parts.hostname or "").lower() not in {h.strip("[]") for h in self.hosts} or port != self.port:
            return None
        return clean(parts.path + ("?" + parts.query if parts.query else ""))


def signature(path: str) -> tuple:
    """Two addresses with the same signature show the same page, as far as one can see."""
    parts = urlsplit(path)
    return parts.path, tuple(sorted((k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if not PASSING.match(k)))


def crawl(walk: Walk, start: str = "/", places: bool = True, tell=lambda text: None) -> dict:
    """{"pages": [...], "left": [doors not opened], "files": [...], "outside": {...}}; every page keeps what the checks need."""
    out = {"pages": [], "left": {}, "files": set(), "outside": set(), "cut": False}
    nowhere = walk.ask(NOWHERE) or {"status": 0, "body": "", "headers": []}
    out["nowhere"] = nowhere
    work, seen, kinds, folders = [(clean(start), "the start", 0)], set(), {}, {}
    if places:
        for place, (what, rule, severity) in PLACES.items():
            got = walk.ask(place)
            if got and got["status"] in (200, 401) and re.search(rule, got["body"][:200_000]) and not (nowhere["status"] == 200 and got["body"] == nowhere["body"]):
                out.setdefault("places", []).append({"path": place, "what": what, "severity": severity, "status": got["status"]})
                if severity != "high" and not place.startswith("/."):
                    work.append((place, "a well-known place", 1))
                if place == "/robots.txt":
                    out["robots"] = re.findall(r"(?im)^\s*(?:dis)?allow\s*:\s*(/[^\s#]*)", got["body"])[:50]
                    work += [(clean(p), "named in robots.txt", 1) for p in out["robots"] if "*" not in p and "$" not in p and not ACTIONS.search(p.replace("_", "-"))]
    while work:
        path, origin, depth = work.pop(0)
        mark = signature(path)
        if mark in seen:
            continue
        seen.add(mark)
        kind = (mark[0], tuple(k for k, _ in mark[1]))
        kinds[kind] = kinds.get(kind, 0) + 1
        if kinds[kind] > 60:                                                 # the same page with ever new values (calendars, versions)
            out["cut"] = True
            continue
        if len(out["pages"]) >= walk.most:
            out["cut"] = True
            break
        folder = urlsplit(path).path.split("/")[1] if path.count("/") > 1 else ""
        if folders.get(folder, 0) >= max(30, walk.most // 4):                 # one application or folder may not use up the walk of all others
            out["cut"] = True
            continue
        folders[folder] = folders.get(folder, 0) + 1
        got = walk.ask(path)
        if got is None:
            if time.monotonic() > walk.end or walk.sent >= walk.most * 4:
                out["cut"] = True
                break
            continue
        page = look_at(got["body"])
        head = {}
        for k, v in got["headers"]:
            head.setdefault(k, v)
        links = [link for _, link in page.links] + ([head["location"]] if head.get("location") else [])
        base = walk.inside(page.base, path) if page.base else path
        out["pages"].append({"path": path, "from": origin, "status": got["status"], "head": head, "cookies": _cookies(got["headers"]), "body": got["body"], "page": page})
        if len(out["pages"]) % 25 == 0:
            tell(f"{len(out['pages'])} pages read, {len(work)} links waiting")
        if re.search(LISTS, got["body"][:20_000], re.I) and depth:           # a list of files: the list counts, its files and folders are not walked
            out["files"].update(urlsplit(t).path for _, link in page.links if (t := walk.inside(link, path)) and not t.endswith("/") and "?" not in t)
            continue
        for link in links:
            if link.startswith(("#", "javascript:", "mailto:", "data:", "tel:", "about:")):
                continue
            target = walk.inside(link, base or path)
            if target is None:
                host = urlsplit(urljoin("http://x/", link)).hostname
                if host and len(out["outside"]) < 500:
                    out["outside"].add(host)
            elif FILES.search(urlsplit(target).path):
                out["files"].add(urlsplit(target).path)
            elif ACTIONS.search(unquote(target).replace("_", "-")):
                out["left"].setdefault(target, path)
            elif depth < 12 and len(work) < 20_000:
                work.append((target, path, depth + 1))
    return out


# ------------------------------------------------------------------------------------------------ what the pages show
def _short(text: str, most: int = 160) -> str:
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]*>", "", text))).strip()[:most]


def errors(body: str) -> list:
    return [(name, _short(found[0])) for name, rule, _cwe in ERRORS if (found := re.search(rule, body, re.S))]


def components(pages: list) -> list:
    """[(product, vendor and product or None, version, path, where)], every one once."""
    out = {}
    for p in pages:
        head = " ".join(p["head"].get(k, "") for k in ("server", "x-powered-by"))
        rows = [(n, c, m[1], "named in the headers") for n, c, rule in SERVER if (m := re.search(rule, head))]
        script = "javascript" in p["head"].get("content-type", "") or urlsplit(p["path"]).path.endswith(".js")
        for name, cpe, rule, where in PROGRAMS:
            texts = [s["src"] for s in p["page"].scripts] if where == "link" else [p["body"][:MAX_PAGE]] if where == "script" and script or where == "page" and not script else []
            rows += [(name, cpe, next(g for g in m.groups() if g), {"link": "version in the name of a script", "script": "version in the script", "page": "named in the page"}[where]) for t in texts if (m := re.search(rule, t, re.S))]
        for name, cpe, version, where in rows:
            out.setdefault((name, version), (name, cpe, version, p["path"], where))
    return sorted(out.values(), key=lambda r: (r[0], r[2]))


def signs(walk: Walk, found: dict) -> dict:
    """{kind: [(place, what was seen)]}; every entry once per place."""
    out = {k: {} for k in ("error", "listing", "password", "csrf", "upload", "remark", "inner", "cookie", "foreign", "version")}
    for p in found["pages"]:
        path, body, page = p["path"], p["body"][:MAX_PAGE], p["page"]
        script = "javascript" in p["head"].get("content-type", "") or urlsplit(path).path.endswith(".js")
        where = urlsplit(path).path if len(path) > 120 else path
        for name, text in errors(body) if not script else ():
            out["error"].setdefault((where, name), text)
        if re.search(LISTS, body[:20_000], re.I):
            out["listing"].setdefault((urlsplit(path).path, ""), "a list of files")
        for form in page.forms:
            goal = walk.inside(form["action"], path) if form["action"] else path
            shown = urlsplit(goal).path if goal else form["action"][:100]
            names = [f["name"] for f in form["fields"]]
            label = f"{form['method'].upper()} {shown} ({', '.join(names[:8])})"
            if any(f["type"] == "password" for f in form["fields"]) and not walk.row["tls"] and (goal or form["action"].startswith("http:")):
                out["password"].setdefault((where, label), "a password field on a page without encryption")
            if form["method"] == "post" and not any(f["type"] == "hidden" and (re.search(r"(?i)csrf|xsrf|token|nonce|authenticity|__requestverification|__viewstate", f["name"]) or re.fullmatch(r"[0-9a-fA-F]{32,}|[\w+/=-]{40,}", f["value"])) for f in form["fields"]):
                out["csrf"].setdefault((label, ""), f"seen on {where}")
            if any(f["type"] == "file" for f in form["fields"]):
                out["upload"].setdefault((where, label), "a form that takes files")
        for text in page.remarks:
            if hit := re.search(r"(?i)\b(pass(?:word|wd)?|credentials?|secret|to-?do|fixme|debug|backdoor|api[ _-]?key)\b", text):
                out["remark"].setdefault((where, hit[1].lower()), "a remark in the source of the page holds this word")
        for address in re.findall(r"(?<![\d.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?!\d|\.\d)", body + " " + p["head"].get("location", "")):
            if address != walk.row["address"]:
                out["inner"].setdefault((where, address), "an address of an inner network")
        for c in p["cookies"]:
            lost = [n for n, ok in (("HttpOnly", c["httponly"]), ("SameSite", c["samesite"]), ("Secure", c["secure"] or not walk.row["tls"])) if not ok]
            if lost:
                out["cookie"].setdefault((c["name"], ""), f"without {', '.join(lost)}; first set at {where}")
        for s in page.scripts:
            host = urlsplit(urljoin(f"http://{walk.row['address']}/", s["src"])).hostname
            if host and host not in walk.hosts and not s["integrity"]:
                out["foreign"].setdefault((s["src"][:150], ""), f"a program from {host} without a check value (integrity), on {where}")
    return {k: [(" ".join(x for x in key if x), text) for key, text in rows.items()] for k, rows in out.items()}


# ------------------------------------------------------------------------------------------------ harmless markers (only with probe)
def questions(walk: Walk, found: dict) -> list:
    """[(path, {name: value})] of every page with values in its address, and of every GET form; each set of names once."""
    out = {}
    for p in found["pages"]:
        parts = urlsplit(p["path"])
        values = dict(parse_qsl(parts.query, keep_blank_values=True))
        if values:
            # the same program with another value of "page" is another page: the first 25 are asked one by one
            out.setdefault((parts.path, tuple(sorted((k, v if re.fullmatch(r"(?i)page|p|module|action|view|file|topic", k) else "") for k, v in values.items()))), (parts.path, values))
        for form in p["page"].forms:
            goal = walk.inside(form["action"], p["path"]) if form["action"] else parts.path
            if form["method"] != "get" or goal is None or ACTIONS.search(unquote(goal).replace("_", "-")) or any(f["type"] == "password" for f in form["fields"]):
                continue
            goal = urlsplit(goal)
            values = {**dict(parse_qsl(goal.query, keep_blank_values=True)), **{f["name"]: f["value"] for f in form["fields"] if f["type"] not in ("file",)}}
            if values and not ACTIONS.search(" ".join(v for v in values.values())):
                out.setdefault((goal.path, tuple(sorted((k, "") for k in values))), (goal.path, values))
    return list(out.values())


GOES = re.compile(r"(?i)^(?:.*url|redirect.*|return.*|next|goto|dest(?:ination)?|continue|target|forward.*|link|out)$")


def probe(walk: Walk, found: dict, tell=lambda text: None, most: int = 150) -> dict:
    """Puts a harmless made-up word into one value at a time and compares with the page before."""
    out, count, asked = {"text": [], "database": [], "include": [], "away": [], "error": [], "asked": 0, "left": 0}, 0, set()
    before = {signature(p["path"]): p["body"] for p in found["pages"]}
    for path, values in questions(walk, found):
        plain = clean(path + "?" + urlencode(values))
        for name in values:
            if PASSING.match(name) or SECRET.search(name) or (path, name, tuple(sorted(values)) if not re.fullmatch(r"(?i)page|p|module|view|file|topic", name) else name) in asked and len(values) == 1:
                continue
            asked.add((path, name, tuple(sorted(values)) if not re.fullmatch(r"(?i)page|p|module|view|file|topic", name) else name))
            if count >= most:
                out["left"] += 1
                continue
            count += 1
            word = "fre" + secrets.token_hex(4)
            marker = f"{word}'\"<q>"
            got = walk.ask(path + "?" + urlencode({**values, name: marker}))
            if got is None:
                continue
            body, label = got["body"], f"{path} ({name})"
            old = before.get(signature(plain))
            if old is None:
                first = walk.ask(plain)
                old = before[signature(plain)] = first["body"] if first else ""
            kind = next((v for k, v in got["headers"] if k == "content-type"), "text/html")
            if f"{word}'\"<q>" in body or f"{word}\\'\\\"<q>" in body:
                if "html" in kind:
                    out["text"].append((label, "comes back with < > and quotes unchanged" if marker in body else "comes back with < > unchanged, quotes get a backslash"))
            elif f"{word}'\"" in body and re.search(rf"<[^<>]*\"[^\"<>]*{word}'\"", body):
                out["text"].append((label, "comes back inside a tag with the quote unchanged"))
            new = [(n, t) for n, t in errors(body) if n not in {n for n, _ in errors(old)}]
            if re.search(INCLUDE, body, re.S) and not re.search(INCLUDE, old, re.S):
                out["include"].append((label, _short(re.search(INCLUDE, body, re.S)[0])))
                new = [x for x in new if x[0] != "PHP"]
            for n, t in new:
                out["database" if n in DATABASE else "error"].append((label, f"{n}: {t}"))
            if GOES.match(name) and count < most:
                count += 1
                got = walk.ask(path + "?" + urlencode({**values, name: "http://forensicsre.invalid/"}))
                goal = next((v for k, v in (got or {"headers": []})["headers"] if k == "location"), "")
                again = re.search(r"(?i)<meta[^>]+refresh[^>]+forensicsre\.invalid", got["body"]) if got else None
                if goal.startswith("http://forensicsre.invalid") or again:
                    out["away"].append((label, "sends the visitor to any address that stands in the link"))
            if count % 25 == 0:
                tell(f"{count} values asked")
    out["asked"] = count
    for kind in ("text", "database", "include", "away", "error"):          # one line per place and kind
        out[kind] = list(dict(reversed(out[kind])).items())[::-1]
    return out


def trace(walk: Walk) -> bool | None:
    """Does the server send a request back word by word (TRACE)?"""
    got = walk.ask("/forensicsre-trace", "TRACE")
    return None if got is None else got["status"] == 200 and "TRACE /forensicsre-trace" in got["body"]
