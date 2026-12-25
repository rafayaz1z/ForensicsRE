"""What a web server shows to everybody (va-19, gap G58): headers, start page, folder lists, a few well-known places. Ordinary GET and OPTIONS requests only.

Analogy: walking along a shop window and reading what is written there; no handle is tried. Fixed requests, at most nine per port; nothing is sent in forms, no names, no passwords.
Links and redirects are read, never followed. Standard library only.
"""
from __future__ import annotations

import re
import socket
import ssl
import time

MAX_HEAD, MAX_BODY = 32 << 10, 64 << 10
PLACES = {"/icons/": "list", "/images/": "list", "/files/": "list", "/.git/HEAD": r"^ref: refs/|^[0-9a-f]{40}\s*$", "/server-status": r"Apache Server Status|Apache Status", "/nginx_status": r"^Active connections: \d+"}
NOWHERE = "/forensicsre-page-that-does-not-exist"
LISTS = r"<title>\s*(?:Index of /|Directory listing for /|[^<]{0,60} - /</title>)|<h1>Index of /"
DEFAULT = [("nginx", r"<title>Welcome to nginx"), ("Apache on Ubuntu or Debian", r"<title>Apache2 (?:Ubuntu|Debian) Default Page"), ("Apache", r"<h1>It works!</h1>"), ("Microsoft IIS", r"<title>IIS Windows"),
           ("Apache Tomcat", r"<title>Apache Tomcat/"), ("lighttpd", r"<title>Welcome page</title>.*lighttpd")]


def _ask(row: dict, method: str, path: str, name: str, seconds: float) -> dict:
    """One request; {"status", "headers": [(name, value)], "body"}"""
    host = name or (f"[{row['address']}]" if ":" in row["address"] else row["address"])
    raw, end = b"", time.monotonic() + seconds
    with socket.create_connection((row["address"], row["port"]), seconds) as link:
        if row["tls"]:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
            context.set_ciphers("ALL:@SECLEVEL=0")
            link = context.wrap_socket(link, server_hostname=name or None)
        with link:
            link.sendall(f"{method} {path} HTTP/1.1\r\nHost: {host}:{row['port']}\r\nUser-Agent: ForensicsRE\r\nAccept: */*\r\n{'Authorization: Basic ' + row['login'] + chr(13) + chr(10) if row.get('login') else ''}Connection: close\r\n\r\n".encode("ascii"))
            while time.monotonic() < end and len(raw) < MAX_HEAD + MAX_BODY:
                link.settimeout(max(0.05, end - time.monotonic()))
                try:
                    part = link.recv(65536)
                except (TimeoutError, ssl.SSLError, ConnectionError):
                    break
                if not part:
                    break
                raw += part
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head[:MAX_HEAD].decode("latin-1").split("\r\n")
    first = re.match(r"HTTP/\d(?:\.\d)? (\d{3})", lines[0])
    if not first:
        raise ValueError("the answer is not HTTP")
    headers = [(k.strip().lower(), v.strip()[:1000]) for k, colon, v in (x.partition(":") for x in lines[1:100]) if colon]
    if any(k == "transfer-encoding" and "chunked" in v.lower() for k, v in headers):
        body = re.sub(rb"(?:^|\r\n)[0-9a-fA-F]{1,8}(?:;[^\r\n]*)?\r\n", b"", body)
    return {"status": int(first[1]), "headers": headers, "body": body[:MAX_BODY].decode("utf-8", "replace")}


def _cookies(headers: list) -> list:
    out = []
    for key, value in headers:
        if key == "set-cookie":
            parts = [p.strip() for p in value.split(";")]
            marks = {p.split("=")[0].lower() for p in parts[1:]}
            out.append({"name": parts[0].split("=")[0][:100], "secure": "secure" in marks, "httponly": "httponly" in marks, "samesite": "samesite" in marks})
    return out


def read(row: dict, seconds: float = 3.0) -> dict:
    name = row.get("name", "")
    first = _ask(row, "GET", "/", name, seconds)
    last = {}
    for key, value in first["headers"]:
        last.setdefault(key, value)
    cookies, https = _cookies(first["headers"]), bool(row["tls"])
    title = re.search(r"(?is)<title[^>]*>\s*(.{0,200}?)\s*</title>", first["body"])
    out = {"https": https, "status": first["status"], "title": title[1] if title else "", "server": last.get("server", ""), "headers": dict(last), "missing": [], "listing": [], "open_places": [],
           "to_https": first["status"] in (301, 302, 303, 307, 308) and last.get("location", "").lower().startswith("https://"),
           "default_page": next((n for n, rule in DEFAULT if re.search(rule, first["body"], re.S)), ""), "cookies_open": [c["name"] for c in cookies if https and not c["secure"]], "cookies_script": [c["name"] for c in cookies if not c["httponly"]]}
    if first["status"] == 200:                                             # for a redirect or an error page these headers matter less
        policy = last.get("content-security-policy", "")
        wanted = {"content-security-policy": policy, "x-content-type-options": last.get("x-content-type-options", "").lower() == "nosniff", "x-frame-options": last.get("x-frame-options") or "frame-ancestors" in policy,
                  "referrer-policy": last.get("referrer-policy", "")}
        out["missing"] = [k for k, v in wanted.items() if not v]
    if https:
        age = re.search(r"(?i)max-age=\"?(\d+)", last.get("strict-transport-security", ""))
        out["hsts_days"] = int(age[1]) // 86400 if age else 0
    out["product_version"] = next((v for v in (last.get(k, "") for k in ("server", "x-powered-by", "x-aspnet-version")) if re.search(r"\d+\.\d", v)), "")
    if re.search(LISTS, first["body"], re.I):
        out["listing"].append("/")
    silent = []

    def more(method, path):                                                # one silent page must not lose the other results
        try:
            return _ask(row, method, path, name, seconds)
        except (OSError, ValueError):
            silent.append(path if method == "GET" else f"{method} {path}")
            return {"status": 0, "headers": [], "body": ""}
    nowhere = more("GET", NOWHERE)
    for path, rule in PLACES.items():
        got = more("GET", path)
        if got["status"] != 200 or nowhere["status"] == 200 and got["body"] == nowhere["body"]:
            continue
        if rule == "list":
            if re.search(LISTS, got["body"], re.I):
                out["listing"].append(path)
        elif re.search(rule, got["body"]):
            out["open_places"].append(path)
    allow = dict(reversed(more("OPTIONS", "/")["headers"])).get("allow")
    if allow is not None:
        out["methods"] = [m.strip().upper() for m in allow.split(",") if m.strip()]
    out["no_answer"] = silent
    return out
