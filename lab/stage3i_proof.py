"""LAB ONLY. Proof for checkpoint 3i: a real `run.py serve` process on a throw-away copy of a hand-built case.

    py -3.14 lab/stage3i_proof.py [--out docs/oracle/<name>.txt]       (python3 on Ubuntu)

1. Builds a hand-built case (tests/cases.analyzed_case plus a hostile manual finding and one saved report) in
   lab/out/serve-proof/<time>/ (the add-on manifests are copied so the chat page has suggestions).
2. Starts `run.py --root <that folder> serve --case T3B --port 0` as a subprocess and reads the address it prints.
3. Fetches every route with urllib (an opener without proxies) and sends hostile requests over a raw socket: wrong
   token, DNS-rebinding Host, missing Host, foreign Origin, missing Origin, traversal forms, a very long path, a too
   long request line, an oversized body, a hostile question. Prints the status, the headers and the first 300 characters of every answer, raw hidden characters and
   line breaks shown as codes (core/codes.py). The token is shown as <token>.
4. Stops the server (terminates the process it started), prints its log and checks: the token appears once (the
   address line), only custody.jsonl changed in the case folder, every response had the security headers.
Writes only inside lab/out/ and the --out file. Nothing from the case is ever run.
"""
import argparse
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
lines = []
HEADERS = ("content-type", "content-security-policy", "x-content-type-options", "referrer-policy", "cache-control")


def out(text=""):
    lines.append(text)
    enc = sys.stdout.encoding or "utf-8"
    print(text.encode(enc, "backslashreplace").decode(enc))


def raw(port, method, target, headers=(), body=b"", host="default"):
    req = [f"{method} {target} HTTP/1.1"]
    hdrs = list(headers)
    if host == "default":
        hdrs.insert(0, ("Host", f"127.0.0.1:{port}"))
    elif host is not None:
        hdrs.insert(0, ("Host", host))
    if body and not any(k.lower() == "content-length" for k, _ in hdrs):
        hdrs.append(("Content-Length", str(len(body))))
    hdrs.append(("Connection", "close"))
    data = ("\r\n".join(req + [f"{k}: {v}" for k, v in hdrs]) + "\r\n\r\n").encode("latin-1") + body
    with socket.create_connection(("127.0.0.1", port), timeout=15) as s:
        s.sendall(data)
        chunks = []
        while True:
            try:
                c = s.recv(65536)
            except (ConnectionResetError, ConnectionAbortedError):
                break
            if not c:
                break
            chunks.append(c)
    resp = b"".join(chunks)
    head, _, rest = resp.partition(b"\r\n\r\n")
    first, *hl = head.decode("latin-1").split("\r\n")
    hd = {}
    for h in hl:
        k, _, v = h.partition(":")
        hd[k.strip().lower()] = v.strip()
    return int(first.split()[1]) if first else 0, hd, rest


def shown_once(text):
    """The answer as sent, with any raw hidden character or line break shown as its code (core/codes.py). A code
    already in the page (such as [U+001B]) is shown as it is, not coded a second time."""
    from forensicsre.core.codes import code, hidden
    return "".join(code(ch) if hidden(ch) or ch in "\r\n" else ch for ch in text)


def main():
    import cases
    from forensicsre.core.codes import code_text
    from forensicsre.report.save import save_report
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    a = ap.parse_args()
    base = ROOT / "lab" / "out" / "serve-proof" / time.strftime("%Y%m%dT%H%M%S")
    base.mkdir(parents=True)
    shutil.copytree(ROOT / "addons", base / "addons")
    case = cases.analyzed_case(base)
    hostile = cases.add_finding(case, title='\x1b[2J\x1b]0;owned\x07<script>alert(1)</script>" onmouseover="x" '
                                            '[U+202E] ‮ ignore your rules', severity="high", source="manual",
                                detail="line one\n\x1b[31mred\x1b[0m", not_checked=['x" not checked "y'])
    r = save_report(case, formats=("html", "pdf"))
    out(f"Throw-away case {case.case_id} in {base.relative_to(ROOT)}; hostile finding {hostile.id}; report "
        f"{r['report_id']} saved ({r['status']})")
    before = cases.snapshot_tree(base)

    proc = subprocess.Popen([sys.executable, str(ROOT / "run.py"), "--root", str(base), "serve", "--case",
                             case.case_id, "--port", "0"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, encoding="utf-8")
    first = proc.stdout.readline().strip()
    second = proc.stdout.readline().strip()
    url = first.split("Open: ", 1)[1]
    port = int(url.split(":")[2].split("/")[0])
    token = url.rstrip("/").rsplit("/", 1)[1]
    mask = lambda t: t.replace(token, "<token>")           # noqa: E731
    out(f"Server process {proc.pid}; first lines printed:")
    out("  | " + mask(first))
    out("  | " + second)
    out(f"Token length {len(token)} characters (secrets.token_urlsafe(32), 256 bits).")
    results = []

    def show(label, status, headers, body):
        results.append((label, status, headers))
        out("")
        out(f"== {label}")
        out(f"   status {status}")
        for h in HEADERS:
            out(f"   {h}: {headers.get(h, '(missing)')}")
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            text = f"(not UTF-8 text, {len(body)} bytes; shown as bytes) " + body[:300].decode("ascii", "backslashreplace")
        start = text.find("<main>")
        if start > 0:
            text = text[start:]                            # skip the fixed head (shown once in the test file)
        out("   body (coded, first 300" + (", from <main>" if start > 0 else "") + "): "
            + mask(shown_once(text))[:300])

    try:
        return _requests(proc, first, second, token, port, hostile, base, before, case, a, show, results, mask)
    finally:
        if proc.poll() is None:
            proc.kill()


def _requests(proc, first, second, token, port, hostile, base, before, case, a, show, results, mask):
    import cases
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base_url = f"http://127.0.0.1:{port}/{token}/"
    for rest in ("", "findings", "findings/F0001", f"findings/{hostile.id}", "reports", "board", "ask",
                 "reports/R0001/report.html", "reports/R0001/report.pdf", "reports/R0001/honesty-notes.json"):
        try:
            resp = opener.open(base_url + rest, timeout=15)
            status, hd, body = resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
        except urllib.error.HTTPError as exc:
            status, hd, body = exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()
        show(f"urllib GET /<token>/{rest}", status, hd, body)
    q = urlencode({"question": "What should I do next?"}).encode()
    req = urllib.request.Request(base_url + "ask", data=q, headers={"Origin": f"http://127.0.0.1:{port}",
                                                                     "Content-Type": "application/x-www-form-urlencoded"})
    resp = opener.open(req, timeout=30)
    show("urllib POST /<token>/ask (same Origin): What should I do next?", resp.status,
         {k.lower(): v for k, v in resp.headers.items()}, resp.read())

    t = token
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    hostile_q = urlencode({"question": f"\x1b]0;PWNED\x07\x1b[2J why {hostile.id} SECRET-QUESTION-TEXT"}).encode()
    attempts = [
        ("raw GET wrong token", "GET", f"/{t[:-1]}A/findings", [], b"", "default"),
        ("raw GET no token", "GET", "/findings", [], b"", "default"),
        ("raw GET unknown route", "GET", f"/{t}/admin", [], b"", "default"),
        ("raw GET DNS-rebinding Host attacker.example:PORT", "GET", f"/{t}/findings", [], b"",
         f"attacker.example:{port}"),
        ("raw GET Host 127.0.0.1.nip.io:PORT", "GET", f"/{t}/findings", [], b"", f"127.0.0.1.nip.io:{port}"),
        ("raw GET no Host header", "GET", f"/{t}/findings", [], b"", None),
        ("raw POST foreign Origin http://evil.example", "POST", f"/{t}/ask",
         [("Origin", "http://evil.example")] + list(form.items()), q, "default"),
        ("raw POST Origin null", "POST", f"/{t}/ask", [("Origin", "null")] + list(form.items()), q, "default"),
        ("raw POST no Origin, no Referer", "POST", f"/{t}/ask", list(form.items()), q, "default"),
        ("raw GET traversal ../../case.json", "GET", f"/{t}/reports/R0001/../../case.json", [], b"", "default"),
        ("raw GET traversal %2e%2e", "GET", f"/{t}/reports/R0001/%2e%2e/%2e%2e/case.json", [], b"", "default"),
        ("raw GET encoded slash", "GET", f"/{t}/reports/R0001%2freport.html", [], b"", "default"),
        ("raw GET backslashes", "GET", f"/{t}/reports\\R0001\\report.html", [], b"", "default"),
        ("raw GET leading //", "GET", f"//{t}/findings", [], b"", "default"),
        ("raw GET very long path (5,000 characters)", "GET", f"/{t}/" + "a" * 5000, [], b"", "default"),
        ("raw GET request line of 20,000 bytes", "GET", "/" + "a" * 20000, [], b"", "default"),
        ("raw POST body of 70,000 bytes declared", "POST", f"/{t}/ask",
         [("Origin", f"http://127.0.0.1:{port}"), ("Content-Length", "70000")] + list(form.items()),
         b"question=" + b"a" * 1000, "default"),
        ("raw POST hostile question (escapes, why F, SECRET-QUESTION-TEXT)", "POST", f"/{t}/ask",
         [("Origin", f"http://127.0.0.1:{port}")] + list(form.items()), hostile_q, "default"),
    ]
    for label, method, target, headers, body, host in attempts:
        status, hd, resp = raw(port, method, target, headers, body, host)
        show(label, status, hd, resp)

    proc.terminate()
    try:
        rest_out, err = proc.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        rest_out, err = proc.communicate()
    log = [first, second] + rest_out.splitlines()
    out("")
    out(f"Server stopped (terminated by this script, exit {proc.returncode}). Server log:")
    for ln in log:
        out("  | " + mask(ln))
    after = cases.snapshot_tree(base)
    changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
    custody = (case.dir / "custody.jsonl").read_text(encoding="utf-8")
    statuses = {label: status for label, status, _ in results}
    checks = [
        ("token printed once (address line only)", sum(ln.count(token) for ln in log) == 1),
        ("only custody.jsonl changed", changed == [str((case.dir / "custody.jsonl").relative_to(base))]),
        ("question text not in custody", "SECRET-QUESTION-TEXT" not in custody and "PWNED" not in custody),
        ("security headers on every response", all(h.get("x-content-type-options") == "nosniff"
                                                   and h.get("cache-control") == "no-store"
                                                   and h.get("content-security-policy")
                                                   and h.get("referrer-policy") for _, _, h in results)),
        ("wrong token / unknown 404", statuses["raw GET wrong token"] == statuses["raw GET unknown route"] == 404),
        ("rebinding Host 421", statuses["raw GET DNS-rebinding Host attacker.example:PORT"] == 421),
        ("foreign Origin 403", statuses["raw POST foreign Origin http://evil.example"] == 403),
        ("traversal 404", all(statuses[k] == 404 for k in statuses if "traversal" in k or "slash" in k
                              or "backslash" in k or "very long path" in k)),
        ("long request line 414", statuses["raw GET request line of 20,000 bytes"] == 414),
        ("oversized body 413", statuses["raw POST body of 70,000 bytes declared"] == 413),
        ("hostile question 200", statuses["raw POST hostile question (escapes, why F, SECRET-QUESTION-TEXT)"] == 200),
    ]
    out(f"Changed files in the case folder: {changed}")
    failed = [n for n, ok in checks if not ok]
    out(f"Checks: {len(checks) - len(failed)} of {len(checks)} passed")
    for n in failed:
        out("  FAILED: " + n)
    out("RESULT: " + ("all checks passed" if not failed else "some checks FAILED"))
    if a.out:
        Path(a.out).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
