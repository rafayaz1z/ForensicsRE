"""LAB ONLY (va-19): our web facts against nmap's http scripts.   python3 lab/oracle_web.py PORT..."""
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import services, weblook  # noqa: E402

for port in map(int, sys.argv[1:]):
    row = {"address": "127.0.0.1", **services.look("127.0.0.1", port)}
    web = weblook.read(row)
    out = subprocess.run(["nmap", "-Pn", "-n", "-sV", "--version-light", "-p", str(port), "--script", "http-title,http-headers,http-methods,http-git,http-cookie-flags,http-ls,http-security-headers", "--script-args", "http-methods.url-path=/,http.useragent=lab", "127.0.0.1"],
                         capture_output=True, text=True).stdout
    head = dict((k.lower(), v) for k, v in re.findall(r"(?m)^\|\s{3}([\w-]+): (.*)$", out[out.find("http-headers:"):out.find("(Request type")]))
    methods = re.search(r"Supported Methods: (.+)", out)
    title = re.search(r"http-title: (.+)", out)
    rows = {"server": (web["server"], head.get("server", "")), "headers": (sorted(k for k in web["headers"] if k not in ("date", "connection")), sorted(k for k in head if k not in ("date", "connection"))),
            "title": (web["title"], title[1].strip() if title else ""), "methods": (sorted(web.get("methods", [])), sorted(methods[1].split()) if methods else []), "git": ("/.git/HEAD" in web["open_places"], ".git/" in out),
            "listing of /": ("/" in web["listing"], "http-ls" in out)}
    for what, (ours, theirs) in rows.items():
        print(port, what, "EQUAL" if ours == theirs else "DIFFERENT", ours, "" if ours == theirs else f"| nmap {theirs}")
