"""Which programs and versions a service names, also in free text such as "3.0.20-Debian" or "PHP/5.2.4-2ubuntu5.10" (vx-04, gap G58).

Analogy: reading the label on a bottle even when the shop has glued its own sticker over half of it. The number of the makers is kept, the addition of the
distribution is cut off. A range ("8.3.0 - 8.3.7") stays a range.
"""
from __future__ import annotations

import re

from . import cvedata

NUMBER = re.compile(r"\bv?(\d+(?:\.\d+)+(?:[a-z]\d*)?(?:-?(?:rc|beta|alpha)\d*)?(?:p\d+)?)(?![\w]*\.?X)", re.I)
RANGE = re.compile(r"^\s*(\d+(?:\.\d+)+) - (\d+(?:\.\d+)+)\s*$")
# programs named in the headers or the title of a web page
BESIDE = [("PHP", ("php", "php"), r"\bPHP/(\S+)"), ("OpenSSL", ("openssl", "openssl"), r"\bOpenSSL/(\S+)"), ("Apache Tomcat", ("apache", "tomcat"), r"\bApache Tomcat/(\S+)"),
          ("mod_ssl", ("mod_ssl", "mod_ssl"), r"\bmod_ssl/(1\.\S+|2\.[0-8]\.\S+-1\.3\S*)"), ("Python", ("python", "python"), r"\bPython/(\S+)"), ("Phusion Passenger", ("phusion", "passenger"), r"\bPassenger[/ ](\S+)")]
UNVERSIONED = {"distccd"}                                                   # "v1" is the version of its language, not of the program


def number(text: str) -> str:
    """The makers' version in a text, or a range "a - b", or ""."""
    both = RANGE.match(text or "")
    if both:
        return f"{both[1]} - {both[2]}"
    if re.search(r"\d\.X\b", text or ""):
        return ""                                                         # "3.X - 4.X"
    found = NUMBER.match((text or "").strip()) or re.fullmatch(r"v?(\d+)", (text or "").strip())
    return found[1] if found else ""


def programs(row: dict) -> list:
    """[(vendor, product, version, update)] of one open service: the program itself and what its web page names beside it."""
    out = []
    name = cvedata.PRODUCTS.get(row.get("product") or "")
    if name:
        version = "" if row["product"] in UNVERSIONED else number(row.get("version") or "")
        out.append((*name, *((version, "") if " - " in version else cvedata.split_version(version))))
    web = row.get("web") or {}
    headers = web.get("headers") or {}
    text = " ".join(str(x) for x in (row.get("extra") or "", row.get("greeting") or "", headers.get("server", ""), headers.get("x-powered-by", ""), web.get("title", "")))
    for _, product, rule in BESIDE:
        for version in dict.fromkeys(number(v) for v in re.findall(rule, text)):
            if version:
                out.append((*product, *cvedata.split_version(version)))
    return list(dict.fromkeys(out))


def better(names: list, row: dict) -> list:
    """CPE names that nmap gives, with the version from its text where the name has none or a shorter one, and programs it only names in the text."""
    read, out = programs(row), []
    for vendor, product, version, update in names:
        same = next((r for r in read if tuple(r[:2]) in cvedata.names(vendor, product)), None)
        if same and same[2] and (not version or same[2].startswith(version + ".")):
            version, update = same[2], same[3]
        out.append((vendor, product, version, update))
    groups = [g for vendor, product, *_ in names for g in cvedata.names(vendor, product)]
    return out + [r for r in read if tuple(r[:2]) not in groups]
