"""Installed packages of a Debian or Ubuntu system against the distribution's own list (va-04, gap G58). Read only, offline, own code.

The list is Canonical's OVAL file (com.ubuntu.CODENAME.cve.oval.xml or .usn.oval.xml): for every entry it names the packages and the version in which
the fault is repaired. Analogy: the workshop's own list says from which serial number on the part was changed; we compare serial numbers.
This answers what a banner cannot: whether the repaired package is installed. It does not say whether the weakness can be reached here.
"""
from __future__ import annotations

import bz2
import re
import xml.etree.ElementTree as ET
from pathlib import Path

MAX_FILE = 600 * 1024 * 1024


# ------------------------------------------------------------------------------------------------ versions (Debian policy 5.6.12)
def _order(c: str) -> int:
    return -1 if c == "~" else 0 if c.isdigit() or not c else ord(c) if c.isalpha() else ord(c) + 256


def _part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        while i < len(a) and not a[i].isdigit() or j < len(b) and not b[j].isdigit():
            x, y = _order(a[i]) if i < len(a) else 0, _order(b[j]) if j < len(b) else 0
            if x != y:
                return -1 if x < y else 1
            i, j = i + 1, j + 1
        m, n = re.match(r"[0-9]*", a[i:])[0], re.match(r"[0-9]*", b[j:])[0]
        if int(m or 0) != int(n or 0):
            return -1 if int(m or 0) < int(n or 0) else 1
        i, j = i + len(m), j + len(n)
    return 0


def compare(a: str, b: str) -> int:
    def split(v):
        epoch, colon, rest = v.strip().partition(":")
        if not colon or not epoch.isdigit():
            epoch, rest = "0", v.strip()
        upstream, dash, revision = rest.rpartition("-")
        return int(epoch), upstream if dash else rest, revision if dash else ""
    x, y = split(a), split(b)
    return (x[0] > y[0]) - (x[0] < y[0]) or _part(x[1], y[1]) or _part(x[2], y[2])


# ------------------------------------------------------------------------------------------------ what is installed
def read_status(text: str) -> dict:
    """{package name: [(version, architecture, source)]} of the packages that are installed (/var/lib/dpkg/status)."""
    out = {}
    for block in re.split(r"\n[ \t]*\n", text.replace("\r\n", "\n")):
        fields = dict(re.findall(r"(?m)^([A-Za-z-]+):[ \t]*(.*)$", block))
        if fields.get("Status", "").split()[2:3] == ["installed"] and fields.get("Package") and fields.get("Version"):
            out.setdefault(fields["Package"], []).append((fields["Version"], fields.get("Architecture", ""), fields.get("Source", fields["Package"]).split()[0]))
    return out


def read_provided(text: str) -> dict:
    """{name: [(version of the package that provides it, architecture, source)]}: perl, for example, holds what libjson-pp-perl is elsewhere."""
    out = {}
    for block in re.split(r"\n[ \t]*\n", text.replace("\r\n", "\n")):
        fields = dict(re.findall(r"(?m)^([A-Za-z-]+):[ \t]*(.*)$", block))
        if fields.get("Status", "").split()[2:3] == ["installed"] and fields.get("Package") and fields.get("Version"):
            for part in filter(None, fields.get("Provides", "").split(",")):
                out.setdefault(part.split()[0].split(":")[0], []).append((fields["Version"], fields.get("Architecture", ""), fields.get("Source", fields["Package"]).split()[0]))
    return out


def read_release(text: str) -> dict:
    return {k: v.strip().strip('"') for k, v in re.findall(r"(?m)^([A-Z_]+)=(.*)$", text)}


# ------------------------------------------------------------------------------------------------ the list
def _tag(e) -> str:
    return e.tag.rpartition("}")[2]


def _tree(node) -> tuple:
    """("AND" or "OR", negate, [children]) with children like it, or ("test", negate, id), or ("part", ...) for another definition."""
    kids = []
    for c in node:
        negate = c.get("negate") == "true"
        if _tag(c) == "criteria":
            kids.append(_tree(c))
        elif _tag(c) == "criterion":
            kids.append(("test", negate, c.get("test_ref")))
        elif _tag(c) == "extend_definition":
            kids.append(("part", negate, c.get("definition_ref")))
    return node.get("operator", "AND"), node.get("negate") == "true", kids


def read_list(path) -> dict:
    """{"release", "as_of", "entries": [...], "tests": {...}} from an OVAL file (.xml or .xml.bz2)."""
    path = Path(path)
    names, states, objects, tests, entries, res = {}, {}, {}, {}, [], {"release": "", "as_of": ""}
    with (bz2.open(path) if path.suffix == ".bz2" else open(path, "rb")) as handle:
        handle = _Limited(handle)
        try:
            for _event, e in ET.iterparse(handle):
                tag = _tag(e)
                if tag == "timestamp" and not res["as_of"]:
                    res["as_of"] = (e.text or "")[:19]
                elif tag == "definition":
                    title = next((x.text for x in e.iter() if _tag(x) == "title"), "") or ""
                    if e.get("class") == "inventory":
                        found = re.search(r"\((\w+)\)", title)
                        res["release"] = found[1] if found else ""
                    else:
                        cves = [(x.text, x.get("priority"), x.get("cvss_score"), x.get("cvss_severity")) for x in e.iter() if _tag(x) == "cve"]
                        text = " ".join((next((x.text for x in e.iter() if _tag(x) == "description"), "") or "").split())
                        logic = next((x for x in e if _tag(x) == "criteria"), None)
                        entries.append({"title": title, "id": title.split(" ")[0], "cves": cves, "text": text.split(" Update Instructions:")[0][:400],
                                        "refs": [x.get("ref_id") for x in e.iter() if _tag(x) == "reference"], "pro": "Available with Ubuntu Pro" in text,
                                        "logic": _tree(logic) if logic is not None else None})
                    e.clear()
                elif tag == "dpkginfo_test":
                    refs = {_tag(x): x.get("object_ref") or x.get("state_ref") for x in e}
                    tests[e.get("id")] = ("package", refs.get("object"), refs.get("state"), e.get("comment", ""))
                elif tag in ("uname_test", "variable_test"):
                    refs = {_tag(x): x.get("object_ref") or x.get("state_ref") for x in e}
                    tests[e.get("id")] = ("kernel name" if tag == "uname_test" else "kernel version", None, refs.get("state"), e.get("comment", ""))
                elif tag == "dpkginfo_object":
                    name = next((x for x in e if _tag(x) == "name"), None)
                    objects[e.get("id")] = (name.get("var_ref"), name.text) if name is not None else (None, None)
                elif tag == "constant_variable":
                    names[e.get("id")] = [x.text for x in e if _tag(x) == "value"]
                elif tag in ("dpkginfo_state", "uname_state", "variable_state"):
                    states[e.get("id")] = [(_tag(x), x.get("operation", "equals"), x.text or "") for x in e]
        except ET.ParseError as exc:
            raise ValueError(f"{path.name} is not complete, valid XML ({exc})") from None
    if not entries:
        raise ValueError(f"{path.name} holds no vulnerability entries of the kind this tool reads (OVAL)")
    for ident, (kind, obj, state, comment) in list(tests.items()):
        var, text = objects.get(obj, (None, None))
        tests[ident] = {"kind": kind, "names": names.get(var, []) if var else [text] if text else [], "state": states.get(state), "has_state": state is not None, "comment": comment}
    return {**res, "entries": entries, "tests": tests}


class _Limited:
    def __init__(self, handle):
        self.handle, self.left = handle, MAX_FILE

    def read(self, n=-1):
        data = self.handle.read(n)
        self.left -= len(data)
        if self.left < 0:
            raise ValueError(f"the list is larger than {MAX_FILE >> 20} MiB unpacked")
        return data


# ------------------------------------------------------------------------------------------------ the comparison
class _Judge:
    """Answers True, False or None (not known) for every test, and remembers which packages made it true."""

    def __init__(self, tests: dict, packages: dict, kernel: str, provided: dict):
        self.tests, self.packages, self.kernel, self.provided, self.known = tests, packages, kernel, provided, {}
        found = {arch for _v, arch, _s in packages.get("dpkg", ())}            # dpkg itself always has the processor kind of the system
        self.machine = {"amd64": "x86_64", "arm64": "aarch64", "riscv64": "riscv64", "ppc64el": "ppc64le", "s390x": "s390x"}.get(found.pop()) if len(found) == 1 else None

    def test(self, ident) -> tuple:
        if ident not in self.known:
            self.known[ident] = self._test(self.tests.get(ident))
        return self.known[ident]

    def _test(self, test) -> tuple:
        if test is None or test["has_state"] and not test["state"]:
            return None, ()
        if test["kind"] == "package":
            hits = []
            for name in test["names"]:
                for version, _arch, source in self.packages.get(name, ()):
                    if not test["has_state"]:
                        hits.append((name, version, None, source))
                    elif len(test["state"]) != 1 or test["state"][0][:2] != ("evr", "less than"):
                        return None, ()
                    elif compare(version, test["state"][0][2]) < 0:
                        hits.append((name, version, test["state"][0][2], source))
                if not test["has_state"] and name not in self.packages:
                    hits += [(f"{name} (inside {source})", version, None, source) for version, _arch, source in self.provided.get(name, ())]
            return bool(hits), tuple(dict.fromkeys(hits))
        if test["kind"] == "kernel name":
            answers = []
            for field, operation, value in test["state"]:
                have = {"os_release": self.kernel, "machine_class": self.machine, "processor_type": self.machine}.get(field)
                if not have or operation not in ("pattern match", "equals"):
                    answers.append(None)
                    continue
                try:
                    answers.append(bool(re.search(value, have)) if operation == "pattern match" else value == have)
                except re.error:
                    answers.append(None)
            return (False if False in answers else None if None in answers else True), ()
        if not self.kernel or len(test["state"]) != 1:
            return None, ()
        _field, operation, value = test["state"][0]
        number = re.match(r"[\d.]+-\d+", self.kernel)
        if test["kind"] == "kernel version" and operation == "less than" and number:
            old = compare(number[0], value) < 0
            return old, ((f"kernel {self.kernel}", number[0], value.removeprefix("0:"), "linux"),) if old else ()
        return None, ()

    def logic(self, node) -> tuple:
        kind, negate, rest = node
        if kind == "test":
            answer, why = self.test(rest)
        elif kind == "part":
            answer, why = True, ()                              # "this release is installed": checked before, by the codename
        else:
            results = [self.logic(x) for x in rest]
            answers = [a for a, _ in results]
            if kind == "OR":
                answer = True if True in answers else None if None in answers else False
            else:
                answer = False if False in answers else None if None in answers else True
            why = tuple(dict.fromkeys(w for a, ws in results if a for w in ws)) if answer else ()
        return (not answer if negate and answer is not None else answer), why


def check(listed: dict, packages: dict, release: str, kernel: str = "", provided: dict | None = None) -> dict:
    """{"open": entries that fit the installed versions, "unknown": how many could not be decided, "checked": number of entries}"""
    if not listed["release"] or listed["release"] != release:
        raise ValueError(f"the list is for {listed['release'] or 'an unnamed release'}, the system is {release or 'not named'}; nothing was compared")
    judge, fits, unknown = _Judge(listed["tests"], packages, kernel, provided or {}), [], 0
    for entry in listed["entries"]:
        answer, why = judge.logic(entry["logic"]) if entry["logic"] else (None, ())
        if answer is None:
            unknown += 1
        elif answer:
            fits.append({**{k: v for k, v in entry.items() if k != "logic"}, "packages": why, "fix": any(w[2] for w in why)})
    return {"open": fits, "unknown": unknown, "checked": len(listed["entries"])}
