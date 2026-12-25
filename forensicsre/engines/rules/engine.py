"""Rule engine: our own pattern rules, compiled once, matched on bytes and features.

Analogy: a rule is a "wanted poster". It lists clues (strings to look
for, or facts such as "imports VirtualAllocEx") and a condition that says
how many clues must be seen before we say "this matches".

A rule has:
  strings    named clues: plain text, hex bytes with wildcards, or regex
  condition  a short expression, for example
             "2 of ($cmd*) and filesize < 5MB and not $mz at 0"
             "import(\"VirtualAllocEx\") and import(\"WriteProcessMemory\")"

Features are facts supplied by the caller (for example the import list
from the PE parser). The engine does not know what they mean; it only
checks them. A feature the caller did not supply is "not available": it
counts as false and is reported, so a rule never fires on missing data.

Bad rules fail loudly when they are loaded (RuleError). Bad input data
never makes matching crash. Full format: docs/RULE_FORMAT.md.
"""
from __future__ import annotations

import fnmatch
import json
import re
import time
from pathlib import Path

from . import regex
from .regex import TimeOver

FORMAT = "forensicsre-rules/1"
MAX_SCAN = 512 * 1024 * 1024       # bytes searched per file
PART = 64 * 1024 * 1024            # a larger file is searched part by part (G9)
OVERLAP = 64 * 1024                # each part sees this much of its neighbours: longer matches across a border are missed
MAX_OFFSETS = 1000                 # offsets kept per string (counts stop here too)
TIME_LIMIT = 10.0
TAKE_OVER = True                   # rx-30: parts of one repeated byte take over the matches of an earlier such part
MAX_JUMP = 1024                    # longest [n-m] jump allowed in hex strings
MAX_CONDITION = 4000
MAX_STRINGS_PER_RULE = 256
MAX_REGEX = 1000

SEVERITIES = ("info", "low", "medium", "high", "critical")
CONFIDENCES = ("low", "medium", "high")
SCOPES = ("any", "pe", "elf", "file")
RULE_KEYS = {"id", "title", "description", "severity", "confidence", "attack", "tags", "scope",
             "strings", "condition", "references", "author", "not_checked", "alone_is_enough", "notes"}
STRING_KEYS = {"text", "hex", "regex", "nocase", "ascii", "wide", "dotall", "fullword", "required"}
MAX_WINDOW = 4096                  # longest match allowed for a regex with "required" text
KEYWORDS = {"and", "or", "not", "any", "all", "none", "of", "them", "at", "in", "filesize", "true", "false"}
_ID_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,100}$")
_ATTACK_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
_STRING_ID_RE = re.compile(r"^\$[A-Za-z0-9_]{1,64}$")
# A group that contains + or * and is itself repeated, e.g. (a+)+ : can take forever.
_NESTED_QUANTIFIER = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*[+*{]")


class RuleError(ValueError):
    """A rule or rule file is invalid. Raised at load time, never while matching."""


# --- string compilation ---------------------------------------------------------------

def _byte_class(values) -> str:
    return "[" + "".join(f"\\x{v:02x}" for v in values) + "]"


def compile_hex(text: str) -> bytes:
    """Hex string -> bytes regex. Supports:
       4D 5A     exact bytes          ??   any byte
       4?  ?D    half-byte wildcards  [2-8] [4] jump of n to m (or exactly n) bytes
       ( 4D | 5A 90 )  alternatives
    """
    s = re.sub(r"\s+", "", text)
    out, i, fixed, depth = [], 0, 0, 0
    while i < len(s):
        c = s[i]
        if c == "[":
            j = s.find("]", i)
            if j == -1:
                raise RuleError(f"hex string: '[' without ']' in {text!r}")
            m = re.fullmatch(r"(\d+)(?:-(\d+))?", s[i + 1:j])
            if not m:
                raise RuleError(f"hex string: bad jump [{s[i + 1:j]}] (use [n] or [n-m])")
            lo = int(m.group(1))
            hi = int(m.group(2)) if m.group(2) is not None else lo
            if hi < lo or hi > MAX_JUMP:
                raise RuleError(f"hex string: jump [{lo}-{hi}] must have lo <= hi <= {MAX_JUMP}")
            out.append(f".{{{lo},{hi}}}")
            i = j + 1
        elif c == "(":
            out.append("(?:")
            depth += 1
            i += 1
        elif c == "|":
            if depth == 0:
                raise RuleError("hex string: '|' is only allowed inside ( )")
            out.append("|")
            i += 1
        elif c == ")":
            if depth == 0:
                raise RuleError("hex string: ')' without '('")
            out.append(")")
            depth -= 1
            i += 1
        else:
            pair = s[i:i + 2]
            if len(pair) < 2:
                raise RuleError(f"hex string: odd number of hex digits in {text!r}")
            hi_n, lo_n = pair[0], pair[1]
            hexd = "0123456789abcdefABCDEF"
            if pair == "??":
                out.append(".")
            elif hi_n == "?" and lo_n in hexd:
                out.append(_byte_class(h * 16 + int(lo_n, 16) for h in range(16)))
                fixed += 1  # half a byte is fixed: enough to stop "match everything"
            elif lo_n == "?" and hi_n in hexd:
                out.append(_byte_class(int(hi_n, 16) * 16 + l for l in range(16)))
                fixed += 1
            elif hi_n in hexd and lo_n in hexd:
                out.append(f"\\x{int(pair, 16):02x}")
                fixed += 1
            else:
                raise RuleError(f"hex string: '{pair}' is not a hex byte or wildcard")
            i += 2
    if depth:
        raise RuleError("hex string: '(' without ')'")
    if fixed == 0:
        raise RuleError(f"hex string {text!r} needs at least one fixed byte")
    return "".join(out).encode("ascii")


def _literal(data: bytes) -> str:
    return "".join(f"\\x{b:02x}" for b in data)


# Whole word ("fullword", G6 6d-2): the text must not touch an ASCII letter or digit on either side. Any other
# byte (space, '_', '.', '/', '-', punctuation, a non-ASCII byte) or the start or end of the data is a boundary.
# For the UTF-16 form the neighbour is a 2-byte character: letter or digit followed by a zero byte.
# The pattern below is the exact definition (used by the regex search and the tests); the engine searches it
# with bytes.find and checks the neighbours (fullword_scan), which gives the same matches.
_FW_SIDES = {False: ("(?<![0-9A-Za-z])", "(?![0-9A-Za-z])"),
             True: ("(?<![0-9A-Za-z]\\x00)", "(?![0-9A-Za-z]\\x00)")}
_FW_PART = re.compile(rb"\(\?<!\[0-9A-Za-z\](\\x00)?\)((?:\\x[0-9a-f]{2})+)\(\?!\[0-9A-Za-z\](\\x00)?\)")
_ALNUM = frozenset(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")


def _read_regex(sid: str, pattern: bytes):
    """Our own reader (regex.py) checks every pattern; nothing of Python's private parser is used (G22)."""
    try:
        return regex.read(pattern)
    except regex.RegexRefused as exc:
        raise RuleError(f"string {sid}: invalid pattern ({exc})") from None


def _byte(value: int) -> bytes:
    return b"\\x%02x" % value


def _wide_regex(sid: str, node) -> bytes:
    """UTF-16LE form of a simple regex: every character it matches becomes that character plus a zero byte.

    Only plain building blocks are allowed: single characters, [classes] of single characters and ranges,
    '.', groups, alternatives, bounded or unbounded repetition, and look-behind. Anything else (\\d, \\w,
    \\b, ^, $, look-ahead) is refused, so the conversion can never guess.
    """
    kind = node[0]
    if kind == "char":
        return _byte(node[1]) + b"\\x00"
    if kind == "any":
        return b".\\x00"
    if kind in ("set", "not"):
        if not node[2]:
            raise RuleError(f"string {sid}: 'wide' regexes may use only plain characters and ranges in [ ] (not \\d, \\w or \\s)")
        return b"[" + (b"^" if kind == "not" else b"") + b"".join(map(_byte, sorted(node[1]))) + b"]\\x00"
    if kind == "cat":
        return b"".join(_wide_regex(sid, x) for x in node[1])
    if kind == "alt":
        return b"(?:" + b"|".join(_wide_regex(sid, x) for x in node[1]) + b")"
    if kind == "group":
        return b"(?:" + _wide_regex(sid, node[1]) + b")"
    if kind == "rep":
        _, sub, low, high, lazy = node
        return b"(?:" + _wide_regex(sid, sub) + b")" + (b"{%d,}" % low if high is None else b"{%d,%d}" % (low, high)) + (b"?" if lazy else b"")
    if kind == "look" and not node[1]:
        return (b"(?<!" if node[2] else b"(?<=") + _wide_regex(sid, node[3]) + b")"
    raise RuleError(f"string {sid}: 'wide' regexes cannot use look-ahead, ^, $ or \\b (only characters, [ ], '.', groups, "
                    f"alternatives, repetition and look-behind)")


def _no_lookahead(sid: str, node):
    """For 'required': refuse anything that looks past the end of a match (look-ahead, \\b, $ ...)."""
    kind = node[0]
    if kind == "at" or kind == "look" and node[1]:
        raise RuleError(f"string {sid}: a regex with 'required' text cannot use anchors, \\b or look-ahead")
    if kind in ("cat", "alt"):
        for part in node[1]:
            _no_lookahead(sid, part)
    elif kind in ("group", "rep", "look"):
        _no_lookahead(sid, node[3] if kind == "look" else node[1])


def _required_plan(sid: str, required, tree, full_pattern: bytes, flags: int, ascii_: bool, wide: bool):
    """Check the 'required' text and return (anchors, width) for the window search.

    The text must appear as plain characters at the top level of the regex (not inside a group, an
    alternative or a repetition), so EVERY match contains it: that is what makes the window search give the
    same matches as searching the whole file. The longest possible match must be known and short.
    """
    if not isinstance(required, str) or not required:
        raise RuleError(f"string {sid}: required must be a non-empty text")
    want = required.encode("utf-8")
    nocase = bool(flags & re.IGNORECASE)
    fold = (lambda b: b.lower()) if nocase else (lambda b: b)
    run, found = b"", False
    for node in tree[1]:
        if node[0] == "char":
            run += bytes([node[1]])
            if fold(want) in fold(run):
                found = True
                break
        else:
            run = b""
    if not found:
        raise RuleError(f"string {sid}: required text {required!r} must appear as plain characters in every "
                        f"match (at the top level of the regex, not in a group, alternative or repetition)")
    full = _read_regex(sid, full_pattern)
    _no_lookahead(sid, full)
    width = regex.width(full)[1]
    if width > MAX_WINDOW:
        raise RuleError(f"string {sid}: a regex with 'required' text needs a known longest match of at most "
                        f"{MAX_WINDOW} bytes (use {{n,m}} instead of + or *)")
    anchors = ([fold(want)] if ascii_ else []) + ([fold(required.encode("utf-16-le"))] if wide else [])
    return anchors, width


def compile_string(sid: str, spec: dict):
    """Return (pattern bytes, flags) for one string definition."""
    return compile_string_plan(sid, spec)[0]


def compile_string_plan(sid: str, spec: dict):
    """Return ((pattern bytes, flags), window plan or None) for one string definition."""
    if not isinstance(spec, dict):
        raise RuleError(f"string {sid}: must be an object such as {{\"text\": \"...\"}}")
    unknown = set(spec) - STRING_KEYS
    if unknown:
        raise RuleError(f"string {sid}: unknown option(s) {sorted(unknown)}")
    kinds = [k for k in ("text", "hex", "regex") if k in spec]
    if len(kinds) != 1:
        raise RuleError(f"string {sid}: give exactly one of text, hex or regex")
    kind = kinds[0]
    value = spec[kind]
    if not isinstance(value, str) or not value:
        raise RuleError(f"string {sid}: {kind} must be a non-empty text")
    fullword = spec.get("fullword", False)
    if not isinstance(fullword, bool):
        raise RuleError(f"string {sid}: fullword must be true or false")
    if fullword and kind != "text":
        raise RuleError(f"string {sid}: fullword applies to text strings only")
    if "required" in spec and kind != "regex":
        raise RuleError(f"string {sid}: required applies to regex strings only")
    plan = None
    flags = re.DOTALL
    if kind == "text":
        if spec.get("nocase"):
            flags |= re.IGNORECASE
        raw = value.encode("utf-8")
        forms = []

        def form(data: bytes, wide: bool) -> str:
            if not fullword:
                return _literal(data)
            left, right = _FW_SIDES[wide]
            return left + _literal(data) + right

        if spec.get("ascii", True):
            forms.append(form(raw, False))
        if spec.get("wide", False):
            forms.append(form(value.encode("utf-16-le"), True))
        if not forms:
            raise RuleError(f"string {sid}: ascii and wide cannot both be false")
        pattern = ("(?:" + "|".join(forms) + ")" if len(forms) > 1 else forms[0]).encode("ascii")
    elif kind == "hex":
        if any(spec.get(o) for o in ("nocase", "wide")):
            raise RuleError(f"string {sid}: nocase and wide do not apply to hex strings")
        pattern = compile_hex(value)
    else:
        if len(value) > MAX_REGEX:
            raise RuleError(f"string {sid}: regex longer than {MAX_REGEX} characters")
        if _NESTED_QUANTIFIER.search(value):
            raise RuleError(f"string {sid}: nested repetition such as (a+)+ is not allowed (can hang)")
        if spec.get("nocase"):
            flags |= re.IGNORECASE
        if not spec.get("dotall", False):
            flags &= ~re.DOTALL
        pattern = value.encode("utf-8")
        wide, ascii_ = bool(spec.get("wide", False)), bool(spec.get("ascii", True))
        if wide or "required" in spec:
            if not (wide or ascii_):
                raise RuleError(f"string {sid}: ascii and wide cannot both be false")
            tree = _read_regex(sid, pattern)
            if wide:   # 6d-2: also the UTF-16LE form; a plain regex without "wide" is kept exactly as before
                forms = ([pattern] if ascii_ else []) + [_wide_regex(sid, tree)]
                pattern = forms[0] if len(forms) == 1 else b"(?:" + b"|".join(forms) + b")"
            if "required" in spec:
                plan = _required_plan(sid, spec["required"], tree, pattern, flags, ascii_, wide)
    try:
        regex.Matcher(pattern, flags)
    except regex.RegexRefused as exc:
        raise RuleError(f"string {sid}: invalid pattern ({exc})") from None
    return (pattern, flags), plan


# --- condition language ----------------------------------------------------------------

_TOKEN = re.compile(r"""
    (?P<ws>\s+)
  | (?P<num>0x[0-9a-fA-F]+|\d+(?:\.\d+)?)(?P<unit>KB|MB|GB)?
  | (?P<str>"(?:[^"\\]|\\.)*")
  | (?P<sref>\$[A-Za-z0-9_]+\*?)
  | (?P<cnt>\#[A-Za-z0-9_]+)
  | (?P<op><=|>=|==|!=|<|>|\.\.|\(|\)|,)
  | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
""", re.VERBOSE)
_UNITS = {None: 1, "KB": 1024, "MB": 1024 ** 2, "GB": 1024 ** 3}
_CMP = {"<": lambda a, b: a < b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b,
        ">=": lambda a, b: a >= b, "==": lambda a, b: a == b, "!=": lambda a, b: a != b}


def _tokenize(text: str) -> list:
    tokens, pos = [], 0
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise RuleError(f"condition: unexpected character {text[pos]!r} at position {pos}")
        pos = m.end()
        kind = m.lastgroup if m.lastgroup != "unit" else "num"
        if kind == "ws":
            continue
        if kind == "num":
            raw = m.group("num")
            value = float(raw) if "." in raw else int(raw, 0)
            tokens.append(("num", value * _UNITS[m.group("unit")]))
        elif kind == "str":
            tokens.append(("str", json.loads(m.group("str"))))
        elif kind == "ident" and m.group("ident") in KEYWORDS:
            tokens.append(("kw", m.group("ident")))
        else:
            tokens.append((kind, m.group(kind)))
    tokens.append(("end", None))
    return tokens


class _Parser:
    """Recursive descent: or -> and -> not -> primary."""

    def __init__(self, text: str, string_ids: list):
        self.t = _tokenize(text)
        self.i = 0
        self.ids = string_ids
        self.used = set()

    def peek(self, k=0):
        return self.t[min(self.i + k, len(self.t) - 1)]

    def take(self, kind=None, value=None):
        tok = self.peek()
        if (kind and tok[0] != kind) or (value is not None and tok[1] != value):
            want = value or kind
            raise RuleError(f"condition: expected {want!r} but found {tok[1]!r}")
        self.i += 1
        return tok

    def parse(self):
        node = self.expr()
        if self.peek()[0] != "end":
            raise RuleError(f"condition: unexpected {self.peek()[1]!r} after the end of the expression")
        return node

    def expr(self):
        node = self.and_expr()
        while self.peek() == ("kw", "or"):
            self.take()
            node = ("or", node, self.and_expr())
        return node

    def and_expr(self):
        node = self.not_expr()
        while self.peek() == ("kw", "and"):
            self.take()
            node = ("and", node, self.not_expr())
        return node

    def not_expr(self):
        if self.peek() == ("kw", "not"):
            self.take()
            return ("not", self.not_expr())
        return self.primary()

    def number(self):
        return self.take("num")[1]

    def cmp_op(self):
        tok = self.take("op")
        if tok[1] not in _CMP:
            raise RuleError(f"condition: expected a comparison (<, <=, >, >=, ==, !=), found {tok[1]!r}")
        return tok[1]

    def string_ref(self, name):
        if name not in self.ids:
            raise RuleError(f"condition: string {name} is not defined in this rule")
        self.used.add(name)
        return name

    def feature_call(self):
        name = self.take("ident")[1]
        self.take("op", "(")
        arg = self.take("str")[1]
        self.take("op", ")")
        return ("feat", name, arg.lower())

    def set_items(self):
        if self.peek() == ("kw", "them"):
            self.take()
            if not self.ids:
                raise RuleError("condition: 'them' used but the rule has no strings")
            self.used.update(self.ids)
            return [("str", s) for s in self.ids]
        self.take("op", "(")
        items = []
        while True:
            tok = self.peek()
            if tok[0] == "sref" and tok[1].endswith("*"):
                self.take()
                prefix = tok[1][:-1]
                found = [s for s in self.ids if s.startswith(prefix)]
                if not found:
                    raise RuleError(f"condition: {tok[1]} matches no string in this rule")
                self.used.update(found)
                items += [("str", s) for s in found]
            elif tok[0] == "sref":
                self.take()
                items.append(("str", self.string_ref(tok[1])))
            elif tok[0] == "ident" and self.peek(1) == ("op", "("):
                items.append(self.feature_call())
            else:
                raise RuleError(f"condition: expected a string or feature inside ( ), found {tok[1]!r}")
            if self.peek() == ("op", ","):
                self.take()
                continue
            self.take("op", ")")
            return items

    def primary(self):
        tok = self.peek()
        kind, value = tok
        if tok == ("op", "("):
            self.take()
            node = self.expr()
            self.take("op", ")")
            return node
        if tok in (("kw", "true"), ("kw", "false")):
            self.take()
            return ("bool", value == "true")
        if (kind == "num" or tok in (("kw", "any"), ("kw", "all"), ("kw", "none"))) and self.peek(1) == ("kw", "of"):
            self.take()
            self.take("kw", "of")
            items = self.set_items()
            if kind == "num":
                if not isinstance(value, int) or value < 0:
                    raise RuleError("condition: 'N of' needs a whole number")
                if value > len(items):
                    raise RuleError(f"condition: '{value} of' but the set has only {len(items)} items")
            return ("of", value, items)
        if kind == "sref":
            if value.endswith("*"):
                raise RuleError(f"condition: wildcard {value} is only allowed inside 'of ( ... )'")
            self.take()
            sid = self.string_ref(value)
            if self.peek() == ("kw", "at"):
                self.take()
                return ("str_at", sid, self.number())
            if self.peek() == ("kw", "in"):
                self.take()
                self.take("op", "(")
                lo = self.number()
                self.take("op", "..")
                hi = self.number()
                self.take("op", ")")
                return ("str_in", sid, lo, hi)
            return ("str", sid)
        if kind == "cnt":
            self.take()
            sid = self.string_ref("$" + value[1:])
            op = self.cmp_op()
            return ("count", sid, op, self.number())
        if tok == ("kw", "filesize"):
            self.take()
            op = self.cmp_op()
            return ("filesize", op, self.number())
        if kind == "ident":
            if self.peek(1) == ("op", "("):
                return self.feature_call()
            self.take()
            op = self.cmp_op()
            return ("numfeat", value, op, self.number())
        raise RuleError(f"condition: unexpected {value!r}")


def compile_condition(text: str, string_ids: list):
    if not isinstance(text, str) or not text.strip():
        raise RuleError("condition must be a non-empty text")
    if len(text) > MAX_CONDITION:
        raise RuleError(f"condition longer than {MAX_CONDITION} characters")
    parser = _Parser(text, string_ids)
    return parser.parse(), parser.used


# --- rule compilation ----------------------------------------------------------------------

class _Rule:
    __slots__ = ("meta", "strings", "ast", "scope", "origin")


def _compile_rule(raw: dict, patterns: dict, origin: str) -> _Rule:
    if not isinstance(raw, dict):
        raise RuleError("each rule must be an object")
    rid = raw.get("id")
    where = f"rule {rid!r} ({origin})"
    try:
        if not isinstance(rid, str) or not _ID_RE.match(rid):
            raise RuleError("id must be 1-100 letters, digits, '_', '.' or '-'")
        unknown = set(raw) - RULE_KEYS
        if unknown:
            raise RuleError(f"unknown field(s) {sorted(unknown)}")
        if not isinstance(raw.get("notes", ""), str):      # for the rule writer; never part of a match
            raise RuleError("'notes' must be a text")
        for key in ("title", "condition"):
            if not isinstance(raw.get(key), str) or not raw[key].strip():
                raise RuleError(f"'{key}' is required")
        severity = raw.get("severity", "info")
        confidence = raw.get("confidence", "medium")
        if severity not in SEVERITIES:
            raise RuleError(f"severity must be one of {SEVERITIES}")
        if confidence not in CONFIDENCES:
            raise RuleError(f"confidence must be one of {CONFIDENCES}")
        attack = raw.get("attack", [])
        if not isinstance(attack, list) or not all(isinstance(a, str) and _ATTACK_RE.match(a) for a in attack):
            raise RuleError("attack must be a list of technique IDs such as T1055 or T1055.001")
        scope = raw.get("scope", ["any"])
        if not isinstance(scope, list) or not scope or not all(s in SCOPES for s in scope):
            raise RuleError(f"scope must be a list using {SCOPES}")
        for key in ("tags", "references", "not_checked"):
            value = raw.get(key, [])
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise RuleError(f"'{key}' must be a list of texts")
        alone = raw.get("alone_is_enough", False)
        if not isinstance(alone, bool):
            raise RuleError("'alone_is_enough' must be true or false")
        if alone and severity not in ("high", "critical"):
            raise RuleError("'alone_is_enough' is only allowed on high or critical rules")
        strings = raw.get("strings", {})
        if not isinstance(strings, dict):
            raise RuleError("'strings' must be an object such as {\"$a\": {\"text\": \"...\"}}")
        if len(strings) > MAX_STRINGS_PER_RULE:
            raise RuleError(f"more than {MAX_STRINGS_PER_RULE} strings")
        keys = {}
        for sid, spec in strings.items():
            if not _STRING_ID_RE.match(sid):
                raise RuleError(f"string id {sid!r} must look like $name")
            key, plan = compile_string_plan(sid, spec)
            if plan is not None or key not in patterns:
                patterns[key] = plan          # a window plan never changes results, so any rule may supply it
            keys[sid] = key
        ast, _used = compile_condition(raw["condition"], list(strings))
    except RuleError as exc:
        raise RuleError(f"{where}: {exc}") from None

    rule = _Rule()
    rule.meta = {
        "id": rid, "title": raw["title"].strip(), "description": raw.get("description", ""),
        "severity": severity, "confidence": confidence, "attack": list(attack),
        "tags": list(raw.get("tags", [])), "references": list(raw.get("references", [])),
        "not_checked": list(raw.get("not_checked", [])),
        "alone_is_enough": alone,
    }
    rule.strings = keys
    rule.ast = ast
    rule.scope = set(scope)
    rule.origin = origin
    return rule


# --- searching -------------------------------------------------------------------------
# Plain text (and hex without wildcards) is compiled to byte escapes such as \x53\x65, sometimes as
# "(?:form1|form2)" for the plain and the wide form. Python's regex engine cannot use its fast literal
# search for these when they ignore case or have two forms, so it tries every byte position (gap G16).
# Such patterns are searched with bytes.find instead, which gives the same matches (checked by
# tests/test_g16_fast_search.py against the regex search). Real regexes and wildcard hex keep the regex.

_ESCAPED = rb"(?:\\x[0-9a-f]{2})+"
_PLAIN_BODY = re.compile(_ESCAPED + rb"(?:\|" + _ESCAPED + rb")*")


def literal_forms(pattern: bytes, flags: int):
    """The literal forms of a plain-text pattern, in alternation order; None for a real regex.

    With IGNORECASE the forms are lower-cased (bytes.lower changes only A-Z, the same ASCII-only
    case folding the regex engine uses for bytes patterns).
    """
    body = pattern
    if body.startswith(b"(?:") and body.endswith(b")"):
        body = body[3:-1]
    if not _PLAIN_BODY.fullmatch(body):
        return None
    forms = [bytes.fromhex(part.replace(b"\\x", b"").decode("ascii")) for part in body.split(b"|")]
    return [f.lower() for f in forms] if flags & re.IGNORECASE else forms


def fullword_forms(pattern: bytes, flags: int):
    """For a whole-word text pattern: [(form, wide), ...] in alternation order; None for anything else.

    Recognises exactly the patterns compile_string makes with fullword=true. With IGNORECASE the forms are
    lower-cased, as in literal_forms.
    """
    body = pattern
    if body.startswith(b"(?:") and body.endswith(b")"):
        body = body[3:-1]
    forms = []
    for part in body.split(b"|"):
        m = _FW_PART.fullmatch(part)
        if not m or m.group(1) != m.group(3):
            return None
        form = bytes.fromhex(m.group(2).replace(b"\\x", b"").decode("ascii"))
        forms.append((form.lower() if flags & re.IGNORECASE else form, m.group(1) is not None))
    return forms


def _whole_word(view: bytes, i: int, size: int, wide: bool) -> bool:
    """True if view[i:i+size] does not touch a letter or digit (see _FW_SIDES)."""
    j = i + size
    if wide:
        return not (i >= 2 and view[i - 1] == 0 and view[i - 2] in _ALNUM) and \
            not (j + 2 <= len(view) and view[j + 1] == 0 and view[j] in _ALNUM)
    return not (i >= 1 and view[i - 1] in _ALNUM) and not (j < len(view) and view[j] in _ALNUM)


def fullword_scan(forms: list, haystack: bytes, view: bytes):
    """Same result as regex_scan for a whole-word pattern: bytes.find, then a neighbour check.

    A rejected hit does not use up any bytes, so the search goes on one byte later, as the regex engine does.
    Otherwise like find_scan: leftmost match first, no overlaps, the earlier form wins at the same start.
    """
    def next_hit(k, start):
        form, wide = forms[k]
        i = haystack.find(form, start)
        while i != -1 and not _whole_word(view, i, len(form), wide):
            i = haystack.find(form, i + 1)
        return i

    offsets, first, pos = [], None, 0
    nxt = [next_hit(k, 0) for k in range(len(forms))]
    while len(offsets) < MAX_OFFSETS:
        best, best_k = -1, -1
        for k in range(len(forms)):
            if nxt[k] != -1 and nxt[k] < pos:
                nxt[k] = next_hit(k, pos)
            if nxt[k] != -1 and (best == -1 or nxt[k] < best):
                best, best_k = nxt[k], k
        if best == -1:
            break
        size = len(forms[best_k][0])
        if first is None:
            first = view[best:best + size][:64]
        offsets.append(best)
        pos = best + size
    return offsets, first


def window_scan(compiled, anchors: list, width: int, haystack: bytes, view: bytes, check=lambda: None):
    """Same result as regex_scan for a regex whose every match contains one of the anchors ('required').

    Find each anchor with bytes.find (fast), then run the regex only in the window around it: a match of at
    most `width` bytes that contains the anchor at h lies inside [h + len(anchor) - width, h + width).
    Overlapping windows are joined, so every match lies inside exactly one window, and the regex is run
    window by window in file order (a look-behind still sees the bytes before the window, verified by the tests). The checks in _required_plan forbid anything that looks past a match.
    """
    n, spans = len(view), []
    for anchor in anchors:
        i = haystack.find(anchor)
        while i != -1:
            spans.append((max(0, i + len(anchor) - width), min(n, i + width)))
            i = haystack.find(anchor, i + 1)
    spans.sort()
    offsets, first, cur = [], None, None
    for lo, hi in spans + [(n + 1, n + 1)]:          # the sentinel flushes the last window
        if cur is not None and lo <= cur[1]:
            cur = (cur[0], max(cur[1], hi))
            continue
        if cur is not None:
            for a, b in compiled.scan(view, MAX_OFFSETS - len(offsets), cur[0], cur[1], check):
                if first is None:
                    first = view[a:b][:64]
                offsets.append(a)
            if len(offsets) >= MAX_OFFSETS:
                return offsets, first
            check()
        cur = (lo, hi)
    return offsets, first


def regex_scan(compiled, view: bytes, check=lambda: None):
    """Offsets of non-overlapping matches (at most MAX_OFFSETS) and the first match's bytes."""
    spans = compiled.scan(view, MAX_OFFSETS, check=check)
    return [a for a, _ in spans], view[spans[0][0]:spans[0][1]][:64] if spans else None


def find_scan(forms: list, haystack: bytes, view: bytes):
    """Same result as regex_scan for an alternation of literal forms, using bytes.find.

    Like the regex engine: leftmost match first, no overlaps, and the earlier form wins when two
    forms start at the same place. haystack is view itself, or view.lower() for IGNORECASE.
    """
    offsets, first, pos = [], None, 0
    nxt = [haystack.find(f) for f in forms]
    while len(offsets) < MAX_OFFSETS:
        best, best_i = -1, -1
        for i, form in enumerate(forms):
            if nxt[i] != -1 and nxt[i] < pos:
                nxt[i] = haystack.find(form, pos)
            if nxt[i] != -1 and (best == -1 or nxt[i] < best):
                best, best_i = nxt[i], i
        if best == -1:
            break
        if first is None:
            first = view[best:best + len(forms[best_i])][:64]
        offsets.append(best)
        pos = best + len(forms[best_i])
    return offsets, first


class RuleSet:
    """A compiled set of rules. Compile once, match many times."""

    def __init__(self):
        self.rules: list[_Rule] = []
        self.patterns: dict = {}      # (pattern, flags) -> compiled regex, shared between rules
        self.literals: dict = {}      # (pattern, flags) -> literal forms for the fast search, or None
        self.fullword: dict = {}      # (pattern, flags) -> [(form, wide)] for whole-word text (6d-2)
        self.windows: dict = {}       # (pattern, flags) -> (anchors, width) for regexes with "required" text
        self.sources: list[dict] = []  # where the rules came from (pack id and version)
        self.warnings: list[str] = []

    def __len__(self):
        return len(self.rules)

    def add(self, raw_rules: list, origin: str = "inline"):
        if not isinstance(raw_rules, list):
            raise RuleError(f"{origin}: 'rules' must be a list")
        seen = {r.meta["id"] for r in self.rules}
        pending = {}
        compiled = []
        for raw in raw_rules:
            rule = _compile_rule(raw, pending, origin)
            if rule.meta["id"] in seen:
                raise RuleError(f"rule {rule.meta['id']!r} ({origin}): duplicate id")
            seen.add(rule.meta["id"])
            compiled.append(rule)
        for key, plan in pending.items():  # all rules valid: now commit them
            if key not in self.patterns:
                self.patterns[key] = regex.Matcher(key[0], key[1])
                self.literals[key] = literal_forms(key[0], key[1])
                words = fullword_forms(key[0], key[1])
                if words:
                    self.fullword[key] = words
            if plan is not None and key not in self.windows:
                self.windows[key] = plan
        self.rules += compiled
        return self

    def needs_lowered(self, key) -> bool:
        """True if the fast search of this pattern works on a lower-case copy of the data."""
        return bool(key[1] & re.IGNORECASE) and bool(self.literals.get(key) or key in self.fullword
                                                      or key in self.windows)

    def scan(self, key, view: bytes, lowered: bytes | None = None, fast: bool = True, check=lambda: None):
        """Search one pattern. fast=False always uses the regex engine (kept for tests and the lab)."""
        if fast and (key in self.fullword or key in self.windows):
            hay = (view.lower() if lowered is None else lowered) if key[1] & re.IGNORECASE else view
            if key in self.fullword:
                return fullword_scan(self.fullword[key], hay, view)
            anchors, width = self.windows[key]
            return window_scan(self.patterns[key], anchors, width, hay, view, check)
        forms = self.literals.get(key) if fast else None
        if forms is None:
            return regex_scan(self.patterns[key], view, check)
        if key[1] & re.IGNORECASE:
            return find_scan(forms, view.lower() if lowered is None else lowered, view)
        return find_scan(forms, view, view)

    def match(self, data: bytes = b"", features: dict | None = None, filesize: int | None = None,
              scope: str = "file", max_scan: int = MAX_SCAN, time_limit: float = TIME_LIMIT, skip: tuple | None = None) -> dict:
        """Run every rule whose scope fits. Never raises for bad data.

        data      bytes to search (only the first max_scan bytes are searched)
        features  {name: set of texts} or {name: number}, e.g. {"import": {"virtualallocex"}}
        scope     "pe", "elf" or "file"; rules scoped "any" always run
        """
        deadline = time.monotonic() + time_limit
        view = data[:max_scan] if len(data) > max_scan else data
        parts = max(1, -(-len(view) // PART))
        deadline += time_limit * (parts - 1)                            # a larger file gets more time
        result = {"matches": [], "rules_run": 0, "scanned_bytes": len(view),
                  "truncated": len(data) > len(view), "warnings": list(self.warnings),
                  "unavailable_features": []}
        size = len(data) if filesize is None else filesize
        feats = _normalize_features(features or {})
        active = [r for r in self.rules if "any" in r.scope or scope in r.scope]

        def in_time():
            if time.monotonic() > deadline:
                raise TimeOver

        # 1. Scan each needed pattern once.
        hits, plain = {}, {}
        keys = {k for r in active for k in r.strings.values()}
        for n in range(parts):
            if skip and skip[0] <= n * PART and (n + 1) * PART <= skip[1]:                  # a part of a very large file that is not searched
                result["truncated"] = True
                continue
            # A large file is searched part by part, so that only one part is held twice (as a lower-case copy).
            # Each part also sees some bytes of its neighbours; a match belongs to the part where it starts.
            begin = max(0, n * PART - OVERLAP)
            part = view[:] if parts == 1 else view[begin:(n + 1) * PART + OVERLAP]
            lowered = None                 # one lower-case copy, made only if a pattern needs it
            # rx-30: a part that is one byte value repeated (empty space of a huge file) gives the same matches, at the same places
            # inside it, as an earlier such part of the same length: they are taken over instead of searched again
            same = (part[0], len(part)) if TAKE_OVER and parts > 1 and part and part.count(part[:1]) == len(part) else None
            for key in keys:
                if time.monotonic() > deadline:
                    result["warnings"].append("time limit reached while searching strings; results are partial")
                    result["truncated"] = True
                    break
                if same and (key, same) in plain:
                    offsets, first = plain[key, same]
                else:
                    if lowered is None and self.needs_lowered(key):
                        lowered = part.lower()
                    try:
                        offsets, first = self.scan(key, part, lowered, check=in_time)
                    except TimeOver:                                       # G11: also in the middle of one pattern
                        result["warnings"].append("time limit reached while searching strings; results are partial")
                        result["truncated"] = True
                        break
                    if same:
                        plain[key, same] = offsets, first
                if parts == 1:
                    hits[key] = offsets, first
                    continue
                offsets = [begin + x for x in offsets if n * PART <= begin + x < (n + 1) * PART]
                have, shown = hits.get(key, ([], None))
                if offsets and shown is None:
                    at = offsets[0] - begin            # the first match of the part can belong to the part before
                    span = self.patterns[key].match(part, at)
                    shown = part[span[0]:span[1]][:64] if span else first
                hits[key] = (have + offsets)[:MAX_OFFSETS], shown
            if result["truncated"] and time.monotonic() > deadline:
                break

        # 2. Evaluate conditions.
        missing = set()
        for rule in active:
            if time.monotonic() > deadline:
                result["warnings"].append("time limit reached; some rules were not evaluated")
                result["truncated"] = True
                break
            ctx = _Context(rule, hits, feats, size, missing)
            try:
                fired = ctx.ev(rule.ast)
            except Exception as exc:  # must never crash a case; report instead
                result["warnings"].append(f"rule {rule.meta['id']} could not be evaluated: "
                                          f"{type(exc).__name__}: {exc}")
                continue
            result["rules_run"] += 1
            if fired:
                result["matches"].append(dict(rule.meta, origin=rule.origin,
                                              matched_strings=ctx.string_evidence(),
                                              matched_features=ctx.facts))
        result["unavailable_features"] = sorted(missing)
        return result


def _normalize_features(features: dict) -> dict:
    out = {}
    for name, value in features.items():
        if isinstance(value, bool):
            out[name] = int(value)
        elif isinstance(value, (int, float)):
            out[name] = value
        elif value is None:
            continue
        else:
            out[name] = {str(v).lower() for v in value}
    return out


def _preview(raw: bytes) -> str:
    if raw is None:
        return ""
    if len(raw) >= 4 and raw[1::2] == b"\x00" * (len(raw) // 2):  # UTF-16LE text
        raw = raw[0::2]
    return "".join(chr(b) if 32 <= b < 127 else f"\\x{b:02x}" for b in raw)


class _Context:
    def __init__(self, rule, hits, feats, size, missing):
        self.rule, self.hits, self.feats, self.size, self.missing = rule, hits, feats, size, missing
        self.facts = []

    def offsets(self, sid):
        return self.hits.get(self.rule.strings[sid], ([], None))[0]

    def string_evidence(self):
        out = []
        for sid, key in self.rule.strings.items():
            offsets, first = self.hits.get(key, ([], None))
            if offsets:
                out.append({"id": sid, "count": len(offsets), "count_capped": len(offsets) >= MAX_OFFSETS,
                            "offsets": offsets[:5], "preview": _preview(first)})
        return out

    def feature(self, name, arg):
        values = self.feats.get(name)
        if values is None:
            self.missing.add(name)
            return False
        if not isinstance(values, set):
            return False
        if any(ch in arg for ch in "*?["):
            found = sorted(v for v in values if fnmatch.fnmatchcase(v, arg))
        else:
            found = [arg] if arg in values else []
        if found:
            fact = f'{name}("{arg}")'
            if found != [arg]:
                fact += " -> " + ", ".join(found[:5]) + (" ..." if len(found) > 5 else "")
            if fact not in self.facts:
                self.facts.append(fact)
        return bool(found)

    def ev(self, node):
        kind = node[0]
        if kind == "or":
            return self.ev(node[1]) or self.ev(node[2])
        if kind == "and":
            return self.ev(node[1]) and self.ev(node[2])
        if kind == "not":
            return not self.ev(node[1])
        if kind == "bool":
            return node[1]
        if kind == "str":
            return bool(self.offsets(node[1]))
        if kind == "str_at":
            return node[2] in self.offsets(node[1])
        if kind == "str_in":
            return any(node[2] <= o <= node[3] for o in self.offsets(node[1]))
        if kind == "count":
            return _CMP[node[2]](len(self.offsets(node[1])), node[3])
        if kind == "filesize":
            return _CMP[node[1]](self.size, node[2])
        if kind == "feat":
            return self.feature(node[1], node[2])
        if kind == "numfeat":
            value = self.feats.get(node[1])
            if value is None:
                self.missing.add(node[1])
                return False
            if isinstance(value, set):
                value = len(value)
            ok = _CMP[node[2]](value, node[3])
            if ok:
                self.facts.append(f"{node[1]} {node[2]} {node[3]} (value {value})")
            return ok
        if kind == "of":
            q, items = node[1], node[2]
            n = sum(1 for item in items if self.ev(item))  # evaluate all, so the evidence is complete
            if q == "any":
                return n >= 1
            if q == "all":
                return n == len(items)
            if q == "none":
                return n == 0
            return n >= q
        raise RuleError(f"unknown node {kind}")  # cannot happen for compiled rules


# --- loading ----------------------------------------------------------------------------------

def compile_rules(raw_rules: list, origin: str = "inline") -> RuleSet:
    return RuleSet().add(raw_rules, origin)


def load_rule_file(path) -> list:
    """Read one rule file: {"format": "forensicsre-rules/1", "rules": [...]}."""
    path = Path(path)
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuleError(f"{path.name}: cannot read rule file ({exc})") from None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise RuleError(f"{path.name}: 'format' must be \"{FORMAT}\"")
    if not isinstance(doc.get("rules"), list):
        raise RuleError(f"{path.name}: 'rules' must be a list")
    return doc["rules"]


def load_rule_pack(pack_dir, ruleset: RuleSet | None = None) -> RuleSet:
    """Load every rules/*.json file of one rule pack folder (with its pack.json)."""
    pack_dir = Path(pack_dir)
    if ruleset is None:  # not "ruleset or ...": an empty RuleSet has length 0 and counts as false
        ruleset = RuleSet()
    try:
        manifest = json.loads((pack_dir / "pack.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuleError(f"{pack_dir.name}: cannot read pack.json ({exc})") from None
    if manifest.get("type") != "rule":
        raise RuleError(f"{pack_dir.name}: pack type is {manifest.get('type')!r}, not 'rule'")
    label = f"{manifest.get('id')}@{manifest.get('version')}"
    files = sorted((pack_dir / "rules").glob("*.json"))
    count = 0
    for f in files:
        rules = load_rule_file(f)
        ruleset.add(rules, origin=f"{label}/{f.name}")
        count += len(rules)
    ruleset.sources.append({"pack": manifest.get("id"), "version": manifest.get("version"),
                            "files": [f.name for f in files], "rules": count})
    return ruleset


def load_rule_packs(root, only: list | None = None) -> RuleSet:
    """Load all installed rule packs under <root>/packs/rule_packs.

    A broken pack is skipped and reported in ruleset.warnings (and so in every
    match result), never silently ignored.
    """
    from forensicsre.core import packs as pack_manager

    ruleset = RuleSet()
    for pack in pack_manager.list_packs(root):
        if pack.get("type") != "rule":
            continue
        if only is not None and pack.get("id") not in only:
            continue
        if "error" in pack:
            ruleset.warnings.append(f"rule pack {pack.get('id')} skipped: {pack['error']}")
            continue
        trial = RuleSet()
        trial.rules = list(ruleset.rules)  # check duplicates against rules already loaded
        try:
            load_rule_pack(pack["path"], trial)
        except RuleError as exc:
            ruleset.warnings.append(f"rule pack {pack.get('id')} skipped: {exc}")
            continue
        ruleset.rules = trial.rules
        ruleset.patterns.update(trial.patterns)
        ruleset.literals.update(trial.literals)   # the fast-search tables must travel with the patterns
        ruleset.fullword.update(trial.fullword)
        ruleset.windows.update(trial.windows)
        ruleset.sources += trial.sources
    return ruleset
