"""Optional AI connector for the chat helper (Stage 3, checkpoint 3j): `run.py ask --ai`.

Analogy: a copy editor who may only polish the wording of a finished letter. The letter (the rule-made answer) is
written and logged first; the editor gets a copy of its text and nothing else; whatever comes back is checked and, if
it passes, shown in its own labelled box above the original letter, which is always printed unchanged. The editor
never decides a fact, a finding id, a guide or a suggestion.

Design (owner, session 2026-12-12c):
  * OFF by default. Settings in ai_config.json at the project root (git-ignored; ai_config.example.json is the
    committed example: enabled false, base_url http://127.0.0.1:1234/v1 (LM Studio), model "", allow_non_local false,
    timeout_seconds 30). With AI off, or without --ai, nothing here runs and no connection is made.
  * Only loopback addresses are allowed: a literal 127.x.x.x or ::1, or the name "localhost" when every address it
    resolves to is loopback. Anything else needs allow_non_local true AND a custody entry "ai_nonlocal_send" (the host
    name and the SHA-256 of the exact bytes to be sent, never the text) written BEFORE the send; if that entry cannot
    be written, nothing is sent.
  * The urllib opener has no proxy handler (proxy environment variables are ignored) and does not follow redirects.
  * What is sent: the fixed INSTRUCTION and the rule-made answer text exactly as printed (already coded), with custody
    messages (parts of origin "evidence") left out. Never evidence files, the question or custody data.
  * The reply is untrusted input. It passes only if: it is valid UTF-8 JSON in the OpenAI chat format with one text;
    the text has 1 to MAX_REPLY characters; no control or hidden character (core/codes.py); every finding id the rule
    answer cites is present and no other finding id (only ids that appear in the sent text are allowed); no verdict or
    proof word (honesty.verdict_words). A passed reply is printed as quoted lines under LABEL; the rule-made answer
    follows unchanged. On any failure the rule-made answer is printed with a short reason (exit 0).
  * Session 2026-12-12d (owner's review): a stricter check for AI text only (STRICT_CHECKS): no web address ("://",
    "www.", a common top-level domain), no backtick or code fence, none of the characters $ | ; > <, no "&&", no
    drive-letter path, no slash-separated path (a leading "/name", three or more parts joined by "/", or a
    backslash); no digits and no finding ids that the sent rule answer does not have. The AI lines are shown with
    the codes of the sent text kept as they are (coded once): only a raw double quote is coded, and the line is
    printed through terminal origin "coded_quoted", which falls back to full coding if the line is not well coded.
  * Custody: ask_answered is written by chat.ask() exactly as before; when a reply was received, a separate entry
    "ai_wording_used" records ai_host (host name only), model, ai_text_sha256 and validation ("passed" or
    "failed: <reason>").
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from ..core.codes import hidden
from ..core.terminal import safe_parts
from ..report.honesty import verdict_words

CONFIG_FILE = "ai_config.json"
DEFAULTS = {"enabled": False, "base_url": "http://127.0.0.1:1234/v1", "model": "", "allow_non_local": False,
            "timeout_seconds": 30}
LABEL = "Wording by AI (not checked by the rules; the facts are below)"
FACTS = "Facts from the rule table (unchanged):"
INSTRUCTION = ("Rewrite the wording of the answer below in plain, short English sentences for a student examiner. "
               "Change the wording only. Keep every finding id (such as F0001) exactly as written. Do not add facts, "
               "finding ids, verdicts, advice or words such as safe, clean, malicious or proof. Reply with the "
               "rewritten text only.")
MAX_REPLY = 8000                 # characters of AI text
MAX_RESPONSE = 256 * 1024        # bytes read from the AI server
FINDING_ID_RE = re.compile(r"(?<![A-Za-z0-9])F[0-9]{4,6}(?![0-9])")
LEFT_OUT = "[custody message left out]"
STRICT_CHECKS = (
    ("a web address", re.compile(r"://|www\.|(?<![\w-])[\w-]+\.(?:com|net|org|io|ru|cn|xyz|info|biz|top|onion|co|me)"
                                 r"(?![\w-])", re.IGNORECASE)),
    ("a backtick or code fence", re.compile(r"`")),
    ("one of the characters $ | ; > <", re.compile(r"[$|;<>]")),
    ("a command chain (&&)", re.compile(r"&&")),
    ("a drive-letter path", re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/]")),
    ("a slash-separated path", re.compile(r"(?<![\w.-])/[\w.-]+|[\w.-]+(?:/[\w.-]+){2,}|\\")),
)
DIGITS_RE = re.compile(r"[0-9]+")


class AIUnavailable(Exception):
    """The AI wording cannot be used; the message is the short reason printed to the examiner."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None                      # urllib then raises HTTPError for the 3xx answer: never followed


def opener():
    """No proxies (environment variables ignored) and no redirects."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def load_config(root) -> dict:
    """The checked settings. Raises AIUnavailable with the reason when the AI is off or the file is wrong."""
    path = Path(root) / CONFIG_FILE
    if not path.is_file():
        raise AIUnavailable(f"AI is off ({CONFIG_FILE} not found; copy ai_config.example.json to make one)")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AIUnavailable(f"{CONFIG_FILE} could not be read ({type(exc).__name__})")
    if not isinstance(data, dict) or set(data) - set(DEFAULTS):
        raise AIUnavailable(f"{CONFIG_FILE} must be an object with only the keys {', '.join(DEFAULTS)}")
    cfg = dict(DEFAULTS, **data)
    if cfg["enabled"] is not True:
        raise AIUnavailable(f"AI is off (enabled is not true in {CONFIG_FILE})")
    if not isinstance(cfg["model"], str) or not cfg["model"].strip():
        raise AIUnavailable(f"the model name is not set in {CONFIG_FILE}")
    if not isinstance(cfg["allow_non_local"], bool):
        raise AIUnavailable("allow_non_local must be true or false")
    t = cfg["timeout_seconds"]
    if isinstance(t, bool) or not isinstance(t, (int, float)) or not 1 <= t <= 300:
        raise AIUnavailable("timeout_seconds must be a number from 1 to 300")
    url = cfg["base_url"]
    if not isinstance(url, str):
        raise AIUnavailable("base_url must be a text")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password \
            or parts.query or parts.fragment:
        raise AIUnavailable("base_url must be http:// or https://, a host, an optional port and path, nothing else")
    cfg["host"] = parts.hostname
    try:
        cfg["port"] = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        raise AIUnavailable("base_url has a wrong port")
    return cfg


def is_local(host, port) -> bool:
    """True for 127.x.x.x, ::1, or "localhost" when every address it resolves to is loopback."""
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback and getattr(ip, "ipv4_mapped", None) is None     # ::ffff:127.0.0.1 is not accepted
    except ValueError:
        pass
    if host.lower() != "localhost":
        return False
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return False
    addrs = [i[4][0] for i in infos]
    try:
        return bool(addrs) and all(ipaddress.ip_address(a.split("%")[0]).is_loopback for a in addrs)
    except ValueError:
        return False


def sent_text(answer) -> str:
    """The rule-made answer as printed, with custody messages (origin "evidence") left out."""
    lines = []
    for line in answer["lines"]:
        lines.append(safe_parts([(o, LEFT_OUT) if o == "evidence" else (o, t) for o, t in line]))
    return "\n".join(lines)


def validate(text, answer, sent) -> str | None:
    """None when the AI text may be shown; otherwise the reason (never repeating the AI's words)."""
    if not isinstance(text, str) or not text.strip():
        return "the reply has no text"
    if len(text) > MAX_REPLY:
        return f"the reply is longer than {MAX_REPLY} characters"
    if any(hidden(ch) and ch not in "\n" for ch in text) or "\r" in text:
        return "the reply contains control or hidden characters"
    ids = set(FINDING_ID_RE.findall(text))
    missing = [i for i in answer["finding_ids"] if i not in ids]
    if missing:
        return "the reply leaves out finding ids " + ", ".join(missing)
    allowed = set(FINDING_ID_RE.findall(sent))
    extra = sorted(ids - allowed)
    if extra:
        return "the reply names finding ids that the rule answer does not have: " + ", ".join(extra[:10])
    for what, rx in STRICT_CHECKS:
        if rx.search(text):
            return f"the reply contains {what}"
    if set(DIGITS_RE.findall(text)) - set(DIGITS_RE.findall(sent)):
        return "the reply contains numbers that the rule answer does not have"
    if verdict_words(text):
        return "the reply uses a word from the verdict list"
    return None


def post(cfg, body: bytes):
    """Send the bytes to <base_url>/chat/completions and return the decoded JSON (also used by ai_chat.py)."""
    url = cfg["base_url"].rstrip("/") + "/chat/completions"
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json", "Accept": "application/json"})
    try:
        with opener().open(req, timeout=cfg["timeout_seconds"]) as resp:
            raw = resp.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError as exc:
        raise AIUnavailable(f"the AI server answered HTTP {exc.code}" + (" (redirect not followed)"
                                                                         if 300 <= exc.code < 400 else ""))
    except (TimeoutError, socket.timeout):
        raise AIUnavailable(f"the AI server did not answer within {cfg['timeout_seconds']:g} seconds")
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise AIUnavailable(f"the AI server could not be reached ({type(reason).__name__})")
    if len(raw) > MAX_RESPONSE:
        raise AIUnavailable(f"the AI reply is larger than {MAX_RESPONSE} bytes")
    try:
        return json.loads(raw.decode("utf-8"))
    except ValueError:                           # UnicodeDecodeError is a ValueError
        raise AIUnavailable("the AI reply is not in the expected format")


def _call(cfg, body: bytes) -> str:
    try:
        text = post(cfg, body)["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        raise AIUnavailable("the AI reply is not in the expected format")
    if not isinstance(text, str):
        raise AIUnavailable("the AI reply is not in the expected format")
    return text


def reword(case, answer, root) -> dict:
    """Try to get AI wording for a rule-made answer. Returns {"used", "lines", "reason", "entry"}.

    "lines" are the lines to print BEFORE the rule-made answer (which the caller prints unchanged)."""
    result = {"used": False, "reason": None, "lines": [], "entry": None}
    try:
        cfg = load_config(root)
        sent = sent_text(answer)
        body = json.dumps({"model": cfg["model"], "temperature": 0, "stream": False,
                           "messages": [{"role": "system", "content": INSTRUCTION},
                                        {"role": "user", "content": sent}]}, ensure_ascii=False).encode("utf-8")
        if not is_local(cfg["host"], cfg["port"]):
            if not cfg["allow_non_local"]:
                raise AIUnavailable(f"{cfg['host']} is not a local address and allow_non_local is false")
            try:
                case.custody.record("ai_nonlocal_send", {"host": cfg["host"],
                                                         "sha256": hashlib.sha256(body).hexdigest()})
            except OSError as exc:
                raise AIUnavailable(f"the ai_nonlocal_send custody entry could not be written ({exc}); nothing was "
                                    "sent")
        text = _call(cfg, body)
        problem = validate(text, answer, sent)
        try:
            result["entry"] = case.custody.record("ai_wording_used", {
                "ai_host": cfg["host"], "model": cfg["model"],
                "ai_text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "validation": "passed" if problem is None else f"failed: {problem}"})
        except OSError as exc:
            raise AIUnavailable(f"the ai_wording_used custody entry could not be written ({exc})")
        if problem is not None:
            raise AIUnavailable(f"the AI reply failed the checks: {problem}")
    except AIUnavailable as exc:
        result["reason"] = str(exc)
        result["lines"] = [[("tool", f"AI wording not used: {exc}. The rule-made answer follows.")]]
        return result
    result["used"] = True
    result["lines"] = ([[("tool", LABEL)]]
                       + [[("tool", "  "), ("coded_quoted", ln.replace('"', "[U+0022]"))]
                          for ln in text.split("\n") if ln.strip()]
                       + [[("tool", FACTS)]])
    return result
