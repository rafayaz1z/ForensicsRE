"""Scripts (PowerShell, JavaScript, VBScript, batch): signs only (gap G8, re-09). Nothing is run and nothing is guessed.

The language comes from the file name, because plain text has no type mark. A sign is a word or a pattern; administrators
use most of them too. Text that the script builds while it runs is not seen.
"""
from __future__ import annotations

import base64
import binascii
import re

LANGUAGES = {"ps1": "PowerShell", "psm1": "PowerShell", "js": "JavaScript", "jse": "encoded JavaScript", "vbs": "VBScript", "vbe": "encoded VBScript",
             "bat": "batch", "cmd": "batch", "hta": "HTML application", "wsf": "Windows script"}
MAX_TEXT = 8 * 1024 * 1024
ANY = None
PS, JS, VB, BAT = ("PowerShell",), ("JavaScript", "HTML application", "Windows script"), ("VBScript", "HTML application", "Windows script"), ("batch",)
# (id, sign, severity, languages, pattern)
SIGNS = (
    ("encoded_command", "a PowerShell command given as base64", "medium", ANY, r"\bpowershell(?:\.exe)?\b[^\n]{0,200}?\s[-/]e(?:nc?|ncodedcommand)?\s+['\"]?[A-Za-z0-9+/=]{20,}"),
    ("hidden_window", "PowerShell started with a hidden window", "medium", ANY, r"\bpowershell(?:\.exe)?\b[^\n]{0,200}?\s[-/]w(?:in|indowstyle)?\s+(?:hidden|1)\b"),
    ("run_text", "text is run as code", "medium", PS, r"\bInvoke-Expression\b|(?<![\w-])iex\b(?=[\s(])|\|\s*iex\b|\[scriptblock\]::create"),
    ("run_text", "text is run as code", "low", JS, r"\beval\s*\(|\bnew\s+Function\s*\("),
    ("run_text", "text is run as code", "medium", VB, r"\bExecute(?:Global)?\s*[( ]\s*[\w(]"),
    ("download", "something is downloaded", "low", ANY, r"\.Download(?:String|File|Data)\s*\(|\bInvoke-WebRequest\b|\bInvoke-RestMethod\b|\bStart-BitsTransfer\b|\bMSXML2\.(?:Server)?XMLHTTP|\bbitsadmin\b|\bcertutil\b[^\n]{0,200}?-urlcache|\bcurl(?:\.exe)?\s+[^\n]{0,200}?https?:"),
    ("base64", "base64 is decoded", "low", ANY, r"\bFromBase64String\b|\bcertutil\b[^\n]{0,200}?-decode\b|\batob\s*\("),
    ("shell_object", "a Windows shell object that starts programs", "medium", JS + VB, r"WScript\.Shell\b|Shell\.Application\b"),
    ("amsi", "the script scanning interface of Windows is named", "high", ANY, r"\bAmsi(?:Utils|InitFailed|ScanBuffer)\b"),
    ("defender_off", "settings of Microsoft Defender are changed", "medium", ANY, r"\bSet-MpPreference\b|\bAdd-MpPreference\b[^\n]{0,200}?Exclusion"),
    ("shadow_copies", "shadow copies (restore points) are deleted", "high", ANY, r"\bvssadmin\b[^\n]{0,200}?\bdelete\b|\bwmic\b[^\n]{0,200}?shadowcopy[^\n]{0,200}?delete|\bWin32_ShadowCopy\b[^\n]{0,200}?(?:Delete|Remove)"),
    ("logs", "event logs are cleared", "high", ANY, r"\bClear-EventLog\b|\bwevtutil\b[^\n]{0,200}?\bcl\b"),
    ("autostart", "an automatic start is set up", "medium", ANY, r"CurrentVersion\\Run\b|\bschtasks\b[^\n]{0,200}?/create\b|\bRegister-ScheduledTask\b"),
    ("windows_functions", "Windows functions are called directly", "medium", PS, r"\bDllImport\b|\bGetDelegateForFunctionPointer\b|\bVirtualAlloc\b"),
    ("hidden_text", "text is built from numbers or pieces", "low", ANY, r"(?:\[char\][ \t]{0,3}(?:0x)?\w{2,5}[ \t]{0,3}(?:\+[ \t]{0,3})?){5,}|(?:\bChrW?[ \t]{0,3}\([ \t]{0,3}&?\w{1,8}[ \t]{0,3}\)[ \t]{0,3}&[ \t]{0,3}){5,}|(?:fromCharCode\s*\((?:[ \t]{0,3}\d{1,7}[ \t]{0,3},){8,})|(?:\w`){4,}\w|%[A-Za-z_]{1,40}:~-?\d+,-?\d+%(?:[^\n]{0,60}?%[A-Za-z_]{1,40}:~-?\d+,-?\d+%){3,}"),
)
COMPILED = [(i, t, s, langs, re.compile(p, re.I)) for i, t, s, langs, p in SIGNS]


def language(name: str) -> str | None:
    return LANGUAGES.get(name.lower().rsplit(".", 1)[-1]) if "." in name else None


def text_of(data: bytes) -> str | None:
    """The text, or None when the bytes are not text."""
    data = data[:MAX_TEXT]
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if b"\0" in data[:4096]:
        return None
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _blocks_out(text: str, start: str, stop: str) -> str:
    out, p = [], 0
    while (a := text.find(start, p)) >= 0:
        b = text.find(stop, a + len(start))
        if b < 0:
            break
        out.append(text[p:a])
        p = b + len(stop)
    return "".join(out) + text[p:]


def _comments_out(text: str, lang: str) -> str:
    if lang == "PowerShell":
        return re.sub(r"(?m)^[ \t]*#.*$", "", _blocks_out(text, "<#", "#>"))
    if lang == "batch":
        return re.sub(r"(?mi)^[ \t]*(?:@?rem\b|::).*$", "", text)
    if lang == "VBScript":
        return re.sub(r"(?mi)^[ \t]*(?:'|rem\b).*$", "", text)
    return re.sub(r"(?m)^[ \t]*//.*$", "", _blocks_out(text, "/*", "*/"))


def decode_commands(text: str) -> list:
    """The readable form of PowerShell commands given as base64 (UTF-16)."""
    out = []
    for m in re.finditer(r"\s[-/]e(?:nc?|ncodedcommand)?\s+['\"]?([A-Za-z0-9+/=]{20,})", text, re.I):
        try:
            plain = base64.b64decode(m[1] + "=" * (-len(m[1]) % 4)).decode("utf-16-le")
        except (binascii.Error, ValueError):
            continue
        if plain.isprintable() or all(c.isprintable() or c in "\r\n\t" for c in plain):
            out.append(plain[:2000])
    return out[:20]


def read(data: bytes, name: str) -> dict | None:
    """{"language", "signs", "decoded", "lines"} or None when it is not a script by its name."""
    lang = language(name)
    text = text_of(data) if lang else None
    if text is None:
        return None
    if lang.startswith("encoded") or text.startswith("#@~^"):
        return {"language": lang, "lines": text.count("\n") + 1, "decoded": [], "signs": [{
            "id": "encoded_script", "title": "Script: the source is encoded (not decoded here)", "severity": "medium", "where": []}]}
    code, signs = _comments_out(text, lang), []
    for i, title, severity, langs, pattern in COMPILED:
        if langs is not None and lang not in langs:
            continue
        hits = list(dict.fromkeys(" ".join(h.group().split())[:80] for h in pattern.finditer(code)))
        if hits:
            signs.append({"id": i, "title": f"Script: {title}", "severity": severity, "where": hits[:5]})
    return {"language": lang, "lines": text.count("\n") + 1, "signs": signs, "decoded": decode_commands(code), "cut": len(data) > MAX_TEXT}
