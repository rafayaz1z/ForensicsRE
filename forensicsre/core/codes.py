"""Visible codes for report and terminal text (Stage 3d, made stricter in 3e3, moved to core in 3f0).

Used by the report writers (through forensicsre/report/codes.py, a thin re-export) and by the command line
(forensicsre/core/terminal.py), so the same text gets the same codes on the screen and in the report.

Analogy: a customs officer who stamps every suspicious item with a label instead of letting it through. Characters that
are invisible, change the text direction, or could fake the report's layout are replaced by a visible code such as
[U+202E], so the reader sees that they were there.

One function, code_text(), applies every code exactly once:
  * a literal "[U+" in the text becomes "[U+005B]U+" (so typed text such as "[U+202E]" can be told apart from a real
    right-to-left override, which becomes "[U+202E]");
  * control, format, surrogate, line/paragraph separator characters and noncharacters become [U+XXXX] (decision D3:
    the joiners U+200C and U+200D are kept, so Urdu, Arabic and emoji still join);
  * single_line=True: line breaks become [U+000D] / [U+000A] (tool lines, evidence lines and quoted values never start
    a new report line); otherwise a Windows line ending becomes a plain line break and line breaks are kept (module and
    examiner text);
  * quoted=True: a double quote becomes [U+0022] (a quoted value can never close its own quotes; there is no backslash
    escaping, so a backslash is an ordinary character).
"""
from __future__ import annotations

import re
import unicodedata

KEEP = {"\n", "\t", "‌", "‍"}    # line break, tab, and the joiners used by Urdu, Arabic and emoji
LITERAL_START = "[U+"
LITERAL_CODE = "[U+005B]U+"                  # how a literal "[U+" is shown
CODE_RE = re.compile(r"\[U\+[0-9A-F]{4,6}\]")


def hidden(ch: str) -> bool:
    """True for a character that is shown as a code in every text."""
    if ch in KEEP:
        return False
    cat = unicodedata.category(ch)
    if cat in ("Cc", "Cf", "Cs", "Zl", "Zp"):
        return True
    cp = ord(ch)
    return (cp & 0xFFFE) == 0xFFFE or 0xFDD0 <= cp <= 0xFDEF        # Unicode noncharacters


def code(ch: str) -> str:
    return f"[U+{ord(ch):04X}]"


def code_text(text, single_line: bool = False, quoted: bool = False) -> str:
    text = str(text)
    if text.isascii() and text.isprintable() and LITERAL_START not in text and not (quoted and '"' in text):
        return text                                                      # the ordinary case: nothing in it needs a code (listings have millions of such lines)
    if not single_line:
        text = text.replace("\r\n", "\n")
    out, i, n = [], 0, len(text)
    while i < n:
        if text.startswith(LITERAL_START, i):
            out.append(LITERAL_CODE)
            i += len(LITERAL_START)
            continue
        ch = text[i]
        if hidden(ch) or (single_line and ch in "\r\n") or (quoted and ch == '"'):
            out.append(code(ch))
        else:
            out.append(ch)
        i += 1
    return "".join(out)


# A spreadsheet runs a cell that begins with one of these (also in the full-width form) as a formula.
RISKY_START = frozenset("=+-@|%\uff1d\uff0b\uff0d\uff20")


def formula_safe(text: str) -> str:
    """The text for one CSV cell: with a leading ' when its first visible character could start a formula, or when it
    begins with a tab or a line break. Used by the findings CSV and the timeline CSV."""
    if text.strip() and (text.lstrip()[:1] in RISKY_START or text[0] in "\t\r\n"):
        return "'" + text
    return text


def coded_problem(text: str, single_line: bool = True, quoted: bool = True):
    """None when `text` is already coded (as code_text(..., single_line, quoted) would leave it); else the reason."""
    if quoted and '"' in text:
        return "it has a raw double quote"
    if single_line and ("\n" in text or "\r" in text):
        return "it has a raw line break"
    if any(hidden(ch) and ch not in "\n\r" for ch in text):
        return "it has a raw hidden or control character"
    if LITERAL_START in CODE_RE.sub("", text):
        return 'it has a "[U+" that is not a well-formed code'
    return None
