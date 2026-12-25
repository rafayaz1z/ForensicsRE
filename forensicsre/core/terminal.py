"""Safe terminal output (Stage 3 checkpoint 3f0, closes gap G31).

Analogy: a glass screen between the evidence and the examiner's terminal. Text from evidence, findings, custody logs or
modules can carry terminal control sequences (ESC [2J clears the screen, ESC ] 0 ; ... BEL sets the window title, a lone
carriage return overwrites a line, a newline fakes an extra line, U+202E reverses the text). Every string the command
line prints goes through say(), which:
  * applies the same visible codes as the report (core/codes.code_text, one implementation): control, format and
    direction characters become [U+XXXX], a literal "[U+" becomes "[U+005B]U+";
  * single-line text (the default: list rows, paths, custody lines, warnings, errors) shows line breaks as
    [U+000D] / [U+000A]; multiline=True keeps line breaks (finding detail, not-checked lists, module summaries, the
    Coverage Board);
  * never crashes on a console that cannot encode a character (for example cp1252): such a character is shown as its
    [U+XXXX] code instead.
Printing only writes to the stream; it never changes any file.
"""
from __future__ import annotations

import sys

from .codes import code, code_text, coded_problem


def _encodable(text: str, stream) -> str:
    encoding = getattr(stream, "encoding", None)
    if not encoding:
        return text
    try:
        text.encode(encoding)
        return text
    except (UnicodeEncodeError, LookupError):
        pass
    out = []
    for ch in text:
        try:
            ch.encode(encoding)
            out.append(ch)
        except (UnicodeEncodeError, LookupError):
            out.append(code(ch))
    return "".join(out)


def safe(text, multiline: bool = False, stream=None) -> str:
    """The text as say() would print it (without the final line break). With a stream, characters it cannot encode
    are shown as codes too."""
    shown = code_text("" if text is None else text, single_line=not multiline)
    return _encodable(shown, stream) if stream is not None else shown


def say(text="", multiline: bool = False, file=None) -> None:
    """Print one line (or, with multiline=True, a block) safely. file defaults to the current sys.stdout."""
    stream = file if file is not None else sys.stdout
    stream.write(safe(text, multiline=multiline, stream=stream) + "\n")


def warn(text="", multiline: bool = False) -> None:
    """Like say(), to the current sys.stderr."""
    say(text, multiline=multiline, file=sys.stderr)


def safe_parts(parts, stream=None) -> str:
    """One line built from (origin, text) parts (checkpoint 3h). The tool's own wording is coded like say(); every
    other part (module, examiner, evidence) is put between double quotes and coded with quoted=True, so a double
    quote, a line break or a "[U+" inside it can never end the quote or pass as the tool's wording. Each code is
    applied exactly once. Origin "coded_quoted" (session d) is text that is already coded once (no raw quote, line
    break or hidden character, every "[U+" a well-formed code): it is quoted without coding it again; any other
    text with that origin is coded like evidence."""
    out = []
    for origin, text in parts:
        if origin == "tool":
            out.append(code_text(text, single_line=True))
        elif origin == "coded_quoted" and coded_problem(text, single_line=True, quoted=True) is None:
            out.append('"' + text + '"')       # session d: text that is already coded once (AI lines); kept as is
        else:
            out.append('"' + code_text(text, single_line=True, quoted=True) + '"')
    shown = "".join(out)
    return _encodable(shown, stream) if stream is not None else shown


def say_parts(parts, file=None) -> None:
    """Print one line made of (origin, text) parts, as safe_parts() shows it."""
    stream = file if file is not None else sys.stdout
    stream.write(safe_parts(parts, stream=stream) + "\n")
