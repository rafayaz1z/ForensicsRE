"""HTML report writer (Stage 3, checkpoint 3d): one self-contained page, honesty-checked before it is made.

Analogy: a glass display case. Everything from the case is put behind glass (escaped): you can see it, but it cannot
reach out and do anything. A "<script>" in a file name is shown as the characters < s c r i p t >, never run.

Rules:
  * honesty.enforce() runs first; a dishonest report raises HonestyError and no HTML is made;
  * only the checked segments are printed, one element each, in order; nothing else is added inside <body>;
  * every text is escaped; case and evidence text never goes into a tag name or an attribute;
  * control and text-direction characters become visible codes such as [U+202E] (decision D3); from 3e3 a literal
    "[U+" is shown as "[U+005B]U+", tool and evidence lines show line breaks as codes, and quoted values from evidence
    are printed as already coded (segment_text, codes.py);
  * no scripts, no links, no images, no outside fonts; a strict Content-Security-Policy says so to the browser;
  * nothing is written to disk and no custody entry is made (saving is checkpoint 3f).
"""
from __future__ import annotations

import html as _html

from . import document, honesty
from .codes import code_text

KIND_TAGS = {"h1": "h1", "h2": "h2", "h3": "h3", "p": "p"}
HEADING_KINDS = ("h1", "h2", "h3")
SECTION_CLASSES = {"header", "case", "summary", "evidence", "scan", "findings", "finding", "not_checked", "limits",
                   "warnings", "custody", "work_files"}
SINGLE_LINE_ORIGINS = ("tool", "evidence")     # 3e3: these never start a new line (module/examiner text may)
CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; font-src 'none'; base-uri 'none'; "
       "form-action 'none'")
STYLE = """
body { font-family: "Segoe UI", "Noto Sans", "DejaVu Sans", Arial, sans-serif; margin: 2em auto; max-width: 60em;
       padding: 0 1em; color: #111; background: #fff; line-height: 1.45; }
h1 { font-size: 1.6em; border-bottom: 2px solid #333; padding-bottom: .2em; }
h2 { font-size: 1.25em; margin-top: 1.6em; border-bottom: 1px solid #999; }
h3 { font-size: 1.05em; margin-bottom: .2em; }
h1, h2, h3, p { overflow-wrap: anywhere; unicode-bidi: plaintext; }
p { margin: .25em 0; white-space: pre-wrap; }
section.finding, section.evidence { border-left: 3px solid #bbb; padding-left: .8em; margin: 1em 0; }
section.warnings p, section.custody p { font-family: Consolas, "DejaVu Sans Mono", monospace; font-size: .92em; }
@media print { body { margin: 0; max-width: none; } section.finding, section.evidence { break-inside: avoid; } }
"""


def visible(text: str, single_line: bool = False) -> str:
    """Show invisible or direction-changing characters as [U+XXXX] and a literal "[U+" as "[U+005B]U+" (codes.py).
    single_line=True also shows line breaks as codes; otherwise a Windows line ending becomes a line break."""
    return code_text(text, single_line=single_line)


def is_exact(seg) -> bool:
    """True only for a tool segment marked "exact" whose role and section are listed and whose text is the fixed
    sentence (3f1, the code legend)."""
    role = seg.get("role")
    return (seg.get("exact") is True and seg.get("origin") == "tool" and not seg.get("parts")
            and role in document.EXACT_TOOL_TEXTS and seg.get("text") == document.EXACT_TOOL_TEXTS[role]
            and seg.get("section") == document.EXACT_SECTIONS.get(role))


def segment_text(seg) -> str:
    """The text a writer prints for a segment, with every code applied exactly once (3e3).

    Quoted values from evidence are parts that model.text_parts already coded (quote, line breaks, "[U+"); they are
    printed as they are. Every other piece goes through visible(); tool and evidence lines are single-line.
    3f1: the code legend is printed as written, only for a tool segment marked "exact" whose text equals the fixed
    sentence for its role (document.EXACT_TOOL_TEXTS); a forged "exact" segment is coded like any other line.
    D-22 (session 2026-12-13): a heading (h1, h2, h3) is always one line, for every origin: a line break shows
    as [U+000A] / [U+000D]. Module and examiner text in paragraphs keeps its line breaks."""
    if is_exact(seg):
        return seg["text"]
    heading = seg.get("kind") in HEADING_KINDS
    single = heading or seg.get("origin") in SINGLE_LINE_ORIGINS
    if seg.get("parts"):
        text = "".join(visible(p["text"], single_line=single) if p["origin"] == "tool" else p["text"]
                       for p in seg["parts"])
    else:
        text = visible(seg["text"], single_line=single)
    if heading:                       # a raw break left in an already-coded part (never a code, so coded once)
        text = text.replace("\r", "[U+000D]").replace("\n", "[U+000A]")
    return text


def _esc_segment(seg) -> str:
    return _html.escape(segment_text(seg), quote=True)


def _section_class(section: str) -> str:
    name = section.split(":", 1)[0]
    return name if name in SECTION_CLASSES else "part"


def render_html(data) -> tuple:
    """Return (html_text, honesty_result). Raises honesty.HonestyError for a dishonest report. Writes nothing."""
    segments = document.build_segments(data)
    result = honesty.enforce(data, segments)
    parts = ["<!DOCTYPE html>", '<html lang="en">', "<head>", '<meta charset="utf-8">',
             f'<meta http-equiv="Content-Security-Policy" content="{CSP}">',   # fixed text, no quotes or <
             '<meta name="referrer" content="no-referrer">',
             '<meta name="viewport" content="width=device-width, initial-scale=1">',
             "<title>ForensicsRE case report</title>", f"<style>{STYLE}</style>", "</head>", "<body>"]
    current, container = None, None
    for seg in segments:
        if seg["section"] != current:
            if current is not None:
                parts.append("</section>")
            want = "header" if seg["section"] == "header" else "main"
            if want != container:
                if container is not None:
                    parts.append(f"</{container}>")
                parts.append(f"<{want}>")
                container = want
            parts.append(f'<section class="{_section_class(seg["section"])}">')
            current = seg["section"]
        tag = KIND_TAGS.get(seg.get("kind"), "p")
        parts.append(f"<{tag}>{_esc_segment(seg)}</{tag}>")
    if current is not None:
        parts.append("</section>")
    if container is not None:
        parts.append(f"</{container}>")
    parts += ["</body>", "</html>", ""]
    return "\n".join(parts), result
