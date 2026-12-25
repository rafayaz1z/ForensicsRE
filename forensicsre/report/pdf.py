"""Our own small PDF writer (Stage 3, checkpoint 3e, decision Q1). Standard library only.

Analogy: a typewriter. It has one typeface (Courier) and only the Latin keys. When the report contains a letter the
typewriter does not have (Urdu, Chinese, an emoji), it types the letter's number instead, for example [U+0627], and the
page says so at the bottom. The HTML report shows the real letters.

Rules:
  * the content is the SAME honesty-checked segments as the HTML (document.build_segments + honesty.enforce); the only
    extra text is fixed page furniture (page number line, placeholder note), tested against the verdict word list;
  * every text is written as a hex string, so text from evidence can never end a string and add PDF commands;
  * no links, actions, JavaScript, forms, attachments or embedded fonts: only the built-in Courier fonts;
  * nothing is shortened: long lines are wrapped, never cut; a placeholder is never split across two lines;
  * the same data always gives the same bytes (the date is the report time from the data, not the clock);
  * nothing is written to disk (saving is checkpoint 3f).
"""
from __future__ import annotations

import hashlib
import re
import textwrap
from datetime import datetime, timezone

from . import document, honesty
from .html import is_exact, segment_text, visible

PAGE_W, PAGE_H = 595, 842                 # A4 in points
LEFT, TOP, BOTTOM = 50, 792, 64           # text area; the furniture sits below BOTTOM
WIDTH = PAGE_W - 2 * LEFT                 # 495 points
STYLES = {"h1": ("F2", 14.0, 10.0), "h2": ("F2", 12.0, 9.0), "h3": ("F2", 10.5, 6.0), "p": ("F1", 9.0, 0.0)}
FURNITURE_SIZE = 8.0
MAX_CHARS_BODY = int(WIDTH / (STYLES["p"][1] * 0.6))      # Courier letters are 0.6 em wide: 91 at 9 points
LEGEND_MAX_CHARS = 85                     # 2026-12-14b: the code legend wraps 6 letters short of the margin
PLACEHOLDER_NOTE = ("Note: [U+XXXX] = a character shown as its code: one this PDF cannot draw, or one coded on purpose "
                    "(see \"Limits of this report\"). The HTML report shows the real text of the characters this PDF "
                    "cannot draw.")
# 3f1: the note is longer than one line, so it is drawn as up to three furniture lines (words never split)
NOTE_LINES = tuple(textwrap.wrap(PLACEHOLDER_NOTE, MAX_CHARS_BODY, break_long_words=False, break_on_hyphens=False))
NOTE_Y = (54, 45, 36)                     # the furniture lines of the note, top to bottom
FOOTER_Y = 24
if len(NOTE_LINES) > len(NOTE_Y):
    raise RuntimeError("the placeholder note needs more furniture lines than there are places for")
PLACEHOLDER_RE = re.compile(r"\[U\+[0-9A-F]{4,6}\]")
_FOOTER_RE = re.compile(r"Page \d+ of \d+ - ForensicsRE case report")
_ATOM_RE = re.compile(r"\[U\+[0-9A-F]{4,6}\]|.", re.S)


def footer(page: int, pages: int) -> str:
    return f"Page {page} of {pages} - ForensicsRE case report"


def is_furniture(line: str) -> bool:
    """True for the page number line and the lines of the placeholder note (the only text not taken from the
    segments)."""
    return line == PLACEHOLDER_NOTE or line in NOTE_LINES or bool(_FOOTER_RE.fullmatch(line))


def has_note(lines) -> bool:
    """True when every line of the placeholder note is on the page (lines as read back from one page)."""
    return all(n in lines for n in NOTE_LINES)


def _drawable(ch: str) -> bool:
    if ord(ch) < 0x20:
        return False
    try:
        return len(ch.encode("cp1252")) == 1
    except UnicodeEncodeError:
        return False


def pdf_text(text: str) -> str:
    """What the PDF draws for a text: Latin (WinAnsi) characters as they are, everything else as [U+XXXX].
    Hidden characters and a literal "[U+" get the same codes as in the HTML report (visible). Line breaks are kept;
    a tab becomes four spaces."""
    return drawable_text(visible(text))


def drawable_text(shown: str) -> str:
    """Map text that is already coded for the HTML report (visible / segment_text) to what the PDF can draw (3e3).
    The codes made here are for letters outside WinAnsi only; "[U+" was already coded, so nothing is coded twice."""
    out = []
    for ch in shown:
        if ch == "\n":
            out.append(ch)
        elif ch == "\t":
            out.append("    ")
        else:
            out.append(ch if _drawable(ch) else f"[U+{ord(ch):04X}]")
    return "".join(out)


def _wrap(line: str, width, keep_space: bool = False, measure=len) -> list:
    """Greedy wrap at spaces; a word longer than the line is broken; a placeholder is never split.
    keep_space: a line broken at a space keeps it, so the lines joined again give the text (1.1, case_pdf).
    measure: how wide one atom is, in the unit of width (1.2: points of a proportional font; default: letters)."""
    atoms = _ATOM_RE.findall(line)
    lines, cur, used = [], [], 0                       # used: the width of cur, kept up to date (long lines)
    for atom in atoms:
        size = measure(atom)
        while cur and used + size > width:
            spaces = [i for i, a in enumerate(cur) if a == " "]
            if spaces and atom != " " and spaces[-1] > 0:
                cut = spaces[-1]
                lines.append("".join(cur[:cut]) + (" " if keep_space else ""))
                cur = cur[cut + 1:]
            else:
                lines.append("".join(cur))
                cur = []
            used = sum(map(measure, cur))
        if atom == " " and not cur and lines:
            if keep_space and not lines[-1].endswith(" "):
                lines[-1] += " "
            continue                      # a space at the start of a wrapped line is dropped (the line break replaces it)
        cur.append(atom)
        used += size
    lines.append("".join(cur))
    return lines


def _layout(segments) -> list:
    """Return pages: each page is a list of (font, size, x, y, text, example). example is True for the lines of the
    code legend (3f1): its codes are examples, not placeholders, and bring no page note."""
    pages, page, y = [], [], TOP

    def new_page():
        nonlocal page, y
        pages.append(page)
        page, y = [], TOP

    for seg in segments:
        font, size, space_before = STYLES.get(seg.get("kind"), STYLES["p"])
        lead = size * 1.3
        width = int(WIDTH / (size * 0.6))
        example = is_exact(seg)
        if example:
            width = min(width, LEGEND_MAX_CHARS)
        lines = []
        for para in drawable_text(segment_text(seg)).split("\n"):
            lines += _wrap(para, width)
        heading = seg.get("kind") in ("h1", "h2", "h3")
        need = space_before + lead * (3 if heading else 1)        # keep a heading with the lines after it
        if page and y - need < BOTTOM:
            new_page()
        if page:
            y -= space_before
        for text in lines:
            if y - lead < BOTTOM:
                new_page()
            y -= lead
            page.append((font, size, LEFT, round(y, 2), text, example))
    pages.append(page)
    return pages


def _hex(text: str) -> str:
    return "<" + text.encode("cp1252").hex().upper() + ">"


def _pdf_date(iso) -> str | None:
    """The PDF date of an ISO 8601 time with a UTC offset. A time without an offset gives None (3f1): it is never read
    as the PC's local time."""
    try:
        t = datetime.fromisoformat(iso)
    except (TypeError, ValueError):
        return None
    if t.tzinfo is None or t.utcoffset() is None:
        return None
    t = t.astimezone(timezone.utc)
    return t.strftime("D:%Y%m%d%H%M%S+00'00'")


def render_pdf(data) -> tuple:
    """Return (pdf_bytes, honesty_result, info). Raises honesty.HonestyError for a dishonest report. Writes nothing."""
    segments = document.build_segments(data)
    result = honesty.enforce(data, segments)
    pages = _layout(segments)
    total = len(pages)
    streams, placeholders = [], 0
    for n, lines in enumerate(pages, start=1):
        ops = []
        found = 0
        for font, size, x, y, text, example in lines:
            if not example:
                found += len(PLACEHOLDER_RE.findall(text))
            if text:
                ops.append(f"BT /{font} {size:g} Tf 1 0 0 1 {x:g} {y:g} Tm {_hex(text)} Tj ET")
        if found:
            for note_line, note_y in zip(NOTE_LINES, NOTE_Y):
                ops.append(f"BT /F1 {FURNITURE_SIZE:g} Tf 1 0 0 1 {LEFT} {note_y} Tm {_hex(note_line)} Tj ET")
        ops.append(f"BT /F1 {FURNITURE_SIZE:g} Tf 1 0 0 1 {LEFT} {FOOTER_Y} Tm {_hex(footer(n, total))} Tj ET")
        placeholders += found
        streams.append(("\n".join(ops) + "\n").encode("ascii"))

    return assemble(streams, (data.get("generated") or {}).get("time")), result, \
        {"pages": total, "placeholders": placeholders}


def _annots(links, page, first_page) -> str:
    if page >= len(links) or not links[page]:
        return ""
    out = []
    for rect, target in links[page]:
        box = " ".join(f"{round(v, 2):g}" for v in rect)
        out.append(f"<< /Type /Annot /Subtype /Link /Rect [{box}] /Border [0 0 0] "
                   f"/Dest [{first_page + 2 * target} 0 R /XYZ null null null] >>")
    return " /Annots [" + " ".join(out) + "]"


def assemble(streams, time, fonts=(("Courier", None), ("Courier-Bold", None)), links=()) -> bytes:
    """The PDF file of the page content streams (A4). time: ISO 8601 or None. fonts: (built-in font, widths of codes
    32 to 255 or None) for /F1, /F2, ...; nothing is embedded. links: for each page, [((x0, y0, x1, y1), page index)],
    clickable places that jump to another page of this file and can do nothing else."""
    total = len(streams)
    # Fixed text only (3e2): the version is shown on page 1 in the checked tool_version segment.
    info = [f"/Title {_hex('ForensicsRE case report')}", f"/Producer {_hex('ForensicsRE')}"]
    date = _pdf_date(time)
    if date:
        info.append(f"/CreationDate {_hex(date)}")

    info_no = 3 + len(fonts)
    first_page = info_no + 1
    kids = " ".join(f"{first_page + 2 * i} 0 R" for i in range(total))
    resources = "<< /Font << " + " ".join(f"/F{i + 1} {i + 3} 0 R" for i in range(len(fonts))) + " >> >>"
    font_objects = []
    for base, widths in fonts:
        table = "" if widths is None else f" /FirstChar 32 /LastChar 255 /Widths [{' '.join(map(str, widths))}]"
        font_objects.append(f"<< /Type /Font /Subtype /Type1 /BaseFont /{base} /Encoding /WinAnsiEncoding{table} >>"
                            .encode("ascii"))
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        f"<< /Type /Pages /Kids [{kids}] /Count {total} >>".encode("ascii"),
        *font_objects,
        ("<< " + " ".join(info) + " >>").encode("ascii"),
    ]
    for i, stream in enumerate(streams):
        content_no = first_page + 2 * i + 1
        objects.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] /Resources {resources} "
                       f"/Contents {content_no} 0 R{_annots(links, i, first_page)} >>".encode("ascii"))
        objects.append(b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream
                       + b"\nendstream")

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
    xref_at = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode("ascii") + b"0000000000 65535 f \n"
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode("ascii")
    file_id = hashlib.sha256(bytes(out)).hexdigest()[:32].upper()
    out += (f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /Info {info_no} 0 R /ID [<{file_id}> <{file_id}>] >>\n"
            f"startxref\n{xref_at}\n%%EOF\n").encode("ascii")
    return bytes(out)
