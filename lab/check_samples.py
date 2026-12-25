"""LAB ONLY. Automated checks on saved sample reports (HTML and PDF). First used as a scratch script in the read-only
review of the overnight run (lab/out/check_samples.py, 3e samples); kept here from checkpoint 3e2 on.

    py -3.14 lab/check_samples.py <sample folder> <output file in docs/oracle/>

Independent of forensicsre/ and lab/pdf_text_check.py: its own small HTML and PDF readers. For each <name>.html and
<name>.pdf pair it checks: no script, iframe, object, embed, link, img or form tag and no on* attribute; the hostile
sample's script text appears escaped; the PDF has none of /JavaScript, /JS, /OpenAction, /AA, /Launch, /URI,
/EmbeddedFile, /AcroForm, /Annots; one %%EOF; /Producer is the fixed text "ForensicsRE"; the PDF text equals the
HTML text apart from [U+XXXX] placeholders (whitespace ignored). Reads the samples, writes only the output file.
"""
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NAMES = ["synthetic", "clean-case", "broken-case", "hostile-case"]
BAD_TAGS = {"script", "iframe", "object", "embed", "link", "img", "form"}
BAD_PDF_KEYS = ["JavaScript", "JS", "OpenAction", "AA", "Launch", "URI", "EmbeddedFile", "AcroForm", "Annots"]
PH = re.compile(r"\[U\+[0-9A-F]{4,6}\]")
FOOTER = re.compile(r"Page \d+ of \d+ - ForensicsRE case report")
# 3f1: the placeholder note is three furniture lines (the old one-line note is still recognised for old samples)
NOTE_LINES = ("Note: [U+XXXX] = a character this PDF cannot draw. The HTML report shows the real text.",
              "Note: [U+XXXX] = a character shown as its code: one this PDF cannot draw, or one coded on",
              "purpose (see \"Limits of this report\"). The HTML report shows the real text of the",
              "characters this PDF cannot draw.")
lines = []


def say(text=""):
    lines.append(text)
    print(text)


class Reader(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags, self.bad, self.texts, self.stack = [], [], [], []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        if tag in BAD_TAGS:
            self.bad.append(f"tag <{tag}>")
        for name, _ in attrs:
            if name.lower().startswith("on"):
                self.bad.append(f"attribute {name} on <{tag}>")
        self.stack.append(tag)

    def handle_endtag(self, tag):
        if self.stack and self.stack[-1] == tag:
            self.stack.pop()

    def handle_data(self, data):
        if self.stack and self.stack[-1] in ("h1", "h2", "h3", "p"):
            self.texts.append(data)


def pdf_pages(raw: bytes) -> list:
    objs = {int(m.group(1)): m.group(2) for m in re.finditer(rb"(\d+) 0 obj\n(.*?)\nendobj\n", raw, re.S)}
    root = int(re.search(rb"/Root (\d+) 0 R", raw).group(1))
    pages_no = int(re.search(rb"/Pages (\d+) 0 R", objs[root]).group(1))
    kids = [int(k) for k in re.findall(rb"(\d+) 0 R", re.search(rb"/Kids \[(.*?)\]", objs[pages_no]).group(1))]
    out = []
    for k in kids:
        content = int(re.search(rb"/Contents (\d+) 0 R", objs[k]).group(1))
        body = objs[content]
        length = int(re.search(rb"/Length (\d+)", body).group(1))
        start = body.index(b"stream\n") + len(b"stream\n")
        stream = body[start:start + length]
        out.append([bytes.fromhex(h.decode("ascii")).decode("cp1252")
                    for h in re.findall(rb"<([0-9A-Fa-f]*)> Tj", stream)])
    return out


def producer(raw: bytes) -> str:
    m = re.search(rb"/Producer\s*<([0-9A-Fa-f]*)>", raw)
    return bytes.fromhex(m.group(1).decode("ascii")).decode("cp1252") if m else "(none)"


def as_pdf_would_draw(text: str) -> str:
    out = []
    for ch in text.replace("\t", "    "):
        try:
            ok = ord(ch) >= 0x20 and len(ch.encode("cp1252")) == 1
        except UnicodeEncodeError:
            ok = False
        out.append(ch if ok or ch == "\n" else f"[U+{ord(ch):04X}]")
    return "".join(out)


def squash(text: str) -> str:
    return re.sub(r"\s+", "", text)


def main() -> int:
    folder, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    say(f"Sample checks (lab/check_samples.py), Python {sys.version.split()[0]}")
    say(f"Folder: {folder.relative_to(ROOT).as_posix() if folder.is_relative_to(ROOT) else folder}")
    problems = 0
    for name in NAMES:
        html_text = (folder / f"{name}.html").read_text(encoding="utf-8")
        raw = (folder / f"{name}.pdf").read_bytes()
        r = Reader()
        r.feed(html_text)
        r.close()
        say(f"== {name}")
        say(f"   HTML tags used: {sorted(set(r.tags))}")
        say(f"   HTML forbidden tags/attributes: {r.bad or 'none'}")
        problems += bool(r.bad)
        if name == "hostile-case":
            raw_script = "<script" in html_text.lower()
            escaped = "&lt;script&gt;" in html_text
            say(f"   hostile: raw '<script' in file: {raw_script}; escaped '&lt;script&gt;' present: {escaped}")
            problems += raw_script or not escaped
        found = [k for k in BAD_PDF_KEYS if re.search(rb"/" + k.encode() + rb"(?![A-Za-z])", raw)]
        prod = producer(raw)
        say(f"   PDF forbidden keys: {found or 'none'}; %%EOF count: {raw.count(b'%%EOF')}; /Producer: {prod!r}")
        problems += bool(found) + (raw.count(b"%%EOF") != 1) + (prod != "ForensicsRE")
        pages = pdf_pages(raw)
        body = [ln for p in pages for ln in p if not (FOOTER.fullmatch(ln) or ln in NOTE_LINES)]
        furniture = sum(1 for p in pages for ln in p if FOOTER.fullmatch(ln) or ln in NOTE_LINES)
        pdf_s = squash("".join(body))
        html_mapped = squash(as_pdf_would_draw("".join(r.texts)))
        exact = pdf_s == html_mapped
        loose = PH.sub("", pdf_s) == PH.sub("", html_mapped)
        say(f"   PDF pages {len(pages)}, text lines {len(body)}, furniture lines {furniture}, "
            f"placeholders in PDF {len(PH.findall(pdf_s))}")
        say(f"   PDF text == HTML text (HTML mapped to placeholders, whitespace ignored): {exact}")
        say(f"   PDF text == HTML text with all placeholders removed: {loose}")
        if not exact:
            problems += 1
            i = next((i for i, (a, b) in enumerate(zip(pdf_s, html_mapped)) if a != b),
                     min(len(pdf_s), len(html_mapped)))
            say(f"   first difference at {i}: PDF {pdf_s[i - 40:i + 40]!r} / HTML {html_mapped[i - 40:i + 40]!r}")
    say(f"RESULT: {'all checks passed' if not problems else f'{problems} problem(s)'}")
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
