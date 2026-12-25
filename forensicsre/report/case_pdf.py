"""The case report as PDF (1.1): the finished report.html, laid out by our own PDF writer. Standard library only.

Analogy: one manuscript, two printing presses. case_report.py writes (and honesty-checks) the report once; this file
only typesets that text on A4 pages, so the PDF has the same sections, finding ids, numbers and sentences.

  * input is our own HTML only, where everything from evidence is already escaped and coded; nothing is coded twice;
  * the fonts are built into PDF readers, nothing is embedded: Helvetica to read, Courier for hashes and other
    fixed-width cells (1.2). They have Latin letters only: any other character becomes [U+XXXX] and the page says so;
  * the contents show each section's page number, and a click on an entry jumps there (a link inside the file);
  * the HTML folds long tables and says a printed copy of it shows only the first rows. The PDF prints every row, so
    those screen-only lines (<summary>, data-screen) are left out;
  * nothing is shortened: long words are broken, long rows go on to the next page;
  * no links out of the file, scripts, forms or attachments; the same HTML gives the same bytes.
"""
from __future__ import annotations

import re
from html.parser import HTMLParser

from . import document
from .pdf import (BOTTOM, FOOTER_Y, FURNITURE_SIZE, LEFT, NOTE_LINES, NOTE_Y, PAGE_W, PLACEHOLDER_RE, TOP, WIDTH, _hex,
                  _wrap, assemble, drawable_text, footer)
from .pdf_fonts import HELVETICA, HELVETICA_BOLD

BLOCKS = {"section", "div", "p", "dl", "dt", "dd", "ul", "ol", "li", "table", "h1", "h2", "h3", "h4", "details", "svg"}
SKIPPED = {"head", "style", "title", "summary"}
VOID = {"br", "meta", "rect"}
HEADINGS = {"h1": (18.0, 30.0), "h2": (13.0, 4.0), "h3": (10.5, 10.0), "h4": (9.0, 8.0)}     # size, space before
BODY, SMALL = 9.0, 7.6
FONTS = (("Helvetica", HELVETICA), ("Helvetica-Bold", HELVETICA_BOLD), ("Courier", None))     # /F1, /F2, /F3
MONO = "F3"
RIGHT = PAGE_W - LEFT
NAVY, INK, MUTED = "0.12 0.23 0.37", "0.11 0.14 0.2", "0.36 0.39 0.45"
BAR = {"critical": "0.73 0.11 0.11", "high": "0.86 0.15 0.15", "medium": "0.85 0.47 0.02", "low": "0.01 0.52 0.78",
       "info": "0.58 0.64 0.72"}
HEAD_Y = 815
HEAD_RE = re.compile(r'--head: "([^"]*)";')


class Node:
    def __init__(self, tag, attrs=()):
        self.tag, self.attrs, self.kids = tag, dict(attrs), []

    @property
    def classes(self):
        return (self.attrs.get("class") or "").split()

    @property
    def hidden(self):
        return self.tag in SKIPPED or "data-screen" in self.attrs

    def find(self, tag):
        for kid in self.kids:
            if isinstance(kid, Node):
                if kid.tag == tag:
                    yield kid
                yield from kid.find(tag)


class _Tree(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = Node("root")
        self.stack = [self.root]

    def handle_starttag(self, tag, attrs):
        node = Node(tag, attrs)
        self.stack[-1].kids.append(node)
        if tag not in VOID:
            self.stack.append(node)

    def handle_startendtag(self, tag, attrs):
        self.stack[-1].kids.append(Node(tag, attrs))

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                return

    def handle_data(self, data):
        self.stack[-1].kids.append(data)


def _raw(node, pre) -> str:
    if isinstance(node, str):
        return node if pre else re.sub(r"[ \t\r\n]+", " ", node)
    if node.tag == "br":
        return "\n"
    if node.hidden:
        return ""
    return "".join(_raw(k, pre or "pre" in node.classes) for k in node.kids)


def _join_folded(node):
    """A long list is a table and then <details> with a table of the other rows: one table here, so the column widths
    are measured on every row and the header is not repeated in the middle."""
    last = None
    for kid in list(node.kids):
        if not isinstance(kid, Node):
            continue
        if kid.tag == "details" and last is not None:
            rest = next((k for k in kid.kids if isinstance(k, Node) and k.tag == "table"), None)
            if rest is not None:
                last.kids += [k for k in rest.kids if isinstance(k, Node) and k.tag == "tbody"]
                node.kids.remove(kid)
                continue
        _join_folded(kid)
        last = kid if kid.tag == "table" else None


def _clean(parts, pre=False) -> str:
    text = "".join(_raw(p, pre) for p in parts)
    if not pre:
        text = re.sub(r" *\n *", "\n", re.sub(r" {2,}", " ", text))
    return drawable_text(text.strip(" \n"))


def text_of(node) -> str:
    return _clean([node], "pre" in node.classes)


def wide(text, font, size) -> float:
    """The width of a text in points (text is drawable: cp1252)."""
    table = FONTS[int(font[1]) - 1][1]
    units = 600 * len(text) if table is None else sum(table[b - 32] for b in text.encode("cp1252") if b >= 32)
    return units * size / 1000


def _lines(text, font, size, points) -> list:
    out = []
    for para in text.split("\n"):
        out += _wrap(para, max(size, points), keep_space=True, measure=lambda atom: wide(atom, font, size))
    return out


class Writer:
    def __init__(self, head):
        self.head = drawable_text(head)
        self.pages, self.found = [], []
        self.sections, self.contents = {}, []           # section id -> page; contents lines that wait for a number
        self.new_page()

    def new_page(self):
        self.pages.append([])
        self.found.append(0)
        self.y = TOP
        self.fresh = True

    def room(self, height):
        if not self.fresh and self.y - height < BOTTOM:
            self.new_page()

    def space(self, points):
        if not self.fresh:
            self.y -= points

    def draw(self, x, y, lines, size, font="F1", colour=INK, example=False):
        """One text block (a paragraph or a table cell): one BT ... ET with a line each."""
        lead = size * 1.3
        ops = []
        for n, text in enumerate(lines):
            if not text:
                continue
            if not example:
                self.found[-1] += len(PLACEHOLDER_RE.findall(text))
            ops.append(f"/{font} {size:g} Tf 1 0 0 1 {x:g} {round(y - lead * (n + 1), 2):g} Tm {_hex(text)} Tj")
        if ops:
            self.pages[-1].append(f"BT {colour} rg " + " ".join(ops) + " ET")

    def rule(self, x, width, y, colour="0.85 0.87 0.9", height=0.6):
        self.pages[-1].append(f"{colour} rg {x:g} {y:g} {width:g} {height:g} re f")

    def row(self, cells, size, keep=True, header=None):
        """Cells side by side: (x, lines, font, colour). A row that fits on a page is not cut; a taller one goes on."""
        lead = size * 1.3
        total = max([len(c[1]) for c in cells] + [1])
        if keep and total * lead <= TOP - BOTTOM - 80 and self.y - total * lead < BOTTOM and not self.fresh:
            self.new_page()
            if header:
                header()
        done = 0
        while done < total:
            fit = int((self.y - BOTTOM) // lead)
            if fit < 1:
                self.new_page()
                if header:
                    header()
                continue
            part = min(fit, total - done)
            for x, lines, font, colour in cells:
                self.draw(x, self.y, lines[done:done + part], size, font, colour)
            self.y -= lead * part
            self.fresh = False
            done += part

    def text(self, text, size=BODY, font="F1", indent=0, before=3.0, colour=INK, example=False):
        if not text:
            return
        self.space(before)
        lines, lead = _lines(text, font, size, WIDTH - indent), size * 1.3
        while lines:
            fit = int((self.y - BOTTOM) // lead)
            if fit < 1:
                self.new_page()
                continue
            self.draw(LEFT + indent, self.y, lines[:fit], size, font, colour, example)
            self.y -= lead * min(fit, len(lines))
            self.fresh = False
            lines = lines[fit:]

    # ------------------------------------------------------------------------------------------------ elements
    def render(self, node, indent=0):
        if isinstance(node, str) or node.hidden:
            return
        tag, classes = node.tag, node.classes
        if tag == "section":
            if not self.fresh:
                self.new_page()
            self.sections[node.attrs.get("id")] = len(self.pages) - 1
            self.children(node, indent)
        elif tag in HEADINGS:
            self.heading(node, indent)
        elif tag == "table":
            self.table(node, indent)
        elif tag == "svg":
            self.chart(node, indent)
        elif tag == "dl":
            self.pairs(node, indent)
        elif tag in ("ul", "ol"):
            self.items(node, indent)
        elif "sign" in classes:                                 # two columns, as on screen
            boxes = [k for k in node.kids if isinstance(k, Node)]
            self.room(40 * ((len(boxes) + 1) // 2))
            for i in range(0, len(boxes), 2):
                self.space(26)
                pair = list(zip((LEFT + indent, LEFT + indent + 260), boxes[i:i + 2]))
                for x, _ in pair:
                    self.rule(x, 220, self.y)
                self.y -= 2
                self.row([(x, _lines(text_of(box), "F1", BODY, 220), "F1", MUTED) for x, box in pair], BODY)
        else:
            if "card" in classes or "finding" in classes:
                self.room(80)
                self.space(8)
                self.rule(LEFT + indent, WIDTH - indent, self.y)
                self.y -= 2
            self.children(node, indent)

    def children(self, node, indent):
        """Block children are drawn one by one; the text and inline elements between them make paragraphs."""
        run = []
        colour = MUTED if {"meta", "muted"} & set(node.classes) else INK
        size = SMALL if "small" in node.classes else BODY

        def flush():
            self.text(_clean(run, "pre" in node.classes), size, indent=indent, colour=colour)
            run.clear()

        for kid in node.kids:
            if isinstance(kid, Node) and kid.tag in BLOCKS:
                flush()
                self.render(kid, indent)
            elif not (isinstance(kid, Node) and kid.tag == "head"):
                if isinstance(kid, Node) and list(k for k in kid.kids if isinstance(k, Node) and k.tag in BLOCKS):
                    flush()
                    self.render(kid, indent)
                else:
                    run.append(kid)
        flush()

    def heading(self, node, indent):
        size, before = HEADINGS[node.tag]
        num = [k for k in node.kids if isinstance(k, Node) and "num" in k.classes]
        text = _clean([k for k in node.kids if k not in num])
        if num:
            text = f"{_clean(num)} {text}"
        self.room(before + size * 1.3 + 48)                      # a heading stays with the lines after it
        self.text(text, size, "F2", indent, before, NAVY)
        if node.tag == "h2":
            self.y -= 4
            self.rule(LEFT, WIDTH, self.y, NAVY, 1.2)
            self.y -= 6

    def pairs(self, node, indent):
        label = None
        narrow = 122.0                                          # the label column, in points
        value_x = LEFT + indent + narrow + 8
        for kid in node.kids:
            if not isinstance(kid, Node):
                continue
            if kid.tag == "dt":
                label = _lines(text_of(kid), "F1", BODY, narrow)
                continue
            blocks = [k for k in kid.kids if isinstance(k, Node) and k.tag in BLOCKS]
            self.space(3)
            if blocks:                                                    # "What to do next" holds a list
                self.row([(LEFT + indent, label or [], "F1", MUTED)], BODY)
                self.children(kid, indent + 16)
            else:
                self.row([(LEFT + indent, label or [], "F1", MUTED),
                          (value_x, _lines(text_of(kid), "F1", BODY, RIGHT - value_x), "F1", INK)], BODY)
            label = None

    def items(self, node, indent):
        number = int(node.attrs.get("start") or 1)
        for li in node.kids:
            if not isinstance(li, Node):
                continue
            marker = f"{number}." if node.tag == "ol" else "-"
            number += 1
            body = text_of(li)
            if body == drawable_text(document.CODE_LEGEND):
                self.text(body, indent=indent + 24, before=2, example=True)
                continue
            x = LEFT + indent + 24
            colour = "0.71 0.14 0.09" if "bad" in li.classes else INK
            self.space(2)
            target = next((a.attrs.get("href", "")[1:] for a in li.find("a")), "")
            contents = "toc" in node.classes and target
            self.row([(LEFT + indent + 4, [marker], "F1", MUTED),
                      (x, _lines(body, "F1", BODY, RIGHT - x - (40 if contents else 0)), "F1", colour)], BODY)
            if contents:                                        # the number is known when the section is drawn
                self.contents.append((len(self.pages) - 1, self.y, LEFT + indent, target))

    def table(self, node, indent):
        rows = list(node.find("tr"))
        if not rows:
            return
        head = [text_of(c) for c in rows[0].kids if isinstance(c, Node) and c.tag == "th"]
        data = [[c for c in r.kids if isinstance(c, Node) and c.tag == "td"] for r in rows]
        data = [d for d in data if d]
        texts = [[text_of(c) for c in d] for d in data]
        n = max([len(head)] + [len(d) for d in data])
        size = 8.2 if n <= 4 else SMALL
        width = WIDTH - indent
        gap = 6.0
        usable = width - gap * (n - 1)
        fonts = [MONO if any(len(d) == n and "mono" in d[i].classes for d in data) else "F1" for i in range(n)]
        low, want = [], []
        for i in range(n):
            col = [t[i] for t, d in zip(texts, data) if len(d) == n and "colspan" not in d[i].attrs]
            title = head[i] if i < len(head) else ""
            word = max([wide(w, fonts[i], size) for t in col for w in t.split()]
                       + [wide(w, "F2", size) for w in title.split()] + [12.0])
            low.append(min(word + 0.5, 90.0, usable / n))
            full = max([wide(t, fonts[i], size) for t in col] + [wide(title, "F2", size)])
            want.append(max(low[-1], min(280.0, full + 0.5)))
        if sum(want) > usable:
            extra, span = usable - sum(low), max(1.0, sum(w - m for w, m in zip(want, low)))
            want = [m + extra * (w - m) / span for w, m in zip(want, low)]
        want[want.index(max(want))] += usable - sum(want)
        xs = [LEFT + indent + sum(want[:i]) + gap * i for i in range(n)]

        def header():
            if head:
                self.row([(xs[i], _lines(t, "F2", size, want[i]), "F2", NAVY) for i, t in enumerate(head)], size, keep=False)
                self.rule(LEFT + indent, width, self.y - 2)
                self.y -= 4

        self.space(5)
        self.room(size * 1.3 * 5)
        header()
        for i, (cells, row_texts) in enumerate(zip(data, texts)):
            if len(cells) == 1 and n > 1:                       # a group line, or the second line of the row above
                group = "group" in cells[0].classes
                x = LEFT + indent + (0 if group else 12)
                font = "F2" if group else "F1"
                self.row([(x, _lines(row_texts[0], font, size, RIGHT - x), font, NAVY if group else MUTED)], size,
                         header=header)
            else:
                drawn = [(xs[k], _lines(t, fonts[k], size, want[k]), fonts[k], INK) for k, t in enumerate(row_texts[:n])]
                after = data[i + 1] if i + 1 < len(data) else []
                if len(after) == 1 and n > 1 and "group" not in after[0].classes:   # keep a row with its second line
                    tall = max(len(c[1]) for c in drawn) + len(_lines(texts[i + 1][0], "F1", size, width - 12))
                    if tall * size * 1.3 < 300 and self.y - tall * size * 1.3 < BOTTOM:
                        self.new_page()
                        header()
                self.row(drawn, size, header=header)
            self.y -= 3
        self.y -= 3

    def chart(self, node, indent):
        bars = list(node.find("g"))
        top = max([int(g.attrs.get("data-count") or 0) for g in bars] + [1])
        self.space(4)
        self.room(len(bars) * 16)
        for g in bars:
            name, count = [_clean([t]) for t in g.find("text")]
            sev = g.attrs.get("data-severity")
            length = 300 * int(g.attrs.get("data-count") or 0) / top
            self.draw(LEFT + indent, self.y, [name], BODY)
            if length:
                self.rule(LEFT + indent + 60, length, self.y - BODY * 1.5, BAR.get(sev, BAR["info"]), 9)
            self.draw(LEFT + indent + 66 + length, self.y, [count], BODY)
            self.y -= 16
            self.fresh = False

    def number_contents(self) -> list:
        """Write each section's page number on its contents line; return the links of each page."""
        links = [[] for _ in self.pages]
        for page, y, x, target in self.contents:
            if target not in self.sections:
                continue
            number = str(self.sections[target] + 1)
            self.pages[page].append(f"BT {INK} rg /F1 {BODY:g} Tf 1 0 0 1 {round(RIGHT - wide(number, 'F1', BODY), 2):g} "
                                    f"{round(y, 2):g} Tm {_hex(number)} Tj ET")
            links[page].append(((x, y - 3, RIGHT, y + BODY), self.sections[target]))
        return links

    def streams(self):
        total = len(self.pages)
        out = []
        for n, (ops, found) in enumerate(zip(self.pages, self.found), start=1):
            furniture = [(HEAD_Y, self.head)]
            if found:
                furniture += [(y, line) for line, y in zip(NOTE_LINES, NOTE_Y)]
            furniture.append((FOOTER_Y, footer(n, total)))
            ops = ops + [f"BT {MUTED} rg /F1 {FURNITURE_SIZE:g} Tf 1 0 0 1 {LEFT} {y} Tm {_hex(t)} Tj ET"
                         for y, t in furniture]
            out.append(("\n".join(ops) + "\n").encode("ascii"))
        return out


def html_to_pdf(text: str, data: dict) -> tuple:
    """Return (pdf_bytes, info) for the HTML of case_report.render_case_report. Writes nothing."""
    tree = _Tree()
    tree.feed(text)
    tree.close()
    _join_folded(tree.root)
    head = HEAD_RE.search(text)
    writer = Writer(head.group(1) if head else "")
    for body in tree.root.find("body"):
        for node in body.kids:
            writer.render(node)
    links = writer.number_contents()
    pdf = assemble(writer.streams(), (data.get("generated") or {}).get("time"), FONTS, links)
    return pdf, {"pages": len(writer.pages), "placeholders": sum(writer.found)}
