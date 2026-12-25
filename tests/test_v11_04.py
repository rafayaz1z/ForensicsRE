"""1.1 step 4: run.py report --format pdf draws the professional case report with our own PDF writer: the same
sections, finding ids, numbers and texts as report.html, on A4 pages with page numbers.

The test reads both files with its own small readers. The one allowed difference: the HTML folds long tables and says a
printed copy shows only the first rows; the PDF prints every row, so those two sentences are not in it."""
import re
import sys
import unittest
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fat_builders as F  # noqa: E402
from gui2test import V2Case, findings, run_cli  # noqa: E402

from forensicsre.report import case_report  # noqa: E402
from forensicsre.report.case_pdf import html_to_pdf  # noqa: E402
from forensicsre.report.pdf import NOTE_LINES  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FURNITURE = re.compile(r"(Page \d+ of \d+ - ForensicsRE case report|Case \S+ - Report \S+)$")
FID = re.compile(r"\bF\d{4}\b")
NUMBER = re.compile(r"\d+(?:[.:,]\d+)*")


def pdf_pages(data: bytes) -> list:
    """[[text of each BT..ET block] of each page]; lines of one block are joined as written."""
    pages = []
    for stream in re.findall(rb"stream\n(.*?)\nendstream", data, re.S):
        pages.append(["".join(bytes.fromhex(h.decode()).decode("cp1252") for h in re.findall(rb"<([0-9A-F]*)> Tj", block))
                      for block in re.findall(rb"BT (.*?) ET", stream, re.S)])
    return pages


def body_blocks(pages) -> list:
    return [b for page in pages for b in page if not FURNITURE.match(b) and b not in NOTE_LINES]


class Text(HTMLParser):
    """The visible text of report.html as blocks; without the two sentences about folded rows."""
    BLOCK = {"section", "div", "p", "dl", "dt", "dd", "ul", "ol", "li", "table", "thead", "tbody", "tr", "td", "th",
             "h1", "h2", "h3", "h4", "details", "summary", "svg", "g", "text"}
    SKIP = {"head", "style", "title", "summary"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.blocks, self.cur, self.skip = [], [], 0

    def flush(self):
        text = " ".join("".join(self.cur).split())
        if text and "a printed copy shows only the first" not in text:
            self.blocks.append(text)
        self.cur = []

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.flush()
            self.skip += 1
        elif tag in self.BLOCK:
            self.flush()
        elif tag == "br":
            self.cur.append(" ")

    def handle_endtag(self, tag):
        if tag in self.SKIP:
            self.skip -= 1
        elif tag in self.BLOCK:
            self.flush()

    def handle_data(self, data):
        if not self.skip:
            self.cur.append(data)


def html_blocks(text) -> list:
    p = Text()
    p.feed(text)
    p.close()
    p.flush()
    return p.blocks


def squash(text) -> str:
    return "".join(text.split())


class CasePdf(V2Case):
    def setUp(self):
        super().setUp()
        img = F.FatImage("16")
        img.add_dir("/DOCS")
        img.add_file("/DOCS/kept.txt", b"kept\n" * 50)
        self.gone = [f"/DOCS/G{n:02d}.TXT" for n in range(1, 13)] + [f"/G{n:02d}.TXT" for n in range(13, 41)]
        for n, name in enumerate(self.gone, 1):
            img.add_file(name, b"G" * (100 + n))
        for name in self.gone:
            img.delete(name)
        path = self.tmp / "disk.img"
        path.write_bytes(img.build())
        self.evidence = path
        scan = ROOT / "lab" / "demo_files" / "metasploitable-nmap.xml"
        self.cli("init", "--case-id", "PDF-1", "--examiner", "Examiner A", "--title", "Harbour PDF", "--authorized")
        self.cli("evidence", "add", str(path), "--case", "PDF-1")
        self.cli("evidence", "add", str(scan), "--case", "PDF-1")
        self.cli("analyze", "--case", "PDF-1", "--evidence", "E001")
        self.cli("analyze", "--case", "PDF-1", "--evidence", "E002", "--addon", "vulnerability_check")
        self.cli("recover", "--case", "PDF-1", "--evidence", "E001", "--all")
        self.cli("export", "--case", "PDF-1", "--all")
        self.cli("timeline", "--case", "PDF-1")
        self.cli("finding", "add", "--case", "PDF-1", "--title", "Urdu note اردو and " + "A" * 200, "--severity", "high",
                 "--detail", "Seen on 2026-12-24 at 10:15, 3 copies (<b>not markup</b>).", "--not-checked", "the other 7 disks")

    def cli(self, *argv):
        code, out = run_cli(self.root, *argv)
        self.assertEqual(code, 0, out)
        return out

    def make(self, *extra, number="R0001"):
        self.cli("report", "--case", "PDF-1", "--format", "both", *extra)
        folder = self.root / "cases" / "PDF-1" / "reports" / number
        return (folder / "report.html").read_text(encoding="utf-8"), (folder / "report.pdf").read_bytes()

    def test_same_sections_finding_ids_numbers_and_texts_as_the_html(self):
        html, pdf = self.make()
        pages = pdf_pages(pdf)
        blocks = body_blocks(pages)
        want = html_blocks(html)
        titles = [t if key == "cover" else f"{n} {t}" for n, (key, t) in enumerate(case_report.SECTIONS, 1)]
        titles[0] = case_report.TITLE
        at = [next((i for i, b in enumerate(blocks) if b == t), None) for t in titles]
        self.assertNotIn(None, at, list(zip(titles, at)))
        self.assertEqual(at, sorted(at))
        ids = lambda bs: Counter(FID.findall("\n".join(bs)))
        self.assertEqual({f["id"] for f in findings(self.root, "PDF-1")} - set(ids(blocks)), set())
        self.assertEqual(ids(want) - ids(blocks), Counter())
        self.assertEqual(ids(blocks) - ids(want), Counter())
        numbers = lambda bs: Counter(NUMBER.findall("\n".join(bs)))
        self.assertEqual(numbers(want) - numbers(blocks), Counter())
        whole = squash("".join(blocks))
        missing = [w for w in want if squash(w) not in whole and not re.search(r"[^\x00-\xff‐-€]", w)]
        self.assertEqual(missing, [])

    def test_every_row_of_a_long_table_is_printed(self):
        html, pdf = self.make()
        self.assertIn("a printed copy shows only the first 25", html)
        text = squash("".join(body_blocks(pdf_pages(pdf))))
        self.assertNotIn("printedcopyshowsonly", text)
        for name in self.gone:
            self.assertIn(name.rsplit("/", 1)[1][1:], html, name)
            self.assertIn(name.rsplit("/", 1)[1][1:], text, name)

    def test_a4_page_numbers_and_nothing_active(self):
        _, pdf = self.make()
        pages = pdf_pages(pdf)
        self.assertGreater(len(pages), 10)
        self.assertEqual(pdf.count(b"/MediaBox [0 0 595 842]"), len(pages))
        for n, page in enumerate(pages, 1):
            self.assertIn(f"Page {n} of {len(pages)} - ForensicsRE case report", page)
            self.assertIn("Case PDF-1 - Report R0001", page)
        for bad in (b"/JavaScript", b"/JS", b"/OpenAction", b"/URI", b"/Launch", b"/AcroForm", b"/EmbeddedFile"):
            self.assertNotIn(bad, pdf)
        self.assertEqual(pdf.count(b"/Type /Annot "), pdf.count(b"/Subtype /Link "))    # 1.2: only jumps in the contents
        self.assertEqual(set(re.findall(rb"/BaseFont /([A-Za-z-]+)", pdf)), {b"Helvetica", b"Helvetica-Bold", b"Courier"})
        text = "".join(body_blocks(pages))
        self.assertIn("[U+0627]", text)                                  # Urdu becomes a code, with the note
        self.assertTrue(any(b.startswith("Note: [U+") for page in pages for b in page))
        self.assertIn("<b>not markup</b>", text)

    def test_format_pdf_alone_and_same_input_same_bytes(self):
        self.cli("report", "--case", "PDF-1", "--format", "pdf")
        folder = self.root / "cases" / "PDF-1" / "reports" / "R0001"
        self.assertEqual(sorted(p.name for p in folder.iterdir()), ["honesty-notes.json", "report.pdf"])
        self.assertIn("8 Findings in detail", body_blocks(pdf_pages((folder / "report.pdf").read_bytes())))
        html, _ = self.make(number="R0002")
        data = {"generated": {"time": "2026-12-24T10:00:00+00:00"}}
        self.assertEqual(html_to_pdf(html, data)[0], html_to_pdf(html, data)[0])

    def test_nothing_is_drawn_outside_the_page(self):
        _, pdf = self.make()
        declared = {f"F{i}".encode(): [int(v) for v in table.split()] if table else None for i, table in enumerate(
            (m.group(1) for m in re.finditer(rb"/BaseFont /[A-Za-z-]+ /Encoding /WinAnsiEncoding(?: /FirstChar 32 /LastChar 255 /Widths \[([^\]]*)\])?", pdf)), 1)}
        for font, size, x, y, hexed in re.findall(rb"/(F\d) ([\d.]+) Tf 1 0 0 1 ([\d.]+) ([\d.]+) Tm <([0-9A-F]*)> Tj", pdf):
            widths, raw = declared[font], bytes.fromhex(hexed.decode())
            wide = sum(widths[c - 32] if widths else 600 for c in raw.rstrip()) * float(size) / 1000
            self.assertLessEqual(float(x) + wide, 595 - 40, raw)
            self.assertGreaterEqual(float(y), 20)
            self.assertLessEqual(float(y), 830)

    def test_shared_pdf_holds_no_local_path(self):
        html, pdf = self.make("--share")
        text = squash("".join(b for page in pdf_pages(pdf) for b in page))
        for path in (str(self.evidence), str(self.root), str(self.tmp)):
            self.assertNotIn(squash(path), text)
        self.assertIn("disk.img", text)


if __name__ == "__main__":
    unittest.main()
