"""1.2 step 5 (G78): report.pdf has page numbers and clickable links in its contents, and Helvetica for reading (Courier
stays for hashes). Both fonts are built into PDF readers; nothing is embedded and only the standard library is used.

The test reads the PDF with its own small reader: objects, the page order, links, fonts with their /Widths, and every
drawn line."""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_v11_04 as T  # noqa: E402

from forensicsre.report import case_report  # noqa: E402

LINE = re.compile(rb"/(F\d) ([\d.]+) Tf 1 0 0 1 ([\d.]+) ([\d.]+) Tm <([0-9A-F]*)> Tj")


def objects(pdf) -> dict:
    return {int(n): body for n, body in re.findall(rb"(?m)^(\d+) 0 obj\n(.*?)\nendobj$", pdf, re.S)}


def read(pdf):
    """([page dictionary of each page, in order], [lines of each page], {font name: (base font, {code: width})})."""
    objs = objects(pdf)
    kids = [int(n) for n in re.findall(rb"(\d+) 0 R", re.search(rb"/Kids \[([^\]]*)\]", objs[2]).group(1))]
    pages, lines = [], []
    for n in kids:
        pages.append((n, objs[n]))
        stream = objs[int(re.search(rb"/Contents (\d+) 0 R", objs[n]).group(1))]
        lines.append([(f.decode(), float(s), float(x), float(y), bytes.fromhex(h.decode()))
                      for f, s, x, y, h in LINE.findall(stream)])
    fonts = {}
    for name, n in re.findall(rb"/(F\d) (\d+) 0 R", pages[0][1]):
        body = objs[int(n)]
        base = re.search(rb"/BaseFont /([A-Za-z-]+)", body).group(1).decode()
        table = re.search(rb"/FirstChar (\d+) /LastChar (\d+) /Widths \[([^\]]*)\]", body)
        widths = None
        if table:
            first, last, values = int(table.group(1)), int(table.group(2)), table.group(3).split()
            assert len(values) == last - first + 1
            widths = {first + i: int(v) for i, v in enumerate(values)}
        fonts[name.decode()] = (base, widths)
    return pages, lines, fonts


def links(objs_page):
    """[(x0, y0, x1, y1, target page object)] of one page."""
    out = []
    for rect, target in re.findall(rb"/Subtype /Link /Rect \[([^\]]*)\] /Border \[0 0 0\] /Dest \[(\d+) 0 R /XYZ null null null\]", objs_page):
        out.append((*map(float, rect.split()), int(target)))
    return out


class Contents(T.CasePdf):                     # the same case as test_v11_04; its own tests are not run again here
    def heading_pages(self, pdf) -> list:
        """The page index of each section's heading, in the order of the report's sections."""
        pages = T.pdf_pages(pdf)
        out = [0]
        for n, (key, title) in enumerate(case_report.SECTIONS, 1):
            if key == "cover":
                continue
            found = [i for i, p in enumerate(pages) if f"{n} {title}" in p]
            self.assertEqual(len(found), 1, (title, found))
            out.append(found[0])
        return out

    def entries(self, pdf):
        """[(title, printed page number, link)] of the contents page."""
        pages, lines, _ = read(pdf)
        at = self.heading_pages(pdf)
        toc_page = at[1]
        page_links = links(pages[toc_page][1])
        out = []
        for key, title in case_report.SECTIONS:
            [row] = [ln for ln in lines[toc_page] if ln[4].decode("cp1252").strip() == title and ln[1] < 12]
            number = [ln[4].decode() for ln in lines[toc_page] if ln[3] == row[3] and ln[2] > 400]
            self.assertEqual(len(number), 1, (title, number))
            link = [lk for lk in page_links if lk[1] <= row[3] <= lk[3] and lk[0] <= row[2] <= lk[2]]
            self.assertEqual(len(link), 1, title)
            out.append((title, int(number[0]), link[0]))
        return out

    def test_contents_has_the_right_page_number_and_link_for_every_section(self):
        _, pdf = self.make()
        pages = read(pdf)[0]
        at = self.heading_pages(pdf)
        entries = self.entries(pdf)
        self.assertEqual(len(entries), 14)
        for (title, number, link), index in zip(entries, at):
            self.assertEqual(number, index + 1, title)
            self.assertEqual(link[4], pages[index][0], title)
        self.assertGreater(entries[-1][1], entries[2][1])

    def test_the_links_only_jump_inside_the_file(self):
        _, pdf = self.make()
        self.assertEqual(sum(len(links(p[1])) for p in read(pdf)[0]), 14)
        self.assertEqual(pdf.count(b"/Subtype /Link"), 14)
        for bad in (b"/JavaScript", b"/JS", b"/OpenAction", b"/URI", b"/Launch", b"/GoToR", b"/AcroForm", b"/EmbeddedFile",
                    b"/A <<", b"/AA"):
            self.assertNotIn(bad, pdf)

    def test_helvetica_to_read_courier_for_hashes(self):
        _, pdf = self.make()
        _, lines, fonts = read(pdf)
        by_base = {base: (name, widths) for name, (base, widths) in fonts.items()}
        self.assertEqual(set(by_base), {"Helvetica", "Helvetica-Bold", "Courier"})
        self.assertNotIn(b"/FontFile", pdf)
        # Adobe's published Helvetica widths, a few of them
        regular, bold = by_base["Helvetica"][1], by_base["Helvetica-Bold"][1]
        for ch, a, b in ((" ", 278, 278), ("0", 556, 556), ("A", 667, 722), ("W", 944, 944), ("i", 222, 278),
                         ("m", 833, 889), ("[", 278, 333)):
            self.assertEqual((regular[ord(ch)], bold[ord(ch)]), (a, b), ch)
        used = {}
        for page in lines:
            for name, _, _, _, raw in page:
                used.setdefault(fonts[name][0], []).append(raw.decode("cp1252"))
        self.assertGreater(len(used["Helvetica"]), 5 * len(used["Courier"]) // 10)
        self.assertTrue(any(re.fullmatch(r"[0-9a-f]{20,}", t.strip()) for t in used["Courier"]))

    def test_a_short_path_in_a_table_is_not_broken(self):
        _, pdf = self.make()
        drawn = [ln[4].decode("cp1252").strip() for page in read(pdf)[1] for ln in page]
        self.assertTrue(any(t.startswith("/DOCS/?") and t.endswith(".TXT") for t in drawn))
        self.assertEqual([t for t in drawn if t.endswith("DOCS/?")], [])

    def test_no_line_goes_past_the_margin(self):
        _, pdf = self.make()
        _, lines, fonts = read(pdf)
        for page in lines:
            for name, size, x, y, raw in page:
                widths = fonts[name][1]
                wide = sum(widths[c] if widths else 600 for c in raw.rstrip()) * size / 1000
                self.assertLessEqual(x + wide, 595 - 49.5, raw)
                self.assertGreaterEqual(x, 45)
                self.assertTrue(20 <= y <= 830, raw)


for _name in [n for n in vars(T.CasePdf) if n.startswith("test_")]:
    setattr(Contents, _name, None)


if __name__ == "__main__":
    unittest.main()
