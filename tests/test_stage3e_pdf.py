"""Stage 3 checkpoint 3e: our own small PDF writer (decision Q1; docs/OVERNIGHT_LOG.md decisions D5 to D7).

pdf.render_pdf(data) returns (pdf_bytes, honesty_result, info) built from the SAME honesty-checked segments as the HTML.
Latin text only (Courier, WinAnsi): any other character becomes a visible placeholder [U+XXXX] and the page carries a
note. Every text is a hex string, so evidence text can never add PDF commands. No actions, links, scripts or files.

The test has its own small PDF reader (xref, page tree, content streams); it does not use pdf.py to read the result.
The module is imported inside each test so every test fails on its own while it does not exist.
"""
import copy
import importlib
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from test_stage3d_html import HOSTILE, synthetic_data  # noqa: E402
from forensicsre.report import document  # noqa: E402
from forensicsre.report.html import visible  # noqa: E402
from forensicsre.report.model import build_report_data  # noqa: E402

NOW = "2026-12-12T12:00:00+00:00"
FORBIDDEN_PDF = (b"/JavaScript", b"/JS", b"/OpenAction", b"/AA", b"/URI", b"/Launch", b"/EmbeddedFile",
                 b"/AcroForm", b"/Annots", b"/SubmitForm", b"/GoToR", b"/RichMedia", b"/XFA")
PDF_HOSTILE = {"pdf_close": ") Tj ET BT /F1 99 Tf (owned", "pdf_action": "/OpenAction << /S /JavaScript /JS (x) >>",
               "pdf_eof": "%%EOF\nxref\ntrailer << /Root 9 0 R >>", "latin": "Café déjà vu naïve – “quoted” €5"}


def pdf_mod():
    return importlib.import_module("forensicsre.report.pdf")


def html_mod():
    return importlib.import_module("forensicsre.report.html")


# ----- the test's own small PDF reader -------------------------------------------------------------------------------

def read_objects(pdf: bytes) -> dict:
    """Follow startxref and the xref table; return {number: object bytes}. Fails the test on a broken table."""
    m = re.search(rb"startxref\s+(\d+)\s+%%EOF\s*$", pdf)
    assert m, "no startxref / %%EOF at the end"
    xref_at = int(m.group(1))
    assert pdf[xref_at:xref_at + 4] == b"xref", "startxref does not point at the xref table"
    head = re.match(rb"xref\s+0\s+(\d+)\s*\n", pdf[xref_at:])
    assert head, "xref table header not readable"
    count = int(head.group(1))
    pos = xref_at + head.end()
    objects = {}
    for number in range(count):
        entry = pdf[pos:pos + 20]
        assert len(entry) == 20 and entry[-2:] in (b" \n", b"\r\n"), f"xref entry {number} is not 20 bytes"
        offset, kind = int(entry[:10]), entry[17:18]
        pos += 20
        if kind != b"n":
            continue
        obj = re.match(rb"(\d+) 0 obj\b(.*?)\bendobj", pdf[offset:], re.S)
        assert obj and int(obj.group(1)) == number, f"xref offset of object {number} is wrong"
        objects[number] = obj.group(2)
    return objects


def ref(body: bytes, key: bytes):
    m = re.search(rb"/" + key + rb"\s+(\d+) 0 R", body)
    return int(m.group(1)) if m else None


def stream_of(body: bytes) -> bytes:
    m = re.search(rb"/Length (\d+)\s*>>\s*stream\n", body)
    assert m, "stream without a direct /Length"
    data = body[m.end():m.end() + int(m.group(1))]
    assert body[m.end() + int(m.group(1)):].lstrip().startswith(b"endstream"), "stream length is wrong"
    return data


def pages_text(pdf: bytes) -> list:
    """Text lines of each page, in drawing order (list of lists of str)."""
    objects = read_objects(pdf)
    trailer = pdf[pdf.rindex(b"trailer"):]
    root = objects[ref(trailer, b"Root")]
    pages = objects[ref(root, b"Pages")]
    kids = [int(k) for k in re.findall(rb"(\d+) 0 R", re.search(rb"/Kids\s*\[(.*?)\]", pages, re.S).group(1))]
    out = []
    for kid in kids:
        content = stream_of(objects[ref(objects[kid], b"Contents")])
        assert b"(" not in content, "a literal string in the content stream (all text must be hex)"
        out.append([bytes.fromhex(h.decode("ascii")).decode("cp1252")
                    for h in re.findall(rb"<([0-9A-Fa-f]*)>\s*Tj", content)])
    return out


def drawn(text: str) -> str:
    """The test's own idea of what the PDF may draw: WinAnsi printable characters, everything else [U+XXXX]."""
    out = []
    for ch in visible(text):
        if ch in "\n\t":
            out.append(" ")
            continue
        try:
            ok = ord(ch) >= 0x20 and len(ch.encode("cp1252")) == 1
        except UnicodeEncodeError:
            ok = False
        out.append(ch if ok else f"[U+{ord(ch):04X}]")
    return "".join(out)


def squash(text: str) -> str:
    return re.sub(r"\s+", "", text)


class Base(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def render(self, data):
        return pdf_mod().render_pdf(data)

    def body_lines(self, pdf_bytes):
        """All text lines without the page furniture (page number line and placeholder note)."""
        mod = pdf_mod()
        out = []
        for lines in pages_text(pdf_bytes):
            out += [ln for ln in lines if not mod.is_furniture(ln)]
        return out

    def hostile_case(self):
        case = cases.new_case(self.base, "HOSTILE", title=HOSTILE["script"])
        ev = cases.add_evidence(case, "sample.bin", b"plain bytes", note=HOSTILE["rlo"])
        for name, text in {**HOSTILE, **PDF_HOSTILE}.items():
            cases.add_finding(case, title=f"{name}: {text}", detail=f"detail {text}", severity="low",
                              evidence_id=ev["id"], location=text, not_checked=[f"{name} {text}"])
        return case


class StructureTests(Base):
    def test_valid_pdf_shape(self):
        pdf, result, info = self.render(synthetic_data())
        self.assertTrue(pdf.startswith(b"%PDF-1.4\n"))
        self.assertTrue(pdf.endswith(b"%%EOF\n"))
        self.assertTrue(result["ok"])
        objects = read_objects(pdf)
        self.assertGreaterEqual(len(objects), 6)
        self.assertEqual(info["pages"], len(pages_text(pdf)))

    def test_same_data_same_bytes(self):
        self.assertEqual(self.render(synthetic_data())[0], self.render(synthetic_data())[0])

    def test_no_actions_links_scripts_or_files(self):
        for data in (synthetic_data(), build_report_data(self.hostile_case(), now=NOW)):
            pdf = self.render(data)[0]
            for bad in FORBIDDEN_PDF:
                self.assertNotIn(bad, pdf, bad)

    def test_only_builtin_fonts(self):
        pdf = self.render(synthetic_data())[0]
        fonts = set(re.findall(rb"/BaseFont\s*/([A-Za-z-]+)", pdf))
        self.assertEqual(fonts, {b"Courier", b"Courier-Bold"})
        self.assertNotIn(b"/FontFile", pdf)

    def test_every_page_has_a_page_number(self):
        pdf, _, info = self.render(build_report_data(self.hostile_case(), now=NOW))
        pages = pages_text(pdf)
        self.assertGreater(len(pages), 1)
        for n, lines in enumerate(pages, start=1):
            self.assertTrue(any(f"Page {n} of {len(pages)}" in ln for ln in lines), n)

    def test_page_furniture_has_no_verdict_words(self):
        honesty = importlib.import_module("forensicsre.report.honesty")
        mod = pdf_mod()
        self.assertEqual(honesty.verdict_words(mod.PLACEHOLDER_NOTE), [])
        self.assertEqual(honesty.verdict_words(mod.footer(3, 7)), [])
        self.assertTrue(mod.is_furniture(mod.footer(3, 7)))
        self.assertTrue(mod.is_furniture(mod.PLACEHOLDER_NOTE))
        self.assertFalse(mod.is_furniture("Page 3 of 7 is what the examiner wrote"))


class TextTests(Base):
    def test_text_equals_the_checked_segments(self):
        for data in (synthetic_data(), build_report_data(cases.analyzed_case(self.base), now=NOW)):
            pdf = self.render(data)[0]
            # 3f1: the code legend is an exact sentence, drawn as written (not coded)
            expected = squash("".join(s["text"] if html_mod().is_exact(s) else drawn(s["text"])
                                      for s in document.build_segments(data)))
            self.assertEqual(squash("".join(self.body_lines(pdf))), expected)

    def test_lines_fit_the_page(self):
        pdf = self.render(build_report_data(self.hostile_case(), now=NOW))[0]
        mod = pdf_mod()
        for lines in pages_text(pdf):
            for ln in lines:
                self.assertLessEqual(len(ln), mod.MAX_CHARS_BODY, ln[:60])

    def test_latin_text_is_drawn_as_is(self):
        self.assertEqual(pdf_mod().pdf_text(PDF_HOSTILE["latin"]), PDF_HOSTILE["latin"])

    def test_placeholders(self):
        t = pdf_mod().pdf_text
        self.assertEqual(t("ا"), "[U+0627]")
        self.assertEqual(t("a‮b"), "a[U+202E]b")
        self.assertEqual(t("x\x00y"), "x[U+0000]y")
        self.assertEqual(t("🔍"), "[U+1F50D]")
        self.assertEqual(t("中"), "[U+4E2D]")
        self.assertEqual(t("a\ud800b"), "a[U+D800]b")

    def test_no_placeholder_note_for_latin_report(self):
        pdf, _, info = self.render(synthetic_data())
        self.assertEqual(info["placeholders"], 0)
        self.assertFalse(any(pdf_mod().NOTE_LINES[0] in ln for p in pages_text(pdf) for ln in p))   # 3f1: note in lines

    def test_non_latin_text_gives_placeholders_and_a_note(self):
        case = cases.new_case(self.base, "URDU", title="Urdu case")
        cases.add_finding(case, title="Note: " + HOSTILE["urdu"], severity="info")
        pdf, _, info = self.render(build_report_data(case, now=NOW))
        self.assertGreater(info["placeholders"], 0)
        pages = pages_text(pdf)
        joined = "".join(ln for p in pages for ln in p)
        self.assertIn("[U+06CC][U+06C1]", joined)       # the first two letters of the Urdu note
        legend = re.sub(r"\s+", " ", getattr(document, "CODE_LEGEND", ""))
        for lines in pages:
            # 3f1: the code legend's examples ([U+202E], [U+005B]) are not placeholders and bring no note
            has_placeholder = any(re.search(r"\[U\+[0-9A-F]{4,6}\]", ln) for ln in lines
                                  if not pdf_mod().is_furniture(ln) and not (legend and ln.strip() in legend))
            self.assertEqual(has_placeholder, pdf_mod().has_note(lines))                # 3f1: note in lines

    def test_hostile_text_stays_text(self):
        data = build_report_data(self.hostile_case(), now=NOW)
        pdf, result, info = self.render(data)
        self.assertTrue(result["ok"], result["problems"])
        read_objects(pdf)                                # the structure is still valid
        body = "".join(self.body_lines(pdf))
        # 3e3: tool and evidence lines (here "Location: %%EOF\nxref ...") show line breaks as [U+000A] / [U+000D]
        def drawn_segment(s):
            if html_mod().is_exact(s):                     # 3f1: the code legend is drawn as written
                return s["text"]
            # D-22 (session 2026-12-13): headings are one line for every origin, like tool and evidence lines
            if s["origin"] not in ("tool", "evidence") and s.get("kind") not in ("h1", "h2", "h3"):
                return drawn(s["text"])
            return "".join("[U+%04X]" % ord(piece) if piece in "\r\n" else drawn(piece)
                           for piece in re.split(r"([\r\n])", s["text"]))
        expected = squash("".join(drawn_segment(s) for s in document.build_segments(data)))
        self.assertEqual(squash(body), expected)         # nothing dropped, nothing added, long line whole
        self.assertIn(squash(PDF_HOSTILE["pdf_close"]), squash(body))
        self.assertIn(squash(HOSTILE["long"]), squash(body))
        self.assertIn("invoice[U+202E]gpj.exe", body)
        self.assertEqual(pdf.count(b"%%EOF"), 1)
        for ch in ("‮", "\x00"):
            self.assertNotIn(ch.encode("utf-8"), pdf)


class SafetyTests(Base):
    def test_dishonest_document_is_refused(self):
        honesty = importlib.import_module("forensicsre.report.honesty")
        real = document.build_segments

        def bad(data):
            return real(data) + [{"section": "summary", "origin": "tool", "kind": "p", "text": "Proven attack."}]
        with mock.patch.object(document, "build_segments", bad):
            with self.assertRaises(honesty.HonestyError):
                self.render(synthetic_data())

    def test_data_is_not_changed(self):
        data = synthetic_data()
        before = copy.deepcopy(data)
        self.render(data)
        self.assertEqual(data, before)

    def test_rendering_writes_no_file(self):
        case = cases.analyzed_case(self.base)
        data = build_report_data(case, now=NOW)
        snap = cases.snapshot_tree(self.base)
        self.render(data)
        self.assertEqual(cases.snapshot_tree(self.base), snap)


if __name__ == "__main__":
    unittest.main()
