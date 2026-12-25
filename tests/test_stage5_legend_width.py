"""Follow-up 2026-12-14b: every line of the code legend in the PDF is at most 85 characters (6 under the 91-character
text width), so the legend never fills a line to the margin. Checked on the PDF line layout and on the saved PDF text
(read back with the test's own small reader from tests/test_stage3e_pdf.py)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_stage3d_html import synthetic_data  # noqa: E402

LIMIT = 85


class LegendWidthTests(unittest.TestCase):
    def test_layout_lines_of_the_legend(self):
        from forensicsre.report import document, pdf
        pages = pdf._layout(document.build_segments(synthetic_data()))
        legend = [line[4] for page in pages for line in page if line[5]]
        self.assertGreaterEqual(len(legend), 2)
        self.assertEqual(" ".join(legend), document.CODE_LEGEND)            # same words, only the line breaks differ
        for text in legend:
            self.assertLessEqual(len(text), LIMIT, text)

    def test_limit_constant(self):
        from forensicsre.report import pdf
        self.assertEqual(pdf.LEGEND_MAX_CHARS, LIMIT)
        self.assertLessEqual(pdf.LEGEND_MAX_CHARS, pdf.MAX_CHARS_BODY - 6)

    def test_saved_pdf_text(self):
        import test_stage3e_pdf as T
        from forensicsre.report import document
        from forensicsre.report.pdf import render_pdf
        blob = render_pdf(synthetic_data())[0]
        lines = [ln for page in T.pages_text(blob) for ln in page]
        start = next(i for i, ln in enumerate(lines) if ln.startswith("Codes such as"))
        end = next(i for i in range(start, len(lines)) if lines[i].endswith("keeps the exact name."))
        self.assertEqual(" ".join(lines[start:end + 1]), document.CODE_LEGEND)
        for text in lines[start:end + 1]:
            self.assertLessEqual(len(text), LIMIT, text)


if __name__ == "__main__":
    unittest.main()
