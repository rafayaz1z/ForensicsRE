"""LAB ONLY (2026-12-14a). Checks that the code legend of a saved sample PDF fits the page width.

    py -3.14 lab/stage5d_legend_width.py <sample.pdf> [pdftotext.txt]

Reads the PDF with our own lab reader (lab/pdf_text_check.py), finds the lines of the code legend (from
"Codes such as" to "keeps the exact name."), and checks each line is at most MAX_CHARS_BODY characters (91 Courier
letters at 9 points = 495 points, the text width between the margins). With a pdftotext -layout file (from Ubuntu)
it checks the same lines there. Reads only; prints the result.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "lab")]
import pdf_text_check  # noqa: E402
from forensicsre.report.pdf import MAX_CHARS_BODY, WIDTH  # noqa: E402


def legend_lines(lines):
    start = next(i for i, ln in enumerate(lines) if "Codes such as" in ln)
    end = next(i for i in range(start, len(lines)) if "keeps the exact name." in lines[i])
    return [ln.rstrip() for ln in lines[start:end + 1]]


def report(label, lines):
    leg = legend_lines(lines)
    widest = max(len(ln.strip()) for ln in leg)
    ok = widest <= MAX_CHARS_BODY
    print(f"{label}: legend has {len(leg)} lines, widest {widest} characters, limit {MAX_CHARS_BODY} "
          f"({WIDTH:g} points): {'FITS' if ok else 'TOO WIDE'}")
    for ln in leg:
        print(f"  [{len(ln.strip()):3d}] {ln.strip()}")
    return ok


pdf = Path(sys.argv[1])
ok = report("our reader", [ln for page in pdf_text_check.extract_pages(pdf.read_bytes()) for ln in page])
if len(sys.argv) > 2:
    ok = report("pdftotext -layout", Path(sys.argv[2]).read_text(encoding="utf-8").splitlines()) and ok
sys.exit(0 if ok else 1)
