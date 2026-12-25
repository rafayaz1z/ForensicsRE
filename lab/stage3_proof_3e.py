"""LAB ONLY. Proof for Stage 3 checkpoint 3e (own PDF writer), overnight run (docs/OVERNIGHT_LOG.md, decision D5).

    py -3.14 lab/stage3_proof_3e.py

For each hand-built case it makes the HTML and the PDF report, reads the PDF back with lab/pdf_text_check.py (a separate
reader that does not import pdf.py) and compares the PDF text with the HTML text, "apart from the placeholders": every
HTML character that is not a WinAnsi letter is mapped to [U+XXXX] by THIS script's own rule, whitespace is ignored.
Writes docs/oracle/stage3e-proof-2026-12-12.txt and saves the PDF and HTML files in lab/out/overnight/3e-<time>/
(git-ignored, left in place) for the morning check with pdftotext and two PDF readers.
Reads and writes only inside the project, no network, deletes nothing.
"""
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "lab")]

import cases  # noqa: E402
import pdf_text_check  # noqa: E402
from test_stage3d_html import HOSTILE, parse, synthetic_data  # noqa: E402
from forensicsre.report.html import render_html  # noqa: E402
from forensicsre.report.model import build_report_data  # noqa: E402
from forensicsre.report.pdf import render_pdf  # noqa: E402

NOW = "2026-12-12T12:00:00+00:00"
OUT = ROOT / "docs" / "oracle" / "stage3e-proof-2026-12-12.txt"
FURNITURE = re.compile(r"Page \d+ of \d+ - ForensicsRE case report|Note: \[U\+XXXX\] = .*")
FORBIDDEN = (b"/JavaScript", b"/JS", b"/OpenAction", b"/AA", b"/URI", b"/Launch", b"/EmbeddedFile", b"/AcroForm",
             b"/Annots", b"/FontFile")
lines = []


def say(text=""):
    lines.append(text)


def latin_or_code(text: str) -> str:
    out = []
    for ch in text:
        if ch.isspace():
            continue
        try:
            ok = ord(ch) >= 0x20 and len(ch.encode("cp1252")) == 1
        except UnicodeEncodeError:
            ok = False
        out.append(ch if ok else f"[U+{ord(ch):04X}]")
    return "".join(out)


def compare(label, data, folder, name):
    html_text, _ = render_html(data)
    pdf, result, info = render_pdf(data)
    (folder / f"{name}.html").write_text(html_text, encoding="utf-8", newline="\n")
    with open(folder / f"{name}.pdf", "wb") as fh:
        fh.write(pdf)
    pages = pdf_text_check.extract_pages(pdf)
    body = [ln for p in pages for ln in p if not FURNITURE.fullmatch(ln)]
    furniture = [ln for p in pages for ln in p if FURNITURE.fullmatch(ln)]
    html_side = latin_or_code("".join(parse(html_text).texts))
    pdf_side = re.sub(r"\s+", "", "".join(body))
    say(f"  {label}: {name}.pdf {len(pdf)} bytes, SHA-256 {hashlib.sha256(pdf).hexdigest()[:16]}..., "
        f"{info['pages']} page(s), {info['placeholders']} placeholder(s), honesty ok={result['ok']}")
    say(f"    PDF text (read back by the lab reader) equals the HTML text apart from placeholders: "
        f"{pdf_side == html_side} ({len(pdf_side)} vs {len(html_side)} characters without whitespace)")
    if pdf_side != html_side:
        i = next(i for i, (a, b) in enumerate(zip(pdf_side, html_side)) if a != b)
        say(f"      first difference at {i}: PDF {pdf_side[i:i + 40]!r} / HTML {html_side[i:i + 40]!r}")
    pages_with_codes = [n for n, p in enumerate(pages, 1)
                        if any(re.search(r"\[U\+[0-9A-F]{4,6}\]", ln) for ln in p if not FURNITURE.fullmatch(ln))]
    pages_with_note = [n for n, p in enumerate(pages, 1) if any(ln.startswith("Note: [U+XXXX]") for ln in p)]
    say(f"    pages with placeholders: {pages_with_codes or 'none'}; pages with the note: {pages_with_note or 'none'}; "
        f"same: {pages_with_codes == pages_with_note}")
    say(f"    page number lines: {sum(1 for f in furniture if f.startswith('Page '))} of {len(pages)}; longest line: "
        f"{max((len(ln) for p in pages for ln in p), default=0)} characters")
    say(f"    forbidden PDF keys present: {[k.decode() for k in FORBIDDEN if k in pdf] or 'none'}; "
        f"%%EOF count: {pdf.count(b'%%EOF')}; same bytes on a second run: {render_pdf(data)[0] == pdf}")
    return pdf


def main():
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = ROOT / "lab" / "out" / "overnight" / f"3e-{stamp}"
    base.mkdir(parents=True, exist_ok=False)
    say("Stage 3e proof (own PDF writer), Windows 11, Python " + sys.version.split()[0])
    say(f"Working folder (git-ignored, left in place): {base.relative_to(ROOT)}")
    say("Reader: lab/pdf_text_check.py (written from scratch, does not import pdf.py; same author, so NOT an "
        "independent oracle; decision D5)")

    say("\n0. Reader self-check on hand-written PDFs (features our writer does not use)")
    for label, ok in pdf_text_check.self_check():
        say(f"  {label}: {ok}")

    say("\nA. Synthetic report (all Latin text)")
    compare("synthetic", synthetic_data(), base, "synthetic")

    say("\nB. Hand-built analyzed case")
    clean = cases.analyzed_case(base / "clean")
    before = cases.snapshot_tree(base / "clean")
    compare("clean case", build_report_data(clean, now=NOW), base, "clean-case")
    say(f"    case folder unchanged: {cases.snapshot_tree(base / 'clean') == before}")

    say("\nC. Broken case (damaged findings line, broken custody chain)")
    bad = cases.analyzed_case(base / "bad")
    cases.damage_findings_line(bad)
    cases.break_custody_line(bad, 3, action="changed by hand")
    compare("broken case", build_report_data(bad, now=NOW), base, "broken-case")

    say("\nD. Hostile and non-Latin text (Urdu, Chinese, emoji, RLO, NUL, PDF-command text, 20,000-character line)")
    case = cases.new_case(base / "hostile", "HOSTILE", title=HOSTILE["script"])
    ev = cases.add_evidence(case, "sample.bin", b"plain bytes", note=HOSTILE["rlo"])
    extra = {"pdf_close": ") Tj ET BT /F1 99 Tf (owned", "pdf_action": "/OpenAction << /S /JavaScript /JS (x) >>",
             "latin": "Café déjà vu naïve – “quoted” €5"}
    for name, value in {**HOSTILE, **extra}.items():
        cases.add_finding(case, title=f"{name}: {value}", detail=f"detail {value}", severity="low",
                          evidence_id=ev["id"], location=value, not_checked=[f"{name} {value}"])
    line = {"id": "F0099", "title": "surrogate \ud800 here", "detail": "", "severity": "info", "source": "manual",
            "created": cases.FIXED, "evidence_id": None, "location": None, "event_time": None, "confidence": None,
            "tags": [], "not_checked": []}
    with open(case.findings.path, "a", encoding="ascii", newline="\n") as fh:
        fh.write(json.dumps(line, ensure_ascii=True) + "\n")
    compare("hostile case", build_report_data(case, now=NOW), base, "hostile-case")

    say("\nMorning check (not run tonight): copy the folder above to the Ubuntu VM and run")
    say("  pdftotext -layout <file>.pdf - | less      (text must match the HTML apart from [U+XXXX] placeholders)")
    say("  qpdf --check <file>.pdf                     (if qpdf is installed; structure check)")
    say("and open each PDF in two readers (for example Edge and Firefox on Windows, or Evince on Ubuntu).")

    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"written {OUT.relative_to(ROOT)} ({len(lines)} lines)")


if __name__ == "__main__":
    main()
