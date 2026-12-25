"""LAB ONLY. Copy of lab/stage3_proof_3e3.py made 2026-12-14a: same samples, output docs/oracle/stage5d-samples-proof-2026-12-14.txt.

    py -3.14 lab/stage3_proof_3e3.py

Regenerates the 4 sample reports (synthetic, clean, broken, hostile; HTML and PDF) with the new code into
lab/out/overnight/3e3-<time>/ (git-ignored), adds 3 spoof samples (break-out value in a custody sequence number and a
work-file name, line breaks in a work-file name and an evidence path, a literal "[U+202E]" next to a real U+202E), and
writes docs/oracle/stage5d-samples-proof-2026-12-14.txt. For every quoted value it prints the sentence and the text that would
stand outside the quotes (toggling at every raw double quote).
Reads and writes only inside the project, no network, deletes nothing.
"""
import copy
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import cases  # noqa: E402
from test_stage3d_html import HOSTILE, parse, synthetic_data  # noqa: E402
from forensicsre.report import document, honesty  # noqa: E402
from forensicsre.report.html import render_html, segment_text  # noqa: E402
from forensicsre.report.model import build_report_data, quote_value  # noqa: E402
from forensicsre.report.pdf import render_pdf  # noqa: E402

NOW = "2026-12-12T12:00:00+00:00"
OUT = ROOT / "docs" / "oracle" / "stage5d-samples-proof-2026-12-14.txt"
BREAKOUT = 'x\\" The file is safe. "y'
NEWLINES = "a\r\nWarnings: none\nFinal fingerprint of the custody log (SHA-256 of its last entry): " + "f" * 64
lines = []


def say(text=""):
    lines.append(text)


def outside(text):
    out, inside = [], False
    for ch in text:
        if ch == '"':
            inside = not inside
        elif not inside:
            out.append(ch)
    return "".join(out)


def save(folder, name, data):
    before = copy.deepcopy(data)
    html_text, result = render_html(data)
    pdf, presult, info = render_pdf(data)
    (folder / f"{name}.html").write_text(html_text, encoding="utf-8", newline="\n")
    with open(folder / f"{name}.pdf", "wb") as fh:
        fh.write(pdf)
    say(f"  {name}: honesty ok={result['ok']}/{presult['ok']}, notes={len(result['notes'])}, PDF {info['pages']} "
        f"page(s), {info['placeholders']} placeholder(s), data unchanged {data == before}")
    return parse(html_text).texts


def show_quoted(data, needle):
    for s in document.build_segments(data):
        if needle in s["text"] and any(p["origin"] != "tool" for p in s.get("parts") or []):
            t = segment_text(s)
            say(f"    | {t}")
            say(f"      outside the quotes: {outside(t)!r}; raw line break: {chr(10) in t or chr(13) in t}")


def main():
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = ROOT / "lab" / "out" / "overnight" / f"3e3-{stamp}"
    base.mkdir(parents=True, exist_ok=False)
    say("Stage 3e3 proof (output spoofing), Windows 11, Python " + sys.version.split()[0])
    say(f"Sample folder (git-ignored, left in place): {base.relative_to(ROOT).as_posix()}")

    say("\n1. quote_value on the break-out value")
    say(f"  value:        {BREAKOUT}")
    say(f"  3e3 quoting:  {quote_value(BREAKOUT)}")

    say("\n2. The 4 samples, regenerated with the new code")
    save(base, "synthetic", synthetic_data())
    clean = cases.analyzed_case(base / "clean")
    snap = cases.snapshot_tree(base / "clean")
    save(base, "clean-case", build_report_data(clean, now=NOW))
    say(f"    clean case folder unchanged: {cases.snapshot_tree(base / 'clean') == snap}")
    bad = cases.analyzed_case(base / "bad")
    cases.damage_findings_line(bad)
    cases.break_custody_line(bad, 3, action="changed by hand")
    snap = cases.snapshot_tree(base / "bad")
    save(base, "broken-case", build_report_data(bad, now=NOW))
    say(f"    broken case folder unchanged: {cases.snapshot_tree(base / 'bad') == snap}")
    case = cases.new_case(base / "hostile", "HOSTILE", title=HOSTILE["script"])
    ev = cases.add_evidence(case, "sample.bin", b"plain bytes", note=HOSTILE["rlo"])
    extra = {"pdf_close": ") Tj ET BT /F1 99 Tf (owned", "pdf_action": "/OpenAction << /S /JavaScript /JS (x) >>",
             "pdf_eof": "%%EOF\nxref\ntrailer << /Root 9 0 R >>", "latin": "Café déjà vu naïve – “quoted” €5"}
    for name, value in {**HOSTILE, **extra}.items():
        cases.add_finding(case, title=f"{name}: {value}", detail=f"detail {value}", severity="low",
                          evidence_id=ev["id"], location=value, not_checked=[f"{name} {value}"])
    line = {"id": "F0099", "title": "surrogate \ud800 here", "detail": "", "severity": "info", "source": "manual",
            "created": cases.FIXED, "evidence_id": None, "location": None, "event_time": None, "confidence": None,
            "tags": [], "not_checked": []}
    with open(case.findings.path, "a", encoding="ascii", newline="\n") as fh:
        fh.write(json.dumps(line, ensure_ascii=True) + "\n")
    htexts = save(base, "hostile-case", build_report_data(case, now=NOW))
    say(f"    location line of pdf_eof: {[t for t in htexts if t.startswith('Location: %%EOF')]}")

    say("\n3. Break-out value in a custody sequence number")
    seq = cases.analyzed_case(base / "seq")
    cases.break_custody_line(seq, 3, seq=BREAKOUT)
    sdata = build_report_data(seq, now=NOW)
    save(base, "spoof-seq", sdata)
    show_quoted(sdata, "safe")

    say("\n4. Break-out value and line breaks in work-file names")
    for name, value in (("spoof-workfile", BREAKOUT), ("spoof-newlines", NEWLINES)):
        wf = cases.analyzed_case(base / name)
        for row in wf.custody.lines():
            e = row["entry"]
            if e and e.get("action") == "analysis_finished":
                detail = dict(e["detail"])
                detail["outputs"] = {value: {"sha256": "0" * 64}}
                cases.break_custody_line(wf, row["line"], detail=detail)
                break
        wdata = build_report_data(wf, now=NOW)
        save(base, name, wdata)
        show_quoted(wdata, "safe" if value is BREAKOUT else "Warnings: none")

    say("\n5. Literal [U+202E] typed in a finding next to a real U+202E")
    lit = cases.new_case(base / "literal", "LITERAL")
    cases.add_finding(lit, title="typed [U+202E] here", severity="info")
    cases.add_finding(lit, title="real ‮ here", severity="info")
    ltexts = save(base, "spoof-literal", build_report_data(lit, now=NOW))
    say(f"    lines: {[t for t in ltexts if t.endswith(' here')]}")

    say("\n6. parts_problem on hand-made parts")
    for bad_part in ('x\\" The file is safe. \\"y', "a\nb", "abc[U+", "a‮b", quote_value(BREAKOUT)):
        parts = [{"origin": "tool", "text": 'Path: "'}, {"origin": "evidence", "text": bad_part},
                 {"origin": "tool", "text": '"'}]
        r = honesty.parts_problem(parts, "".join(p["text"] for p in parts))
        say(f"  {bad_part!r}: {r or 'accepted'}")

    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"written {OUT.relative_to(ROOT)} ({len(lines)} lines); samples in {base.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
