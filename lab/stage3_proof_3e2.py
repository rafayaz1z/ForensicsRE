"""LAB ONLY. Proof for Stage 3 checkpoint 3e2 (fixes from the read-only review of the overnight run).

    py -3.14 lab/stage3_proof_3e2.py

Regenerates the 4 sample reports (HTML and PDF) of the 3e proof with the new code into lab/out/overnight/3e2-<time>/
(git-ignored) and writes docs/oracle/stage3e2-proof-2026-12-12.txt. Checks: heading CSS, "Case name:" label, fixed PDF
/Producer, G28 point 1 (listed words inside quoted values from evidence no longer refuse the report, tool words still
do), approved add-on names, the broken-chain caveats, data and case folders unchanged.
Reads and writes only inside the project, no network, deletes nothing.
"""
import copy
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import cases  # noqa: E402
from test_stage3d_html import HOSTILE, parse, synthetic_data  # noqa: E402
from forensicsre.report import document, honesty  # noqa: E402
from forensicsre.report.html import STYLE, render_html  # noqa: E402
from forensicsre.report.model import build_report_data  # noqa: E402
from forensicsre.report.pdf import render_pdf  # noqa: E402

NOW = "2026-12-12T12:00:00+00:00"
OUT = ROOT / "docs" / "oracle" / "stage3e2-proof-2026-12-12.txt"
lines = []


def say(text=""):
    lines.append(text)


def producer(pdf: bytes) -> str:
    m = re.search(rb"/Producer\s*<([0-9A-Fa-f]*)>", pdf)
    return bytes.fromhex(m.group(1).decode("ascii")).decode("cp1252") if m else "(none)"


def save(folder, name, data):
    before = copy.deepcopy(data)
    html_text, result = render_html(data)
    pdf, _, info = render_pdf(data)
    (folder / f"{name}.html").write_text(html_text, encoding="utf-8", newline="\n")
    with open(folder / f"{name}.pdf", "wb") as fh:
        fh.write(pdf)
    texts = parse(html_text).texts
    caveats = sum("cannot be trusted" in t for t in texts)
    say(f"  {name}: honesty ok={result['ok']}, notes={len(result['notes'])}, PDF {info['pages']} page(s), "
        f"{info['placeholders']} placeholder(s), /Producer {producer(pdf)!r}, 'cannot be trusted' lines {caveats}, "
        f"data unchanged {data == before}")
    return html_text, texts


def main():
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = ROOT / "lab" / "out" / "overnight" / f"3e2-{stamp}"
    base.mkdir(parents=True, exist_ok=False)
    say("Stage 3e2 proof (review fixes), Windows 11, Python " + sys.version.split()[0])
    say(f"Sample folder (git-ignored, left in place): {base.relative_to(ROOT).as_posix()}")

    say("\n1. HTML headings")
    rule = next((ln.strip() for ln in STYLE.splitlines() if ln.strip().startswith("h1, h2, h3, p")), None)
    say(f"  CSS rule: {rule}")
    say(f"  rules that cut text (text-overflow, overflow:hidden, nowrap, line-clamp): "
        f"{[b for b in ('text-overflow', 'overflow:hidden', 'nowrap', 'line-clamp') if b in STYLE.replace(' ', '')] or 'none'}")

    say("\n2. The 4 samples, regenerated with the new code")
    _, syn_texts = save(base, "synthetic", synthetic_data())
    say(f"    case name line: {[t for t in syn_texts if t.startswith('Case name:')]}")

    clean = cases.analyzed_case(base / "clean")
    snap = cases.snapshot_tree(base / "clean")
    save(base, "clean-case", build_report_data(clean, now=NOW))
    say(f"    clean case folder unchanged: {cases.snapshot_tree(base / 'clean') == snap}")

    bad = cases.analyzed_case(base / "bad")
    cases.damage_findings_line(bad)
    cases.break_custody_line(bad, 3, action="changed by hand")
    snap = cases.snapshot_tree(base / "bad")
    bad_data = build_report_data(bad, now=NOW)
    _, bad_texts = save(base, "broken-case", bad_data)
    for t in bad_texts:
        if "cannot be trusted" in t or t.startswith("Custody check") or "NOT intact" in t:
            say(f"    | {t}")
    say(f"    broken case folder unchanged: {cases.snapshot_tree(base / 'bad') == snap}")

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
    save(base, "hostile-case", build_report_data(case, now=NOW))

    say("\n3. G28 point 1: listed words inside quoted values from evidence")
    words = cases.new_case(base / "words", "WORDS")
    gone = base / "words" / "safe" / "clean" / "malicious-proof.bin"
    item = {"id": "E001", "path": str(gone), "size": 1, "sha256": "0" * 64, "md5": "0" * 32, "added": cases.FIXED,
            "note": "", "type": "unidentified"}
    (words.dir / "evidence.json").write_text(json.dumps([item]), encoding="utf-8")
    data = build_report_data(words, now=NOW)
    w = next(x for x in data["warnings"] if x["kind"] == "evidence_unreadable")
    say(f"  warning text: {w['text']}")
    say(f"  parts: {[(p['origin'], p['text'][:50]) for p in w['parts']]}")
    _, wtexts = save(base, "words-case", data)
    say(f"  warning shown in the page: {w['text'] in wtexts}")
    seq = cases.analyzed_case(base / "seq")
    cases.break_custody_line(seq, 3, seq="clean safe proof")
    sdata = build_report_data(seq, now=NOW)
    _, stexts = save(base, "custody-words-case", sdata)
    say(f"  custody result line: {next(t for t in stexts if t.startswith('Custody check'))}")

    say("\n4. The strict check stays for the tool's own words")
    d = build_report_data(cases.analyzed_case(base / "strict"), now=NOW)
    segs = document.build_segments(d)
    for text in ("The program is safe.", "This proves the attack.", "Use a clean install.", "The log is tamper-proof.",
                 "The custody log is tamper-evident, not tamper-proof.", "Suggested add-on: Safe Run Box.",
                 "for your safety, a safeguard, cleanup of the work folder"):
        r = honesty.check(d, segs + [{"section": "summary", "origin": "tool", "kind": "p", "text": text}])
        say(f"  {text!r}: {'accepted' if r['ok'] else 'refused'}")
    s = {"section": "summary", "origin": "tool", "kind": "p", "text": 'The file is safe: "x"',
         "parts": [{"origin": "tool", "text": 'The file is safe: "'}, {"origin": "evidence", "text": "x"},
                   {"origin": "tool", "text": '"'}]}
    r = honesty.check(d, segs + [s])
    say(f"  tool words around a quoted value ('The file is safe: \"x\"'): {'accepted' if r['ok'] else 'refused'}")
    no_caveat = [x for x in document.build_segments(bad_data) if x.get("role") != "custody_caveat"]
    r = honesty.check(bad_data, no_caveat)
    say(f"  broken case without the 'cannot be trusted' sentences: {'accepted' if r['ok'] else 'refused'} "
        f"({len(r['problems'])} problem(s))")

    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"written {OUT.relative_to(ROOT)} ({len(lines)} lines); samples in {base.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
