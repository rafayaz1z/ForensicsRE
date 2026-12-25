"""LAB ONLY. Proof for Stage 3 checkpoint 3d (HTML report), overnight run (docs/OVERNIGHT_LOG.md).

    py -3.14 lab/stage3_proof_3d.py

Writes its own result to docs/oracle/stage3d-proof-2026-12-12.txt and the sample pages to lab/out/overnight/3d-<time>/
(git-ignored, left in place for the owner to open in a browser). Reads and writes only inside the project, no network,
deletes nothing. Uses hand-built cases only (reading outside the project is not allowed tonight).
"""
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import cases  # noqa: E402
from test_stage3d_html import GOLDEN, HOSTILE, parse, synthetic_data  # noqa: E402
from forensicsre.report import document, honesty  # noqa: E402
from forensicsre.report.html import render_html, visible  # noqa: E402
from forensicsre.report.model import build_report_data  # noqa: E402

NOW = "2026-12-12T12:00:00+00:00"
OUT = ROOT / "docs" / "oracle" / "stage3d-proof-2026-12-12.txt"
lines = []


def say(text=""):
    lines.append(text)


def describe(label, data, html_text, result, folder, name):
    path = folder / name
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(html_text)
    c = parse(html_text)
    segs = document.build_segments(data)
    say(f"  {label}: saved {path.relative_to(ROOT)} ({len(html_text.encode('utf-8'))} bytes, SHA-256 "
        f"{hashlib.sha256(html_text.encode('utf-8')).hexdigest()[:16]}...)")
    say(f"    honesty: ok={result['ok']}, notes={len(result['notes'])} (notes are returned, not printed: "
        f"{all(n['text'] not in html_text for n in result['notes'])})")
    for n in result["notes"]:
        say(f"      note: {n['text']}")
    say(f"    tags used: {', '.join(sorted(set(c.tags)))}")
    say(f"    attributes used: {', '.join(sorted({k for _, k, _ in c.attrs}))}")
    say(f"    text elements = checked segments, same order and text: "
        f"{c.texts == [visible(s['text']) for s in segs]} ({len(c.texts)} of {len(segs)}); loose text outside "
        f"elements: {len(c.loose)}; comments: {len(c.comments)}")
    origins = Counter(s["origin"] for s in segs)
    say(f"    segment origins: " + ", ".join(f"{k} {v}" for k, v in sorted(origins.items())))
    low = html_text.lower()
    say(f"    contains <script: {'<script' in low}; <img: {'<img' in low}; <link: {'<link' in low}; url(: "
        f"{'url(' in low}")
    return c


def main():
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = ROOT / "lab" / "out" / "overnight" / f"3d-{stamp}"
    base.mkdir(parents=True, exist_ok=False)
    say("Stage 3d proof (HTML report), Windows 11, Python " + sys.version.split()[0])
    say(f"Working folder (git-ignored, left in place): {base.relative_to(ROOT)}")

    say("\nA. Synthetic report data (fixed values; the golden file)")
    text, result = render_html(synthetic_data())
    describe("synthetic", synthetic_data(), text, result, base, "synthetic.html")
    say(f"    equals tests/data/golden_report_3d.html: "
        f"{text == GOLDEN.read_text(encoding='utf-8').replace(chr(13) + chr(10), chr(10))}")

    say("\nB. Hand-built analyzed case (one ELF program, a manual finding and its correction)")
    clean = cases.analyzed_case(base / "clean")
    before = cases.snapshot_tree(base / "clean")
    data = build_report_data(clean, now=NOW)
    text, result = render_html(data)
    describe("clean case", data, text, result, base, "clean-case.html")
    say(f"    case folder unchanged by building and rendering: {cases.snapshot_tree(base / 'clean') == before}")

    say("\nC. Hand-built case with a damaged findings line and a broken custody chain")
    bad = cases.analyzed_case(base / "bad")
    cases.damage_findings_line(bad)
    cases.break_custody_line(bad, 3, action="changed by hand")
    bdata = build_report_data(bad, now=NOW)
    text, result = render_html(bdata)
    c = describe("broken case", bdata, text, result, base, "broken-case.html")
    joined = "\n".join(c.texts)
    say(f"    every warning shown: {all(w['text'] in joined for w in bdata['warnings'])} "
        f"({len(bdata['warnings'])} warnings: {', '.join(w['kind'] for w in bdata['warnings'])})")
    say(f"    'NOT intact' shown: {'NOT intact' in joined}; a final fingerprint shown: "
        f"{'Final fingerprint of the custody log' in joined}")
    original = document.build_segments
    try:
        document.build_segments = lambda d: original(d) + [{"section": "summary", "origin": "tool", "kind": "p",
                                                            "text": "Nothing to worry about: the file is clean."}]
        render_html(bdata)
        say("    a dishonest sentence added by the writer: NOT refused  <-- would be a failure")
    except honesty.HonestyError as exc:
        say(f"    a dishonest sentence added by the writer: refused ({exc.problems[0]['text'][:90]}...)")
    finally:
        document.build_segments = original

    say("\nD. Hostile text from an examiner and from evidence (script, attribute break, RLO, NUL, lone surrogate, "
        "20,000-character line, Urdu, Chinese, emoji)")
    case = cases.new_case(base / "hostile", "HOSTILE", title=HOSTILE["script"] + " " + HOSTILE["attr"])
    ev = cases.add_evidence(case, "sample.bin", b"plain bytes", note=HOSTILE["attr"] + HOSTILE["rlo"])
    for name, value in HOSTILE.items():
        cases.add_finding(case, title=f"{name}: {value}", detail=f"detail {value}", severity="low",
                          evidence_id=ev["id"], location=value, tags=[name, value], not_checked=[f"{name} {value}"])
    line = {"id": "F0099", "title": "surrogate \ud800 here", "detail": "", "severity": "info", "source": "manual",
            "created": cases.FIXED, "evidence_id": None, "location": None, "event_time": None, "confidence": None,
            "tags": [], "not_checked": []}
    with open(case.findings.path, "a", encoding="ascii", newline="\n") as fh:
        fh.write(json.dumps(line, ensure_ascii=True) + "\n")
    hdata = build_report_data(case, now=NOW)
    text, result = render_html(hdata)
    c = describe("hostile case", hdata, text, result, base, "hostile-case.html")
    joined = "\n".join(c.texts)
    for label, needle in (("script tag shown as text", HOSTILE["script"]),
                          ("attribute break shown as text", HOSTILE["attr"]),
                          ("20,000-character line kept whole", HOSTILE["long"]),
                          ("Urdu kept", HOSTILE["urdu"]), ("Chinese kept", HOSTILE["chinese"]),
                          ("emoji with joiner kept", HOSTILE["emoji"]),
                          ("RLO shown as a code", "invoice[U+202E]gpj.exe"),
                          ("NUL shown as a code", "before[U+0000]after"),
                          ("lone surrogate shown as a code", "surrogate [U+D800] here")):
        say(f"    {label}: {needle in joined}")
    say(f"    raw RLO, NUL or LRI characters in the page: "
        f"{any(ch in text for ch in (chr(0x202E), chr(0), chr(0x2066)))}")
    try:
        text.encode("utf-8")
        say("    page encodes as UTF-8 (no lone surrogate left): True")
    except UnicodeEncodeError:
        say("    page encodes as UTF-8 (no lone surrogate left): False")

    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"written {OUT.relative_to(ROOT)} ({len(lines)} lines)")


if __name__ == "__main__":
    main()
