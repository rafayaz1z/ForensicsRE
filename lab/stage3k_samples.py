"""LAB ONLY. Session 2026-12-12c task 4: regenerate the 4 sample reports (synthetic, clean, broken, hostile) with the
current code, for the headless browser screenshots.

    py -3.14 lab/stage3k_samples.py

Same cases as lab/stage3_proof_3e3.py (whose save() is reused), written to lab/out/samples-3k-<time>/ (git-ignored).
Prints the folder. Reads and writes only inside the project; nothing is run.
"""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "lab"), str(ROOT / "tests")]

import cases  # noqa: E402
from stage3_proof_3e3 import NOW, save  # noqa: E402
from test_stage3d_html import HOSTILE, synthetic_data  # noqa: E402
from forensicsre.report.model import build_report_data  # noqa: E402


def main():
    base = ROOT / "lab" / "out" / f"samples-3k-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    base.mkdir(parents=True)
    save(base, "synthetic", synthetic_data())
    clean = cases.analyzed_case(base / "clean")
    save(base, "clean-case", build_report_data(clean, now=NOW))
    bad = cases.analyzed_case(base / "bad")
    cases.damage_findings_line(bad)
    cases.break_custody_line(bad, 3, action="changed by hand")
    save(base, "broken-case", build_report_data(bad, now=NOW))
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
    save(base, "hostile-case", build_report_data(case, now=NOW))
    print(base)


if __name__ == "__main__":
    main()
