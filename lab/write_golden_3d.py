"""LAB ONLY. Writes the 3d golden file tests/data/golden_report_3d.html from the synthetic report data in
tests/test_stage3d_html.py (decision D4: fixed data, no temporary paths, no clock).

Run only when the HTML is meant to change, then review the difference with "git diff" before committing:
    py -3.14 lab/write_golden_3d.py
Overnight rules: writes only that one file inside the project, no network, deletes nothing.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from test_stage3d_html import GOLDEN, synthetic_data  # noqa: E402
from forensicsre.report.html import render_html  # noqa: E402

text, result = render_html(synthetic_data())
with open(GOLDEN, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(text)
print(f"written {GOLDEN.relative_to(ROOT)}: {len(text)} characters, honesty ok={result['ok']}, "
      f"notes={len(result['notes'])}")
