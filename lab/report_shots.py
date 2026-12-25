"""LAB ONLY. Screenshots (and one print to PDF) of a saved case report with headless Edge.

usage: py -3.14 lab/report_shots.py REPORT.html OUT_DIR [--pdf]
Each shot opens the report at one section anchor (file:// URL, nothing served) with its own empty profile folder
under lab/out. With --pdf it also prints the report to lab/out/report-shots/report-print.pdf, to check A4 pages, page breaks and
the "page N of M" footer."""
import subprocess
import sys
import tempfile
import time
from pathlib import Path

EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
ROOT = Path(__file__).resolve().parent.parent
SHOTS = [("33-report-cover", "cover", ""), ("34-report-summary", "summary", ""),
         ("35-report-key-finding", "key", ".card:not([data-finding=F0004]), section#key > p { display: none; }"),
         ("36-report-detail-table", "details", ".finding:not(#F0004), h3.group:not([data-group=disk]) { display: none; }"),
         ("37-report-limitations", "limits", ""), ("38-report-custody", "custody", "")]


def one_section(report, key, extra, out):
    """A lab copy of the report that shows only one section (headless Edge draws a page wrongly when it scrolls to
    an anchor). The report itself is not changed."""
    text = report.read_text(encoding="utf-8")
    css = f"<style>section:not(#{key}) {{ display: none; }} {extra}</style></head>"
    work = ROOT / "lab" / "out" / "report-shots"          # lab copies never go next to the screenshots
    work.mkdir(parents=True, exist_ok=True)
    copy = work / f"view-{key}.html"
    copy.write_text(text.replace("</head>", css, 1), encoding="utf-8")
    return copy


def main():
    report, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    profile = Path(tempfile.mkdtemp(prefix="edge-profile-", dir=ROOT / "lab" / "out"))
    ok = 0
    for name, anchor, extra in SHOTS:
        target = out / f"{name}.png"
        before = target.stat().st_mtime if target.exists() else 0
        cmd = [EDGE, "--headless=new", "--disable-gpu", "--no-first-run", "--hide-scrollbars",
               f"--user-data-dir={profile}", "--window-size=1100,1300", "--virtual-time-budget=4000",
               f"--screenshot={target}", one_section(report, anchor, extra, out).as_uri()]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        good = target.exists() and target.stat().st_mtime > before
        ok += good
        print(f"{'OK  ' if good else 'FAIL'} {name}  (exit {r.returncode})")
        time.sleep(0.2)
    if "--pdf" in sys.argv:
        pdf = ROOT / "lab" / "out" / "report-shots" / "report-print.pdf"
        r = subprocess.run([EDGE, "--headless=new", "--disable-gpu", "--no-first-run", f"--user-data-dir={profile}",
                            "--no-pdf-header-footer", f"--print-to-pdf={pdf}", report.as_uri()],
                           capture_output=True, text=True, timeout=180)
        print(f"{'OK  ' if pdf.exists() else 'FAIL'} report-print.pdf (exit {r.returncode})")
    print(f"{ok} of {len(SHOTS)} screenshots in {out}")
    return 0 if ok == len(SHOTS) else 1


if __name__ == "__main__":
    sys.exit(main())
