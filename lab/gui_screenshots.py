"""LAB ONLY. Screenshots of every GUI page with headless Edge (or Chrome) into docs/gui/.

    py -3.14 lab/gui_screenshots.py [--browser PATH]

Starts the GUI on 127.0.0.1 in this process (the same code as run.py serve --gui), opens each page of the cases
made by the demo runs gui-1 to gui-7 (the newest of each) in a headless browser with its own empty profile folder
under lab/out, and stops the GUI at the end. Pages are only read; nothing is run in a case."""
from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.web import gui, gui_jobs  # noqa: E402

EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"


def newest(prefix):
    names = sorted(p.name for p in (ROOT / "cases").glob(prefix + "-*") if (p / "case.json").is_file())
    return names[-1] if names else None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--browser", default=EDGE)
    a = ap.parse_args()
    out = ROOT / "docs" / "gui"
    out.mkdir(parents=True, exist_ok=True)
    httpd, token, _ = gui.make_gui_server(ROOT, quiet=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}/{token}/"
    c1, c4, c5, c6, c7 = (newest(p) for p in ("GUI1", "GUI4", "GUI5", "GUI6", "GUI7F"))
    shots = [("01-home", ""), ("02-board", "board"), ("03-jobs", "jobs"),
             ("04-case-overview", f"c/{c1}/"), ("05-evidence", f"c/{c1}/evidence"), ("06-analyze", f"c/{c1}/analyze"),
             ("07-findings", f"c/{c1}/findings?min_severity=low"), ("08-finding", f"c/{c1}/findings/F0006"),
             ("09-timeline", f"c/{c1}/timeline"), ("10-disk", f"c/{c1}/disk?deleted=on"), ("11-pictures", f"c/{c1}/pictures"),
             ("12-windows", f"c/{c4}/windows?w=E001-windows_activity-001.json"), ("13-browser", f"c/{c4}/browser"),
             ("14-programs", f"c/{c5}/programs?w=E002-programs_malware-001.json"),
             ("15-code-viewer", f"c/{c6}/code?w=E002-code_viewer-001.json&left=E002-code_viewer-001.txt&right=E002-code_viewer-001-pseudo.txt"),
             ("16-code-search", f"c/{c5}/code?q=falcon"), ("17-vulnerability", f"c/{c7}/vuln"),
             ("18-reports", f"c/{c1}/reports"), ("19-custody", f"c/{c1}/custody"), ("20-ask", f"c/{c1}/ask"),
             ("21-home-dark", "")]
    profile = Path(tempfile.mkdtemp(prefix="edge-profile-", dir=ROOT / "lab" / "out"))
    ok = 0
    try:
        for name, rest in shots:
            target = out / f"{name}.png"
            cmd = [a.browser, "--headless=new", "--disable-gpu", "--no-first-run", "--hide-scrollbars",
                   f"--user-data-dir={profile}", "--window-size=1400,1600", f"--screenshot={target}", base + rest]
            if name.endswith("dark"):                       # the "auto" theme follows the colour scheme of the browser
                cmd.insert(2, "--force-dark-mode")
                cmd.insert(2, "--blink-settings=preferredColorScheme=0")
            else:
                cmd.insert(2, "--blink-settings=preferredColorScheme=1")
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            good = target.is_file() and target.stat().st_size > 5000
            ok += good
            print(f"  [{'ok' if good else 'FAILED'}] {name}: {target.name}" + ("" if good else f" ({p.returncode} {p.stderr.strip()[-200:]})"))
    finally:
        httpd.shutdown()
        httpd.server_close()
        gui_jobs.uninstall()
    print(f"{ok} of {len(shots)} screenshots in {out} (browser profile left in {profile}, git-ignored)")
    return 0 if ok == len(shots) else 1


if __name__ == "__main__":
    sys.exit(main())
