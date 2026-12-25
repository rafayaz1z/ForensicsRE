"""LAB ONLY. Screenshots of the workbench tool pages (1.1) with headless Edge into docs/gui2/.

    py -3.14 lab/gui2_tool_screenshots.py [--browser PATH] [--out DIR]

Makes a new project folder under lab/out (git-ignored) with our own harmless demo files, runs every tool through GUI v2
and takes one picture of each page. Nothing outside 127.0.0.1 is contacted and nothing is deleted."""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "lab"))
from gui2_screenshots import EDGE, _batch, _post  # noqa: E402

CASE = "TOOLS-01"
SCAN = ('<?xml version="1.0"?><nmaprun scanner="nmap"><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>'
        '<ports><port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="toold" version="2.4.1">'
        '<cpe>cpe:/a:maker:toold:2.4.1</cpe></service></port></ports></host></nmaprun>')


def build(root: Path, client) -> list:
    """One case, made and used through GUI v2 only. Returns [(picture name, address under v2/, window)]."""
    from test_accuracy_scoring import fat_image, other_tool, truth_for
    from test_cve_match import entry, index, name
    files = root / "demo-files"
    files.mkdir()
    img = fat_image()
    raw, scan = files / "laptop.001", files / "lab-scan.xml"
    raw.write_bytes(img)
    scan.write_text(SCAN, encoding="utf-8")
    truth, other = files / "truth.json", files / "other-tool.json"
    truth.write_text(json.dumps(truth_for(img)), encoding="utf-8")
    other.write_text(json.dumps(other_tool(img)), encoding="utf-8")
    listed = index(files, [entry(1001, "A made-up entry for this demo.", [name(versionEndExcluding="2.5")])])
    _post(client, "cases/new", {"name": "Tool pages demo", "number": CASE, "examiner": "A. Examiner",
                                "description": "Our own demo files.", "authorized": "on"})
    for kind, path in (("image", raw), ("file", scan)):
        _batch(client, _post(client, f"c/{CASE}/sources/add", {"kind": kind, "path": str(path)}))
    _batch(client, _post(client, f"c/{CASE}/analyses/start", {"pick": "E001:disk"}))
    shots = [("42-tools", f"c/{CASE}/tools", "1440,900")]

    def run(picture, tool, fields, height=1300):
        client.get(f"v2/c/{CASE}/tools/{tool}")
        where = _post(client, f"c/{CASE}/tools/{tool}", fields)
        _batch(client, where)
        shots.append((picture, f"c/{CASE}/tools/{tool}?batch={where.rsplit('batch=', 1)[-1]}", f"1440,{height}"))

    run("43-verify", "verify", {"what": "evidence"}, 1100)
    run("44-score", "score", {"evidence": "E001", "truth": str(truth), "compare_name": "Other Tool",
                              "compare_file": str(other)}, 1800)
    run("45-copy-evidence", "copy", {"source": str(raw), "name": "laptop-copy.img"})
    run("46-search-inside-files", "search", {"text": "alpha", "evidence": "E001"}, 1800)
    run("47-cve-match", "match", {"data": str(listed), "evidence": "E002"}, 1100)
    return shots


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--browser", default=EDGE)
    ap.add_argument("--out", default=str(ROOT / "docs" / "gui2"))
    a = ap.parse_args()
    from guitest import Client
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (ROOT / "lab" / "out").mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="gui2-tool-shots-", dir=ROOT / "lab" / "out"))
    for folder in ("addons", "packs", "plugins", "connectors", "workers", "validators"):
        if (ROOT / folder).is_dir():
            shutil.copytree(ROOT / folder, root / folder, ignore=shutil.ignore_patterns("__pycache__"))
    client = Client(root)
    try:
        client.get()
        shots = build(root, client)
        if not Path(a.browser).is_file():
            print(f"CANNOT TAKE SCREENSHOTS: no browser at {a.browser}")
            return 1
        profile = Path(tempfile.mkdtemp(prefix="edge-profile-", dir=ROOT / "lab" / "out"))
        ok = 0
        for picture, rest, window in shots:
            target = out / f"{picture}.png"
            before = target.stat().st_mtime if target.exists() else 0
            r = subprocess.run([a.browser, "--headless=new", "--disable-gpu", "--no-first-run", "--hide-scrollbars",
                                f"--user-data-dir={profile}", f"--window-size={window}", "--virtual-time-budget=8000",
                                f"--screenshot={target}", client.base + "v2/" + rest], capture_output=True, text=True, timeout=120)
            good = target.exists() and target.stat().st_mtime > before
            ok += good
            print(f"{'OK  ' if good else 'FAIL'} {picture}  (exit {r.returncode})")
            time.sleep(0.2)
        print(f"{ok} of {len(shots)} screenshots in {out}")
        return 0 if ok == len(shots) else 1
    finally:
        client.close()


if __name__ == "__main__":
    sys.exit(main())
