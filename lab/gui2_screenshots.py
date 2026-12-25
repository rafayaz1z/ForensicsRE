"""LAB ONLY. Screenshots of every GUI v2 screen with headless Edge into docs/gui2/.

    py -3.14 lab/gui2_screenshots.py [--browser PATH] [--out DIR]

1. Makes a new project folder under lab/out (git-ignored) with copies of addons/ and packs/, and our own harmless demo
   files: a FAT16 disk image (raw, .001) with a deleted file and a deleted picture, the same image as an E01 set, a
   small Windows program we build ourselves, and an Nmap XML file with a vulners list (all from tests/ builders).
2. Starts the GUI on 127.0.0.1 in this process (the same code as run.py serve --gui) and drives GUI v2 like a browser
   (urllib: cookies, CSRF token, Origin): New Case, Add Data Source, Choose analyses (pre-ticked plus Carve), Make
   timeline, Make report. Nothing outside 127.0.0.1 is contacted; no vulnerability scan is run (the vulnerability
   results come from the imported Nmap file).
3. Opens each screen in headless Edge with its own empty profile folder under lab/out and saves a PNG.
build() is also used by tests/test_gui2_06.py (without a browser)."""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"


def demo_files(folder: Path) -> dict:
    import ewf_builder
    import test_vuln_check as V
    from builders import build_pe
    from gui2test import demo_image
    folder.mkdir(parents=True, exist_ok=True)
    img = demo_image()
    raw = folder / "laptop.001"
    raw.write_bytes(img)
    e01 = ewf_builder.write(folder, ewf_builder.build(img), stem="laptop")
    pe = folder / "invoice_tool.exe"
    pe.write_bytes(build_pe(imports=[("kernel32.dll", ["CreateFileA", "WriteFile", "VirtualAlloc"]),
                                     ("ws2_32.dll", ["connect", "send"])]))
    nmap = folder / "lab-scan.xml"
    nmap.write_bytes(V.SAMPLE)
    return {"raw": raw, "e01": e01, "pe": pe, "nmap": nmap}


def _batch(client, where):
    bid = where.rsplit("batch=", 1)[-1]
    b = client.gui.v2_batches[bid]
    if not b.wait(900) or b.status != "done":
        raise RuntimeError(f"batch {bid} ended {b.status}: " +
                           " | ".join(client.gui.jobs.get(j).output()[-300:] for j in b.jobs))
    return b


def _post(client, rest, fields):
    status, where = client.post("v2/" + rest, fields)
    if status not in (200, 303):
        raise RuntimeError(f"POST v2/{rest} gave {status}: {str(where)[-400:]}")
    return where


def build(root: Path, client) -> dict:
    """Two cases made through GUI v2 only. Returns {"raw": case id, "e01": case id, "files": {...}}."""
    files = demo_files(root / "demo-files")
    _post(client, "cases/new", {"name": "Harbour office laptop", "number": "HARBOUR-01", "examiner": "A. Examiner",
                                "description": "Laptop seized at the harbour office (our own demo image).",
                                "authorized": "on"})
    for kind, key in (("image", "raw"), ("file", "pe"), ("file", "nmap")):
        _batch(client, _post(client, "c/HARBOUR-01/sources/add", {"kind": kind, "path": str(files[key])}))
    import json
    plan = json.loads(client.get("v2/c/HARBOUR-01/api/analyses")[1])
    picks = [f'{e["id"]}:{a}' for e in plan["evidence"] for a in e["ticked"]]
    picks += ["E002:code_viewer", "E003:vulnerability_check"]
    _batch(client, _post(client, "c/HARBOUR-01/analyses/start", {"pick": sorted(set(picks)), "carve": "on"}))
    _batch(client, _post(client, "c/HARBOUR-01/do/timeline", {}))
    _batch(client, _post(client, "c/HARBOUR-01/do/report", {"format": "html"}))
    _post(client, "cases/new", {"name": "Harbour laptop (E01 copy)", "number": "HARBOUR-02", "examiner": "A. Examiner",
                                "description": "The same demo image as an E01 set.", "authorized": "on"})
    _batch(client, _post(client, "c/HARBOUR-02/sources/add", {"kind": "image", "path": str(files["e01"])}))
    _batch(client, _post(client, "c/HARBOUR-02/analyses/start", {"pick": "E001:disk", "carve": "on"}))
    _batch(client, _post(client, "c/HARBOUR-01/analyses/start", {"pick": "E001:anti_cover_up"}))
    # round 3: recover the deleted text file in HARBOUR-01 (HARBOUR-02 keeps its deleted entries listed only)
    import json as _json
    # (a job since 1.2: wait for it, then read what it did)
    job = _json.loads(_post(client, "c/HARBOUR-01/do/recover", {"row": f"file:{LISTING}:3", "fmt": "json"}))
    _batch(client, "batch=" + job["batch"])
    got = _json.loads(client.get(f"v2/c/HARBOUR-01/api/recover/{job['batch']}")[1])
    # a third case whose analysis saved only the first file (its limit lowered for this demo), for Extract
    from unittest import mock
    from forensicsre.engines.disk import fat
    _post(client, "cases/new", {"name": "Harbour laptop (limits)", "number": "HARBOUR-03", "examiner": "A. Examiner",
                                "description": "The demo image, analysed with the file limit set to 1 to show Extract.",
                                "authorized": "on"})
    _batch(client, _post(client, "c/HARBOUR-03/sources/add", {"kind": "image", "path": str(files["raw"])}))
    with mock.patch.object(fat, "MAX_EXTRACT_FILES", 1):
        _batch(client, _post(client, "c/HARBOUR-03/analyses/start", {"pick": "E001:disk"}))
    # gui2-27: one data source of each type the demo scenarios 4, 4b, 5, 6 and 7-offline use (our own bytes, from
    # tests/test_gui2_27.py), nothing analysed: Choose analyses shows what the rule table pre-ticks for each type.
    from test_gui2_27 import samples
    _post(client, "cases/new", {"name": "One file of each type", "number": "TYPES-01", "examiner": "A. Examiner",
                                "authorized": "on"})
    for name, (data, _, _) in samples().items():
        f = files["raw"].parent / "types" / name
        f.parent.mkdir(exist_ok=True)
        f.write_bytes(data)
        _batch(client, _post(client, "c/TYPES-01/sources/add", {"kind": "file", "path": str(f)}))
    return {"raw": "HARBOUR-01", "e01": "HARBOUR-02", "limits": "HARBOUR-03", "types": "TYPES-01", "files": files,
            "recovery_finding": got["finding"]}


LISTING = "E001-disk-001-fat-V1.json"


def screens(made) -> list:
    a, e = made["raw"], made["e01"]
    return [("01-start", ""), ("02-new-case", "new"), ("03-add-data-source", f"c/{a}/add"),
            ("04-choose-analyses", f"c/{a}/analyses"), ("05-jobs", "jobs"),
            ("06-workbench-findings", f"c/{a}/?node=findings&row=f:F0002&tab=finding"),
            ("07-folder-text", f"c/{a}/?node=dir:{LISTING}:/DOCS&row=file:{LISTING}:1&tab=text"),
            ("08-hex", f"c/{a}/?node=dir:{LISTING}:/DOCS&row=file:{LISTING}:1&tab=hex"),
            ("09-deleted-and-carved", f"c/{a}/?node=cat:deleted&tab=preview"),
            ("10-timeline", f"c/{a}/?node=timeline&tab=meta"),
            ("11-programs", f"c/{a}/?node=cat:programs&tab=meta"),
            ("12-code-viewer", f"c/{a}/?node=code:E002-code_viewer-001.json&row=ct:E002-code_viewer-001-pseudo.txt&tab=code"),
            ("13-vulnerability-workspace", f"c/{a}/vuln"),
            ("14-vulnerabilities-in-workbench", f"c/{a}/?node=cat:vulns&tab=meta"),
            ("15-custody", f"c/{a}/?node=custody&tab=meta"),
            ("16-reports", f"c/{a}/?node=reports&tab=meta"),
            ("17-e01-workbench", f"c/{e}/?node=ev:E001&tab=meta"),
            ("18-e01-folder", f"c/{e}/?node=dir:{LISTING}:/DOCS&row=file:{LISTING}:1&tab=strings"),
            ("19-search", f"c/{a}/?q=alpha"),
            ("20-case-overview", f"c/{a}/home"),
            ("21-assistant", f"c/{a}/?node=findings&row=f:F0002&assist=1&quick=next"),
            ("22-finding-metadata", f"c/{a}/?node=findings&row=f:F0002&tab=meta"),
            ("23-cover-up-signs", f"c/{a}/?node=cat:coverup&tab=finding"),
            ("24-analyze-this-file", f"c/{a}/?node=dir:{LISTING}:/DOCS&row=file:{LISTING}:1&tab=meta"),
            ("25-choose-analyses-timeline", f"c/{e}/analyses", "1440,1500"),
            ("26-deleted-entry-recover", f"c/{e}/?node=dir:{LISTING}:/DOCS&row=file:{LISTING}:3&tab=meta"),
            ("27-recovered-copy-text", f"c/{a}/?node=dir:{LISTING}:/DOCS&row=file:{LISTING}:3&tab=text"),
            ("28-recovered-metadata", f"c/{a}/?node=del:{LISTING}&row=file:{LISTING}:3&tab=meta"),
            ("29-recover-all-deleted", f"c/{e}/?node=del:{LISTING}&row=file:{LISTING}:4&tab=meta"),
            ("30-export-and-download", f"c/{a}/?node=dir:{LISTING}:/DOCS&row=file:{LISTING}:1&tab=meta"),
            ("31-recovery-finding-items", f"c/{a}/?node=findings&row=f:{made['recovery_finding']}&tab=finding"),
            ("32-extract-live-file", f"c/{made['limits']}/?node=dir:{LISTING}:/DOCS&row=file:{LISTING}:2&tab=meta"),
            ("39-report-open-print", f"c/{a}/?node=reports&row=r:R0001&tab=meta"),
            ("40-choose-analyses-by-type", f"c/{made.get('types', 'TYPES-01')}/analyses", "1440,1800"),
            ("41-selected-even-row", f"c/{a}/?node=findings&row=f:F0004&tab=meta")]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--browser", default=EDGE)
    ap.add_argument("--out", default=str(ROOT / "docs" / "gui2"))
    a = ap.parse_args()
    from guitest import Client
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="gui2-shots-", dir=ROOT / "lab" / "out"))
    for name in ("addons", "packs", "plugins", "connectors", "workers", "validators"):
        if (ROOT / name).is_dir():
            shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    client = Client(root)
    try:
        client.get()
        made = build(root, client)
        if not Path(a.browser).is_file():
            print(f"CANNOT TAKE SCREENSHOTS: no browser at {a.browser}")
            return 1
        profile = Path(tempfile.mkdtemp(prefix="edge-profile-", dir=ROOT / "lab" / "out"))
        ok = 0
        for name, rest, *size in screens(made):
            target = out / f"{name}.png"
            cmd = [a.browser, "--headless=new", "--disable-gpu", "--no-first-run", "--hide-scrollbars",
                   f"--user-data-dir={profile}", f"--window-size={size[0] if size else '1440,900'}", "--virtual-time-budget=8000",
                   "--blink-settings=preferredColorScheme=1", f"--screenshot={target}", client.base + "v2/" + rest]
            before = target.stat().st_mtime if target.exists() else 0
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            good = target.exists() and target.stat().st_mtime > before
            ok += good
            print(f"{'OK  ' if good else 'FAIL'} {name}  (exit {r.returncode})")
            time.sleep(0.2)
        print(f"{ok} of {len(screens(made))} screenshots in {out}")
        return 0 if ok == len(screens(made)) else 1
    finally:
        client.close()


if __name__ == "__main__":
    sys.exit(main())
