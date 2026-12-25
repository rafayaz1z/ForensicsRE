"""LAB ONLY. Demo runs gui-1 to gui-8: the demo scenarios driven through the GUI (run.py serve --gui), compared with
the command line.

    py -3.14 lab/demo_run.py gui-1|gui-2|gui-3 [--image PATH]     (scenarios 1, 2, 3: disk images)
    py -3.14 lab/demo_run.py gui-4|gui-5|gui-6|gui-7               (scenarios 4, 5, 6, 7-offline)
    py -3.14 lab/demo_run.py gui-8                                 (scenario 8; its steps in the Ubuntu VM are no GUI steps)
    py -3.14 lab/demo_run.py gui-7live                             (scenario 7: safe checks of the practice VM)

How: a GUI server starts on 127.0.0.1 in this process (the same code as run.py serve --gui). Every row of the
scenario becomes what an examiner does on the page: a form POST with the session's CSRF token (actions), or a page
read (finding show and finding list). The expected lines of docs/DEMO_RUNBOOK.md must appear in the job's output or
on the page. Then the same rows run through run.py on the command line in a second case. PASS needs: every GUI row
done, every expected line seen, the same findings in both cases (severity, source, confidence, evidence, title, not
checked), both custody logs intact, the scenario's pages shown without an error and, for 1 to 3, the score numbers
of EXPECT in both cases. The one row that only shows a saved text file with PowerShell (scenario 6) is not a GUI step:
the Code Viewer page shows that file instead. Nothing is deleted; both cases stay in cases/.
"""
from __future__ import annotations

import html
import json
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lab"))
sys.path.insert(0, str(ROOT / "tests"))

import demo_run as dr  # noqa: E402
import rehearse_runbook as rb  # noqa: E402

SCENARIO = {"gui-1": 1, "gui-2": 2, "gui-3": 3, "gui-4": 4, "gui-5": 5, "gui-6": 6, "gui-7": "7-offline", "gui-7live": 7, "gui-8": 8}
PAGES = {1: ["", "evidence", "analyze", "findings", "disk", "pictures", "timeline", "reports", "custody", "ask"],
         2: ["", "findings", "disk", "timeline", "reports", "custody"],
         3: ["", "findings", "disk", "timeline", "reports"],
         4: ["", "findings", "windows", "browser", "reports"],
         5: ["", "findings", "programs", "code", "vuln", "reports"],
         6: ["", "findings", "programs", "code", "reports"],
         "7-offline": ["", "findings", "vuln", "reports"], 7: ["", "findings", "vuln", "reports"],
         8: ["", "evidence", "copy", "findings", "disk", "network", "search", "reports", "custody"]}


def text_of(page: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", " ", page))


def _opt(argv, name):
    return argv[argv.index(name) + 1] if name in argv else None


def _abs(path: str) -> str:
    p = Path(path)
    return str(p if p.is_absolute() else ROOT / p)


def to_gui(argv: list, case: str):
    """("job", url, fields), ("page", rest) or ("skip", why) for one run.py row."""
    c = f"c/{case}/"
    head = argv[:2]
    if argv[0] == "powershell" and "vm" in argv[1]:
        return ("skip", "runs in the Ubuntu VM; the live collector has no page")
    if argv[0] == "powershell":
        return ("skip", "shows a saved text file with PowerShell; the Code Viewer page shows it")
    if argv[0] == "init":
        return ("job", "cases/new", {"case_id": _opt(argv, "--case-id"), "examiner": _opt(argv, "--examiner"),
                                     "title": _opt(argv, "--title") or "", "authorized": "on"})
    if head == ["evidence", "add"]:
        path, note = argv[2], _opt(argv, "--note") or ""
        work = f"cases/{case}/work/"
        rel = path.replace("\\", "/")
        if work in rel or rel.startswith(str(ROOT / "cases" / case / "work").replace("\\", "/")):
            return ("job", c + "do/evidence_add", {"work": rel.split("/work/", 1)[1], "note": note})
        return ("job", c + "do/evidence_add", {"path": _abs(path), "note": note})
    if head == ["evidence", "verify"]:
        return ("job", c + "do/evidence_verify", {})
    if head == ["custody", "verify"]:
        return ("job", c + "do/custody_verify", {})
    if argv[0] == "analyze":
        f = {"evidence": _opt(argv, "--evidence"), "addon": _opt(argv, "--addon") or ""}
        for flag, name in (("--carve", "carve"), ("--extract-resources", "extract_resources"),
                           ("--extract-unpacked", "extract_unpacked")):
            if flag in argv:
                f[name] = "on"
        for flag, name in (("--max-read-mib", "max_read_mib"), ("--max-seconds", "max_seconds"), ("--ntfs-records", "ntfs_records")):
            if flag in argv:
                f[name] = _opt(argv, flag)
        if "--password-file" in argv:
            f["passwords"] = Path(_abs(_opt(argv, "--password-file"))).read_text(encoding="utf-8")
        return ("job", c + "do/analyze", f)
    if argv[0] == "copy":
        return ("job", c + "do/copy", {"source": _abs(_opt(argv, "--source")), "name": Path(_opt(argv, "--dest")).name})
    if argv[0] == "search":
        return ("job", c + "do/search", {k: "\n".join(argv[i + 1] for i, x in enumerate(argv) if x == f"--{k}") for k in ("text", "pattern")})
    if argv[0] == "ask":
        return ("job", c + "do/ask", {"question": argv[-1]})
    if argv[0] == "timeline":
        return ("job", c + "do/timeline", {"local_offset": _opt(argv, "--local-offset") or ""})
    if argv[0] == "report":
        return ("job", c + "do/report", {"format": _opt(argv, "--format") or "both", **({"share": "on"} if "--share" in argv else {})})
    if argv[0] == "score":
        f = {"evidence": _opt(argv, "--evidence"), "truth": _abs(_opt(argv, "--truth"))}
        if "--compare" in argv:
            name, _, path = _opt(argv, "--compare").partition("=")
            f.update(compare_name=name, compare_file=_abs(path))
        return ("job", c + "do/score", f)
    if head == ["vuln", "match"]:
        return ("job", c + "do/vuln_match", {"evidence": _opt(argv, "--evidence") or "", "data": _abs(_opt(argv, "--data"))})
    if head == ["vuln", "run"]:
        f = {"target": " ".join(argv[i + 1] for i, x in enumerate(argv) if x == "--target"),
             "profile": _opt(argv, "--profile") or "normal", "authorized": "on" if "--authorized" in argv else ""}
        if _opt(argv, "--data"):
            f["data"] = _abs(_opt(argv, "--data"))
        return ("job", c + "do/vuln_run", f)
    if head == ["vuln", "import"]:
        return ("job", c + "do/vuln_import", {"evidence": _opt(argv, "--evidence")})
    if head == ["finding", "show"]:
        return ("page", f"{c}findings/{argv[-1]}")
    if head == ["finding", "list"]:
        q = "&".join(f"{k}={_opt(argv, '--' + k.replace('_', '-'))}" for k in ("severity", "min_severity", "tag", "evidence", "source")
                     if _opt(argv, "--" + k.replace("_", "-")))
        return ("page", f"{c}findings" + (f"?{q}" if q else ""))
    return ("skip", "no GUI mapping for this row")


def list_lines(page: str) -> list:
    """The rows of the GUI's findings table as run.py finding list prints them: id, severity, source, title (the
    GUI shows confidence and evidence too, in columns between them)."""
    out = []
    for row in re.findall(r"<tr>(.*?)</tr>", page, re.S):
        cells = [text_of(x).strip() for x in re.findall(r"<td>(.*?)</td>", row, re.S)]
        if len(cells) == 7 and re.fullmatch(r"F[0-9]{4,6}", cells[0]):
            out.append(f"{cells[0]}  {cells[1]} {cells[3]} {cells[5]}")
    return out


def rows_for(n, case: str, image: Path):
    """[(argv, expected lines)] of the scenario for one case name; scenario 1 keeps the photo placeholder."""
    if n in (1, 2, 3):
        return [(args, []) for _, args in dr.steps(n, case, image)]
    return dr.file_steps(n, case)


def photo(case: str) -> str:
    work = json.loads((ROOT / "cases" / case / "work" / "E001-disk-001.json").read_text(encoding="utf-8"))
    return next(e["stored_as"] for v in work["ntfs_volumes"] for e in v["extracted"] if e["path"] == "/Pictures/site_photo.jpg")


def findings(case: str) -> list:
    lines = (ROOT / "cases" / case / "findings.jsonl").read_text(encoding="utf-8").splitlines()
    return [(d["id"], d["severity"], d["source"], d.get("confidence"), d.get("evidence_id"), d["title"], d.get("not_checked"))
            for d in map(json.loads, lines)]


def scores(case: str):
    acc = sorted((ROOT / "cases" / case / "work").glob("E001-accuracy-[0-9][0-9][0-9].json"))
    return json.loads(acc[-1].read_text(encoding="utf-8"))["scores"] if acc else None


def run(name: str, image=None) -> int:
    from guitest import Client
    n = SCENARIO[name]
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    gcase, ccase = f"GUI{n}-{stamp}".replace("7-offline", "7F"), f"GUICLI{n}-{stamp}".replace("7-offline", "7F")
    img = Path(image) if image else dr.DEMO / f"scenario{n}.img"
    if n in (1, 2, 3):
        print(f"{name}: checking {img} against lab/demo/images.sha256 ...", flush=True)
        try:
            print(f"  image OK, SHA-256 {dr.check_image(img, dr.DEMO / 'images.sha256')}")
        except SystemExit as exc:
            print(f"CANNOT START: {exc}")
            return 2
    (ROOT / "lab" / "out").mkdir(exist_ok=True)
    log = ROOT / "lab" / "out" / f"demo-run-{name}-{stamp}.log"
    ok_all, t_all = True, time.monotonic()
    c = Client(ROOT)
    try:
        c.get()
        with open(log, "x", encoding="utf-8", newline="\n") as lf:
            lf.write(f"GUI on http://127.0.0.1:{c.port}/<key>/ (the key is not logged)\n\n")
            for number, (argv, expected) in enumerate(rows_for(n, gcase, img), 1):
                if dr.PHOTO in argv:
                    argv = [str(ROOT / "cases" / gcase / "work" / photo(gcase)) if x == dr.PHOTO else x for x in argv]
                kind, *rest = to_gui(argv, gcase)
                t0 = time.monotonic()
                if rest and rest[0].endswith("do/vuln_run"):          # the scope lock: this case may contact the lab VM only
                    st, _ = c.post(f"c/{gcase}/do/vuln_scope", {"scope": dr.TARGET})
                    print(f"  [{'ok' if st == 303 else 'FAILED'}] scope lock of {gcase}: {dr.TARGET} only")
                    lf.write(f"scope lock: {dr.TARGET} ({st})\n\n")
                if kind == "skip":
                    print(f"  [skip] row {number} {' '.join(argv[:2])[:50]}: {rest[0]}")
                    lf.write(f"row {number}: {' '.join(argv)}\n  skipped: {rest[0]}\n\n")
                    continue
                if kind == "page":
                    status, page = c.get(rest[0])
                    out, good = text_of(page), status == 200
                    if argv[:2] == ["finding", "list"]:                # the columns run.py finding list prints
                        out += "\n" + "\n".join(list_lines(page))
                    what = f"page {rest[0].split('/', 2)[-1]}"
                else:
                    try:
                        job, _ = c.job(rest[0], rest[1])
                        out, good = job.output(), job.exit_code == 0
                        what = f"{job.label} ({job.command_line()[:90]})"
                    except AssertionError as exc:
                        out, good, what = str(exc), False, f"POST {rest[0]}"
                missing = [e for e in expected if not rb.matches(e, out)]
                good = good and not missing
                ok_all &= good
                lf.write(f"row {number}: {' '.join(argv)}\n  GUI: {what}\n{out}\n" + "".join(f"  NOT FOUND: {m}\n" for m in missing) + "\n")
                print(f"  [{'ok' if good else 'FAILED'}] row {number} {what[:80]}: {len(expected)} expected lines ({time.monotonic() - t0:.1f} s)", flush=True)
                for m in missing:
                    print(f"    not found: {m[:160]}")
            # the scenario's pages, as an examiner would open them
            bad_pages = []
            for p in PAGES[n]:
                status, page = c.get(f"c/{gcase}/{p}")
                if status != 200 or "Not done" in page or "Limits of this page" not in page:
                    bad_pages.append(f"{p or 'overview'} ({status})")
            ok_all &= not bad_pages
            print(f"  [{'ok' if not bad_pages else 'FAILED'}] pages {', '.join(p or 'overview' for p in PAGES[n])}"
                  + (f": {', '.join(bad_pages)}" if bad_pages else ""))
            # the same rows on the command line
            cli_ok = True
            for argv, _ in rows_for(n, ccase, img):
                if dr.PHOTO in argv:
                    argv = [str(ROOT / "cases" / ccase / "work" / photo(ccase)) if x == dr.PHOTO else x for x in argv]
                if argv[0] == "powershell":
                    continue
                p = subprocess.run([sys.executable, str(ROOT / "run.py"), *argv], cwd=ROOT, capture_output=True, text=True,
                                   encoding="utf-8", errors="replace")
                lf.write(f"$ run.py {' '.join(argv)}\n{p.stdout}{p.stderr}(exit {p.returncode})\n\n")
                cli_ok &= p.returncode == 0
            print(f"  [{'ok' if cli_ok else 'FAILED'}] the same rows with run.py in case {ccase}")
            ok_all &= cli_ok
            g, k = findings(gcase), findings(ccase)
            same = g == k
            ok_all &= same
            print(f"  [{'ok' if same else 'FAILED'}] findings GUI {len(g)}, run.py {len(k)}: "
                  + ("the same (id, severity, source, confidence, evidence, title, not checked)" if same else "DIFFERENT"))
            if not same:
                for a, b in zip(g, k):
                    if a != b:
                        print(f"    GUI {a[:6]}\n    CLI {b[:6]}")
                        break
            for case in (gcase, ccase):
                p = subprocess.run([sys.executable, str(ROOT / "run.py"), "custody", "verify", "--case", case], cwd=ROOT,
                                   capture_output=True, text=True, encoding="utf-8", errors="replace")
                good = p.returncode == 0 and "OK: chain intact" in p.stdout
                ok_all &= good
                print(f"  [{'ok' if good else 'FAILED'}] custody verify {case}: {p.stdout.strip().splitlines()[0] if p.stdout.strip() else p.stderr.strip()[:120]}")
            if n in (1, 2, 3):
                for case in (gcase, ccase):
                    s = scores(case)
                    checks = dr.judge(n, s) if s else [{"name": "score", "got": None, "want": "a score", "ok": False}]
                    good = all(x["ok"] for x in checks)
                    ok_all &= good
                    print(f"  [{'ok' if good else 'FAILED'}] score {case}: " + ", ".join(f"{x['name']} {x['got']}" for x in checks))
                ok_all &= scores(gcase) == scores(ccase)
                print(f"  [{'ok' if scores(gcase) == scores(ccase) else 'FAILED'}] scores of the GUI case equal those of run.py")
    finally:
        c.close()
    print(f"{'PASS' if ok_all else 'FAIL'}: {name} (scenario {n}), GUI case {gcase}, run.py case {ccase}, "
          f"{time.monotonic() - t_all:.0f} s; log {log}")
    return 0 if ok_all else 1
