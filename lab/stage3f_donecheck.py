"""LAB ONLY. Read-only check of the reports saved by `run.py report` (Stage 3 checkpoint 3f done-check).

    py -3.14 lab/stage3f_donecheck.py CASE_ID [--root FOLDER] [--out docs/oracle/<name>.txt]

For every report_created entry of the case it checks: every listed file exists and its size and SHA-256 equal the
entry; no other file and no .partial file is in the report folder; the report number line, the report time (+00:00)
and the fingerprint line of report.html agree with the entry (an intact chain: the fingerprint printed equals the
entry's prev_hash and fingerprint_shown, and the words "before this report was logged" are there; a broken chain: the
report says NOT intact and has the "cannot be trusted" sentences); each attention line that says "none found" also says
"does not mean the file is safe". It also prints the custody verify result and the report folders without an entry.
Reads only (it opens files for reading and prints); with --out it writes that one text file inside the project.
No network, deletes nothing, never runs any file.
"""
import argparse
import hashlib
import sys
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.core.case import Case  # noqa: E402

lines = []


def say(text=""):
    lines.append(text)
    print(text)


class Texts(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.out = [], []

    def handle_starttag(self, tag, attrs):
        self.stack.append(tag)

    def handle_endtag(self, tag):
        if self.stack and self.stack[-1] == tag:
            self.stack.pop()

    def handle_data(self, data):
        if self.stack and self.stack[-1] in ("h1", "h2", "h3", "p"):
            self.out.append(data)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("case")
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--out")
    a = ap.parse_args()
    case = Case(a.root, a.case)
    ok, message, count = case.custody.verify()
    say(f"Done-check of case {a.case} (root {a.root}), Python {sys.version.split()[0]}")
    say(f"custody verify: {'OK' if ok else 'FAILED'} {message} ({count} lines)")
    failures = 0
    entries = [(n, e) for n, e in enumerate(case.custody.entries(), start=1)]
    created = [e for _, e in entries if e.get("action") == "report_created"]
    refused = [e for _, e in entries if e.get("action") == "report_refused"]
    say(f"report_created entries: {len(created)}; report_refused entries: {len(refused)}")
    logged = set()
    for e in created:
        d = e["detail"]
        rid = d["report_id"]
        logged.add(rid)
        folder = case.dir / "reports" / rid
        say(f"\n== {rid} (custody seq {e.get('seq')}): formats {d['formats']}, rechecked {d['rechecked']}, "
            f"custody_intact {d['custody_intact']}, fingerprint_mismatch {d['fingerprint_mismatch']}, "
            f"honesty notes {d['honesty_notes']}, report time {d['report_time']}")
        present = sorted(p.name for p in folder.iterdir()) if folder.is_dir() else []
        extra = sorted(set(present) - set(d["files"]))
        say(f"   files in folder: {present}; not in the entry: {extra or 'none'}")
        failures += bool(extra)
        for name, info in sorted(d["files"].items()):
            p = folder / name
            blob = p.read_bytes() if p.is_file() else None
            same = blob is not None and len(blob) == info["size"] and hashlib.sha256(blob).hexdigest() == info["sha256"]
            failures += not same
            say(f"   {name}: {info['size']} bytes, sha256 {info['sha256']} -> {'MATCHES' if same else 'DIFFERENT'}")
        failures += not d["report_time"].endswith("+00:00")
        html = folder / "report.html"
        if html.is_file():
            t = Texts()
            t.feed(html.read_text(encoding="utf-8"))
            texts = t.out
            checks = {"report number line": f"Report {rid}" in texts,
                      "report time line": f"Report time: {d['report_time']}" in texts}
            fp = [x for x in texts if x.startswith("Final fingerprint of the custody log")]
            if d["custody_intact"]:
                checks["fingerprint line = prev_hash = fingerprint_shown"] = bool(fp) and e["prev_hash"] in fp[0] \
                    and d["fingerprint_shown"] == e["prev_hash"] and "before this report was logged" in fp[0]
            else:
                checks["no final fingerprint line"] = not fp
                checks["says NOT intact"] = any("NOT intact" in x for x in texts)
                checks["'cannot be trusted' sentences"] = sum("cannot be trusted" in x for x in texts) >= 1
            att = [x for x in texts if x.startswith("Attention")]
            checks["'none found' lines say 'does not mean the file is safe'"] = all(
                "does not mean the file is safe" in x for x in att if "none found" in x)
            for x in att:
                say(f"   | {x}")
            for x in fp:
                say(f"   | {x}")
            for name, good in checks.items():
                failures += not good
                say(f"   {name}: {'yes' if good else 'NO'}")
    folders = sorted(p.name for p in (case.dir / "reports").iterdir() if p.is_dir())
    say(f"\nreport folders: {folders}; without a report_created entry: {sorted(set(folders) - logged) or 'none'}")
    say(f"RESULT: {'all checks passed' if not failures else f'{failures} check(s) FAILED'}")
    if a.out:
        out = (ROOT / a.out).resolve()
        if ROOT not in out.parents:
            raise SystemExit("--out must be inside the project")
        out.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
