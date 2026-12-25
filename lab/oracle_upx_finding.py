"""LAB ONLY (Linux, needs upx): the UPX finding of the whole tool (run.py analyze) against the answer key.
Expected: packed or not, format, original and packed sizes from upx itself; the method from the option the sample was
packed with (its file name, lab/upx_samples.sh). Nothing is run; upx only lists.
    python3 lab/oracle_upx_finding.py SAMPLE_FOLDER WORK_FOLDER OUT.txt [MORE_FILES...]    (WORK_FOLDER must not exist)
"""
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from tests import cases  # noqa: E402


def expected(path):
    info = subprocess.run(["upx", "--fileinfo", str(path)], capture_output=True, text=True).stdout
    listed = subprocess.run(["upx", "-l", str(path)], capture_output=True, text=True).stdout
    m = re.search(r"\[[^,\]]+, ([^\]]+)\]\s+\d+ bytes, compressed by UPX (\d+)", info)
    s = re.search(r"^\s+(\d+) ->", listed, re.M)
    if not m or not s:
        return None
    flag = re.match(r"upx--(\w+)-", path.name)
    return {"format": m[1], "version": m[2], "original size": s[1], "method": flag[1].upper() if flag else "(not known)"}


def actual(path, work, number):
    folder = work / f"c{number}"
    folder.mkdir()
    case = cases.new_case(folder)
    ev = cases.add_evidence(case, path.name, path.read_bytes())
    cases.analyze(case, ev["id"])
    hits = [f for f in case.findings.all() if "upx" in f.tags]
    if not hits:
        return None
    f = hits[0]
    t = re.fullmatch(r"UPX packing header read: (.+), method (.+)", f.title)
    return {"format": t[1], "method": t[2], "version": re.search(r"header version (\d+)", f.detail)[1],
            "original size": re.search(r"Original file size: (\d+)", f.detail)[1], "count": len(hits), "id": f.id,
            "severity": f.severity, "says not unpacked": any("not unpacked" in n for n in f.not_checked)}


def one(job):
    number, path, work = job
    e, a = expected(path), actual(path, work, number)
    if e is None or a is None:
        return e is None and a is None, f"{path.name}: expected {'UPX' if e else 'no UPX finding'}, actual {'UPX finding' if a else 'no UPX finding'}"
    keys = [k for k in e if e[k] != "(not known)"]
    ok = all(e[k] == a[k] for k in keys) and a["count"] == 1 and a["severity"] == "info" and a["says not unpacked"]
    return ok, f"{path.name}: expected {[e[k] for k in e]}, actual {[a[k] for k in e]}, {a['id']} {a['severity']}"


def main():
    samples, work = Path(sys.argv[1]), Path(sys.argv[2])
    work.mkdir()
    files = [p for p in sorted(samples.iterdir()) if p.suffix not in (".c", ".sha256")] + [Path(x) for x in sys.argv[4:]]
    with ThreadPoolExecutor(3) as pool:
        res = list(pool.map(one, [(i, p, work) for i, p in enumerate(files)]))
    lines = [f"files {len(res)}, as expected {sum(ok for ok, _ in res)}, different {sum(not ok for ok, _ in res)}"]
    lines += [("ok   " if ok else "DIFF ") + text for ok, text in res]
    Path(sys.argv[3]).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
