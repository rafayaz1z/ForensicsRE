"""LAB ONLY (Linux). The disk checks of the add-on anti_cover_up against known answers and other tools. Our own image: MBR, an NTFS
volume (mkntfs, ntfs-3g loop mount with sudo, only inside WORK) with planted second streams, files under a wrong name, changed dates
and data in the gap before the partition; then compared with fls (streams), istat (dates), file (content) and dd (gap).
Usage: python3 lab/oracle_cover.py WORK(new folder)"""
import io
import os
import random
import re
import subprocess
import sys
import time
import zipfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.disk import ImageReader  # noqa: E402
from forensicsre.engines.windows import cover  # noqa: E402

MIB = 1024 * 1024
HEADS = {"jpg": b"\xff\xd8\xff\xe0\0\x10JFIF\0\x01\x01\0\0\x01\0\x01\0\0", "png": b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x10\0\0\0\x10\x08\x02\0\0\0", "pdf": b"%PDF-1.7\n",
         "gif": b"GIF89a\x10\0\x10\0\0\0\0", "7z": b"7z\xbc\xaf\x27\x1c\0\x04", "txt": b"plain words in a text file\n", "zip": b"PK\x03\x04\x14\0\0\0\x08\0"}
SAYS = {"JPEG image": "jpg", "PNG image": "png", "PDF document": "pdf", "GIF image": "gif", "7-zip archive": "7z", "Zip archive": "zip"}


def sh(*a, ok=True):
    p = subprocess.run([str(x) for x in a], capture_output=True, env=dict(os.environ, LC_ALL="C", TZ="UTC"))
    if ok and p.returncode:
        raise SystemExit(f"{a} failed: {p.stderr[-300:]}")
    return p.stdout.decode("utf-8", "replace")


def main():
    work, r = Path(sys.argv[1]).resolve(), random.Random(9)
    (work / "mnt").mkdir(parents=True)
    img, m = work / "cover.dd", work / "mnt"
    with open(img, "wb") as f:
        f.truncate(66 * MIB)
    subprocess.run(["sfdisk", "-q", img], input=b"label: dos\nstart=2048, size=131072, type=7\n", check=True)
    loop = sh("sudo", "-n", "losetup", "--show", "-f", "-o", MIB, "--sizelimit", 64 * MIB, img).strip()
    try:
        sh("sudo", "-n", "mkntfs", "-F", "-Q", "-q", loop)
        sh("sudo", "-n", "mount", "-t", "ntfs-3g", "-o", f"uid={os.getuid()},streams_interface=windows", loop, m)
        try:
            for n in range(120):
                real, name = r.choice(list(HEADS)), r.choice(list(HEADS) + ["dat", "log"])
                body = HEADS[real] + r.randbytes(r.choice([5, 3000]))
                if real == "zip":
                    whole = io.BytesIO()
                    with zipfile.ZipFile(whole, "w") as z:
                        z.writestr("a.txt", r.randbytes(200))
                    body = whole.getvalue()
                (m / f"f{n:03d}.{name}").write_bytes(body)
            for n in range(0, 120, 9):
                Path(f"{next(m.glob(f'f{n:03d}.*'))}:{r.choice(['note', 'x.exe', 'Zone.Identifier'])}").write_bytes(r.randbytes(r.choice([20, 5000])))
            for n in range(0, 120, 7):
                sh("touch", "-d", f"2019-03-{1 + n % 28:02d} 10:00:00.{r.choice(['0', '1234567'])}", next(m.glob(f"f{n:03d}.*")))
        finally:
            time.sleep(1)
            sh("sudo", "-n", "umount", m)
    finally:
        sh("sudo", "-n", "losetup", "-d", loop)
    with open(img, "r+b") as f:
        f.seek(300_000)
        f.write(b"left here")
    with ImageReader(img, read_budget=1 << 62, seconds=120) as reader:
        found, notes, facts = cover.image_checks(reader)
    ours = {tag: next((f["rows"] for f in found if tag in f["tags"]), []) for tag in ("changed-dates", "name-mismatch")}
    streams = next((f["rows"] for f in found if "alternate" in f["title"]), [])
    gap = next((f["rows"] for f in found if "outside" in f["title"]), [])
    total = bad = 0

    def compare(what, a, b):
        nonlocal total, bad
        a, b = set(a), set(b)
        total, bad = total + len(a | b), bad + len(a ^ b)
        print(f"{what:44} tool {len(b):4}  ours {len(a):4}  different {len(a ^ b)}", sorted(a ^ b)[:4] or "")
    listing = sh("fls", "-r", "-p", "-o", 2048, img)
    names, theirs, wrong, dates = {}, set(), set(), set()
    for m_ in re.finditer(r"^r/r (\d+)-128-(\d+):\s+(f\d+\.\w+)(?::(.+))?$", listing, re.M):
        if m_[4]:
            if m_[4] != "Zone.Identifier":
                theirs.add(f"/{m_[3]}:{m_[4]}")
        else:
            names[m_[3]] = (m_[1], m_[2])
    for name, (inode, number) in names.items():
        data = subprocess.run(["icat", "-o", "2048", img, f"{inode}-128-{number}"], capture_output=True).stdout
        (work / "one.bin").write_bytes(data)                          # not through a pipe: file wants to see the end of a ZIP
        text = sh("file", "-b", work / "one.bin")
        kind = next((e for t, e in SAYS.items() if text.startswith(t)), None)
        if kind and not name.endswith("." + kind) and name.rsplit(".")[-1] in cover.KNOWN:
            wrong.add("/" + name)
        parts = re.split(r"\$FILE_NAME Attribute Values:", sh("istat", "-o", 2048, img, inode))

        def when(text, label):
            return datetime.fromisoformat(re.search(rf"^{label}:\s+(\S+ \S+?)\d{{3}} ", text, re.M)[1])
        si, fn = [[when(p, x) for x in ("Created", "File Modified", "MFT Modified", "Accessed")] for p in parts[:2]]
        if si[0] < fn[0] or si[1] < fn[1] or all(t.microsecond == 0 for t in si):
            dates.add("/" + name)
    compare("second streams (fls)", {x.split(": ", 1)[1].split(", ")[0] for x in streams}, theirs)
    compare("content does not fit the name (file)", {x.split(": ")[1].split(" begins")[0] for x in ours["name-mismatch"]}, wrong)
    compare("dates that disagree (istat)", {x.split(": ")[1] for x in ours["changed-dates"] if re.match(r"/f\d", x.split(": ")[1])}, dates)
    raw = sh("dd", f"if={img}", "bs=1", "skip=512", f"count={MIB - 512}", "status=none")
    compare("first data in the gap (dd)", {re.search(r"first at byte ([\d,]+)", gap[0])[1].replace(",", "")} if gap else (), {str(512 + len(raw) - len(raw.lstrip("\0")))})
    print(f"files {len(names)}, compared {total}, different {bad}; notes: {notes}; read: {facts}")


if __name__ == "__main__":
    main()
