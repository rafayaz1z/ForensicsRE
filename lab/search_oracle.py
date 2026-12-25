"""LAB ONLY (Linux). Oracle for run.py search (branch find-01): GNU grep, Sleuth Kit (fls, icat, ifind, blkstat), md5sum.

Builds one disk image of our own (MBR; FAT16, NTFS and ext4, 64 MiB each; sudo loop mounts, only inside WORK) with planted
words in ASCII, UTF-8 and UTF-16, fragmented files, deleted files, words in free space, in slack and in the gaps. Then:
  A. offsets: every hit our sweep gives, against `grep -obUa` on the image, per term and encoding;
  B. files: for each file fls lists, `icat FILE | grep -ob`, against our (path, byte in the file);
  C. places: used or free from `blkstat` for each hit without a live file;
  D. an E01 of the image (ewfacquire) gives the same hits; E. hash list from `icat | md5sum`.
Usage: python3 lab/search_oracle.py WORK(new folder)"""
import collections
import csv
import json
import os
import random
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MIB = 1024 * 1024
PARTS = [("FAT", 1, 64, "0e"), ("NTFS", 65, 64, "07"), ("ext4", 129, 64, "83")]
TEXTS = ["Geheimnis", "Müller", "zz"]
REGEX = [r"[a-z0-9.]+@[a-z]+\.(com|org)", r"\d{3}-\d{4}", r"(ab|ba)+c?", r"K[^x]{2,9}X"]
CHECKS = collections.Counter()
BAD = []


def sh(*a, data=None, ok=(0,)):
    p = subprocess.run([str(x) for x in a], input=data, capture_output=True, env=dict(os.environ, LC_ALL="C"))
    if ok is not None and p.returncode not in ok:
        raise SystemExit(f"{a} failed ({p.returncode}): {p.stderr[-400:]}")
    return p.stdout


def compare(what, ours, theirs, detail=""):
    CHECKS[what] += len(set(ours) | set(theirs))
    a, b = collections.Counter(ours), collections.Counter(theirs)
    if a != b:
        BAD.append((what, detail, list((a - b).items())[:4], list((b - a).items())[:4], sum(((a - b) + (b - a)).values())))


def words(r):
    kind = r.randrange(6)
    if kind == 0:
        return r.choice(TEXTS[:2]).encode()
    if kind == 1:
        return r.choice(TEXTS[:2]).encode(r.choice(["utf-16-le", "utf-16-be"]))
    if kind == 2:
        return "Müller".encode("cp1252")
    if kind == 3:
        return b"%d.lab@example.%s" % (r.randrange(999), r.choice([b"com", b"org"]))
    if kind == 4:
        return b"%03d-%04d" % (r.randrange(999), r.randrange(9999))
    return r.choice([b"ababbabac", b"zzzzz", b"Kab\ncX", b"KabcdX", "555-1234".encode("utf-16-le")])


def content(r, size):
    out = bytearray()
    while len(out) < size:
        out += r.randbytes(r.randrange(400 if size < 9000 else 5000)) + words(r)
    return bytes(out[:size])


def build(work):
    r, img = random.Random(22), work / "disk.dd"
    with open(img, "wb") as f:
        f.truncate(194 * MIB)
    table = "label: dos\n" + "".join(f"start={a * 2048}, size={n * 2048}, type={t}\n" for _, a, n, t in PARTS)
    sh("sfdisk", "-q", img, data=table.encode())
    (work / "mnt").mkdir()
    for kind, at, size, _ in PARTS:
        loop = sh("sudo", "-n", "losetup", "--show", "-f", "-o", at * MIB, "--sizelimit", size * MIB, img).decode().strip()
        try:
            make = {"FAT": ["mkfs.vfat", "-F", "16"], "NTFS": ["mkntfs", "-F", "-Q", "-q"], "ext4": ["mkfs.ext4", "-q", "-F"]}[kind]
            sh("sudo", "-n", *make, loop)
            sh("sudo", "-n", "mount", "-t", {"FAT": "vfat", "NTFS": "ntfs-3g", "ext4": "ext4"}[kind], loop, work / "mnt",
               *(["-o", f"uid={os.getuid()}"] if kind != "ext4" else []))
            if kind == "ext4":
                sh("sudo", "-n", "chown", os.getuid(), work / "mnt")
            m = work / "mnt"
            try:
                (m / "docs").mkdir()
                (m / "gaps").mkdir()
                for n in range(40):
                    (m / f"docs/file{n:02d}.bin").write_bytes(content(r, r.choice([90, 400, 700, 5000, 30_000, 150_000])))
                for n in range(200):                                 # small neighbours, every second one deleted: gaps
                    (m / f"gaps/gap{n:03d}").write_bytes(content(r, 3000))
                os.sync()
                for n in range(0, 200, 2):
                    (m / f"gaps/gap{n:03d}").unlink()
                os.sync()
                left = os.statvfs(m)
                filler = left.f_bavail * left.f_frsize - 40 * 4096    # no room is left except the gaps
                (m / "filler").write_bytes(b"\0" * max(0, filler))
                os.sync()
                data = content(r, 35 * 4096)
                with open(m / "broken.bin", "wb") as f:
                    for k in range(0, len(data), 4096):
                        f.write(data[k:k + 4096])
                        f.flush()
                        os.fsync(f.fileno())
                os.sync()
                (m / "filler").unlink()
                for n in range(0, 40, 5):
                    (m / f"docs/file{n:02d}.bin").unlink()
            finally:
                time.sleep(1)
                sh("sudo", "-n", "umount", m)
        finally:
            sh("sudo", "-n", "losetup", "-d", loop)
    with open(img, "r+b") as f:                                       # gaps between the partitions and free places at the end
        for at in [r.randrange(4096, MIB) for _ in range(20)] + [r.randrange(193 * MIB, 194 * MIB) for _ in range(20)]:
            f.seek(at)
            f.write(words(r))
    return img


def grep(kind, term, encoding, *files, data=None):
    """[(start, matched bytes)] in what grep -ob prints."""
    if kind == "text":
        args = ["-P", "".join(f"\\x{b:02x}" for b in term.encode(encoding))]
    elif encoding == "utf-8":
        args = ["-E", term.replace(r"\d", "[0-9]")]
        if "[^x]" in term:                                       # ours: [^x] never matches a zero byte; in grep it does
            args = ["-P", term.replace("[^x]", r"[^x\n\x00]")]
    else:
        return []
    out, rows, at = sh("grep", "-obUa", *args, *files, data=data, ok=(0, 1)), [], 0
    while at < len(out):
        colon = out.index(b":", at)
        number = int(out[at:colon])
        end = out.index(b"\n", colon)                                # no match holds a line end
        rows.append((number, out[colon + 1:end]))
        at = end + 1
    return rows


def ours(work, case, img, *more):
    sh(sys.executable, ROOT / "run.py", "--root", work, "init", "--case-id", case, "--examiner", "Lab", "--authorized")
    sh(sys.executable, ROOT / "run.py", "--root", work, "evidence", "add", "--case", case, img)
    t = time.time()
    args = [x for t_ in TEXTS for x in ("--text", t_)] + [x for p in REGEX for x in ("--pattern", p)]
    sh(sys.executable, ROOT / "run.py", "--root", work, "search", "--case", case, *args, *more)
    print(f"{case}: our search took {time.time() - t:.1f} s")
    return json.loads((work / "cases" / case / "work/search-001.json").read_text())


NAMES = {"ASCII": "utf-8", "UTF-8": "utf-8", "ASCII/UTF-8": "utf-8", "UTF-16LE": "utf-16-le", "UTF-16BE": "utf-16-be", "Windows-1252": "cp1252"}


def main():
    work = Path(sys.argv[1]).resolve()
    work.mkdir(parents=True)
    os.symlink(ROOT / "packs", work / "packs")
    img = build(work)
    files, lines, resident = {}, [], set()                                             # (part, path) -> (bytes, deleted)
    for kind, at, _, _ in PARTS:
        for row in sh("fls", "-r", "-p", "-F", "-o", at * 2048, img).decode().splitlines():
            m = re.match(r"(\S+) (\* )?([\d-]+)(\(realloc\))?:\s+(.*)", row)
            if not m or not m[1].endswith("r") and m[1] not in ("r/r", "-/r"):
                continue
            if m[5].startswith(("$MBR", "$FAT", "$MFT", "$OrphanFiles")):
                continue
            if kind == "NTFS" and "-128-" not in m[3]:                # index streams, not file content
                continue
            data = sh("icat", "-o", at * 2048, img, m[3], ok=None)
            files[(kind, "/" + m[5])] = (data, bool(m[2]))
            if kind == "NTFS" and len(data) < 1024 and b"$DATA (128-%s)" % m[3].split("-")[2].encode() in (
                    text := sh("istat", "-o", at * 2048, img, m[3], ok=None)) and re.search(
                    rb"\$DATA \(128-%s\)[^\n]* Resident" % m[3].split("-")[2].encode(), text):
                resident.add("/" + m[5])
            if data and not m[2]:
                lines.append(sh("md5sum", data=data).decode().split()[0] + f"  {kind}/{m[5]}")
    (work / "list.md5").write_text("\n".join(lines) + "\n")
    r = ours(work, "RAW", img, "--hash-list", work / "list.md5", "--no-extracted")
    assert all(t["hits"] == t["saved"] for t in r["terms"]), "too many hits to compare"
    terms = [("text", t) for t in TEXTS] + [("pattern", p) for p in REGEX]
    where = {f"partition MBR {i + 1}": p[0] for i, p in enumerate(PARTS)}

    # A
    for n, (kind, term) in enumerate(terms, 1):
        mine = collections.defaultdict(list)
        for h in r["hits"]:
            if h["term"] == n and h["offset"] is not None:
                mine[h["encoding"]].append((h["offset"], h["length"]))
        theirs = {}
        for name, enc in NAMES.items():
            if name == ("UTF-8" if term.isascii() else "ASCII") and kind == "text" or (kind == "pattern") != (name == "ASCII/UTF-8"):
                continue
            if name == "Windows-1252" and term.isascii():
                continue
            theirs[name] = [(a, len(b)) for a, b in grep(kind, term, enc, img)]
        if kind == "text":                                            # both byte orders fit: the same rule as ours
            le, be = {a for a, _ in theirs["UTF-16LE"]}, {a for a, _ in theirs["UTF-16BE"]}
            theirs["UTF-16BE"] = [x for x in theirs["UTF-16BE"] if x[0] + 1 not in le or x[0] % 2 == 0]
            theirs["UTF-16LE"] = [x for x in theirs["UTF-16LE"] if x[0] - 1 not in be or x[0] % 2 == 0]
        for name in theirs:
            compare("A offsets", mine[name], theirs[name], f"{term} {name}")
    # B
    skip = {"/filler"}
    listed = collections.defaultdict(lambda: collections.defaultdict(list))
    for h in r["hits"]:
        if h.get("path") and h.get("file_offset") is not None and not h.get("deleted") and h["state"].startswith("file") and \
                h["encoding"] in ("ASCII", "UTF-8", "ASCII/UTF-8"):
            listed[(where[h["volume"]], h["path"])][h["term"]].append(h["file_offset"])
    mft = collections.Counter((h["path"], h["term"], h["match"]) for h in r["hits"] if "MFT record" in h["state"] and not h.get("deleted"))
    small = collections.Counter()
    for (kind, path), (data, deleted) in files.items():
        if deleted or path in skip or not data:
            continue
        for n, (k, term) in enumerate(terms, 1):
            want = [a for a, _ in grep(k, term, "utf-8", data=data)]
            if kind == "NTFS" and path in resident:                   # inside the MFT: count only
                small[(path, n)] += len(want)
                continue
            compare("B files (path, byte)", [(path, x) for x in listed[(kind, path)][n]], [(path, x) for x in want], f"{kind} {path} {term}")
    got = collections.Counter()
    for h in r["hits"]:
        if "MFT record" in h["state"] and not h.get("deleted") and h["encoding"] in ("ASCII", "UTF-8", "ASCII/UTF-8"):
            got[(h["path"], h["term"])] += 1
    compare("B small NTFS files (count)", [(k, v) for k, v in got.items() if v], [(k, v) for k, v in small.items() if v])
    # C
    bases = {k: (a * MIB, a * 2048) for k, a, _, _ in PARTS}
    free = {}
    for h in r["hits"]:
        if h["volume"] is None or h["offset"] is None:
            continue
        kind = where[h["volume"]]
        base, sector = bases[kind]
        if kind not in free:
            free[kind] = {"size": 512 if kind == "FAT" else int(re.search(r"(?:Block|Cluster) Size: (\d+)", sh(
                "fsstat", "-o", sector, img).decode())[1])}
        block = (h["offset"] - base) // free[kind]["size"]
        if block not in free[kind]:
            text = sh("blkstat", "-o", sector, img, block, ok=None).decode()
            free[kind][block] = "Not Allocated" in text if "llocated" in text else None
        CHECKS["C used or free"] += 1
        if free[kind][block] is not None and free[kind][block] != h["state"].startswith("free space"):
            BAD.append(("C", kind, h["offset"], h["state"], free[kind][block]))
    gaps = [h for h in r["hits"] if h["state"] == "outside every volume that was read"]
    inside = [h for h in gaps if MIB <= h["offset"] < 193 * MIB]
    compare("C gaps", [h["offset"] for h in inside], [])
    # E
    have = {(where.get(h["volume"]), h["path"], h["hash"]) for h in r["hash_hits"] if h["volume"] and not h.get("deleted") and
            h["entry"].split("  ")[1] == f"{where.get(h['volume'])}{h['path']}"}
    want = {(p.split("/")[0], "/" + p.split("/", 1)[1], x) for x, p in (ln.split("  ", 1) for ln in lines)}
    limit = {w for w in want if w[0] == "NTFS" and w[1] in resident and ":" in w[1]}
    print("small named NTFS streams, not hashed by us (a stated limit):", sorted(w[1] for w in limit))
    compare("E hash list", have, want - limit)
    # D
    sh("ewfacquire", "-u", "-t", work / "disk", "-f", "encase6", "-c", "deflate:fast", "-S", "2GiB", img)
    e = ours(work, "E01", work / "disk.E01", "--no-extracted")
    key = ("term", "encoding", "offset", "path", "file_offset", "state", "match")
    compare("D E01 against raw", [tuple(h[k] for k in key) for h in e["hits"]], [tuple(h[k] for k in key) for h in r["hits"]])
    print("states:", dict(collections.Counter(h["state"] for h in r["hits"])))
    print("hits:", [t["hits"] for t in r["terms"]], "not searched:", r["not_searched"])
    print("files compared:", sum(1 for d, x in files.values() if d and not x), "| MFT hits", sum(mft.values()))
    print("checks:", dict(CHECKS), "total", sum(CHECKS.values()), "different", len(BAD))
    for b in BAD[:15]:
        print("DIFFERENT", b)
    with open(work / "cases/RAW/work/search-001.csv", encoding="utf-8") as f:
        print("CSV rows:", sum(1 for _ in csv.reader(f)) - 1)


if __name__ == "__main__":
    main()
