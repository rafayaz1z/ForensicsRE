"""LAB ONLY. RECONSTRUCTION (2026-12-14, owner request item 3): lab/ext4_oracle.py with its two D-51 adjustments
taken out, to show the first-run differences again. The real first version was never committed; this is not it
byte for byte. VARIANT selects: "none" = both adjustments out (first run), "inline" = only the inline cut kept
(second run). Usage: python3 ext4_oracle_first.py WORK VARIANT
"""
"""LAB ONLY (Ubuntu, no root). ext2/3/4 oracle for forensicsre/engines/disk/ext4.py (session 2026-12-14b, E5).

    python3 lab/ext4_oracle.py WORK_FOLDER

Builds a lab folder (empty file, 1-byte file, random file, large sparse file, deep folder, Unicode name, short and
long symbolic links, a hard link, small files for inline data, a folder of 400 files), then images made from it with
`mke2fs -d` in several layouts (4 KiB and 1 KiB blocks, 64bit on and off, metadata_csum on and off, inline_data,
ext3, ext2 with 128-byte inodes, and one copy re-indexed with `e2fsck -fyD` so the big folder is an htree).
For every image it compares our reader with the e2fsprogs tools and with the lab folder itself:
  * superblock: block size, inode and block counts, per-group counts, inode size, descriptor size, features, UUID,
    label, superblock checksum (dumpe2fs -h);
  * checksums: `e2fsck -fn` exit 0 and our superblock, group descriptor and inode checksums all "matches";
  * every name (debugfs ls -p, walked from /): the same paths, inode numbers, types and sizes;
  * every regular file: SHA-256 equal to `debugfs cat` and to the lab folder file;
  * every symbolic link: target equal to os.readlink in the lab folder (and to debugfs "Fast link dest" when shown).
Writes only inside WORK_FOLDER. Never runs anything from the images. Nothing is deleted.
"""
import hashlib
import os
import random
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.disk import ImageReader, ext4  # noqa: E402

WORK = Path(sys.argv[1]).resolve()
VARIANT = sys.argv[2]
SRC = WORK / "src"
LAYOUTS = [
    ("ext4-4k-64bit-csum", ["-t", "ext4", "-b", "4096", "-O", "64bit,metadata_csum"], False),
    ("ext4-1k-64bit-csum", ["-t", "ext4", "-b", "1024", "-O", "64bit,metadata_csum"], False),
    ("ext4-4k-no64bit-nocsum", ["-t", "ext4", "-b", "4096", "-O", "^64bit,^metadata_csum"], False),
    ("ext4-1k-no64bit-nocsum", ["-t", "ext4", "-b", "1024", "-O", "^64bit,^metadata_csum"], False),
    ("ext4-2k-inline", ["-t", "ext4", "-b", "2048", "-O", "inline_data"], False),
    ("ext4-1k-htree", ["-t", "ext4", "-b", "1024"], True),
    ("ext3-4k", ["-t", "ext3", "-b", "4096"], False),
    ("ext3-1k", ["-t", "ext3", "-b", "1024"], False),
    ("ext2-1k-inode128", ["-t", "ext2", "-b", "1024", "-I", "128"], False),
    ("ext2-4k", ["-t", "ext2", "-b", "4096"], False),
]
UNICODE = "Ünïcödé-名前-اردو.txt"

checks = {"ok": 0, "bad": 0}
out_lines = []


def say(text=""):
    print(text)
    out_lines.append(text)


def check(label, ours, theirs):
    good = ours == theirs
    checks["ok" if good else "bad"] += 1
    if not good:
        say(f"    MISMATCH {label}: ours {ours!r}, oracle {theirs!r}")
    return good


def run(cmd, binary=False):
    r = subprocess.run(cmd, capture_output=True)
    return (r.stdout if binary else r.stdout.decode("utf-8", "surrogateescape")), r.returncode


def make_src():
    if SRC.exists():
        return
    SRC.mkdir(parents=True)
    rnd = random.Random(14)
    (SRC / "docs").mkdir()
    (SRC / "docs" / "a.txt").write_bytes(b"hello from the lab folder\n")
    (SRC / "empty").write_bytes(b"")
    (SRC / "one").write_bytes(b"1")
    (SRC / "random.bin").write_bytes(bytes(rnd.randrange(256) for _ in range(200_000)))
    with open(SRC / "sparse.bin", "wb") as f:
        f.write(b"start" * 100)
        f.seek(10 * 1024 * 1024)
        f.write(b"middle" * 50)
        f.seek(32 * 1024 * 1024 - 3)
        f.write(b"end")
    deep = SRC / "deep"
    for i in range(20):
        deep = deep / f"level{i:02d}"
    deep.mkdir(parents=True)
    (deep / "leaf.txt").write_bytes(b"at the bottom\n")
    (SRC / UNICODE).write_bytes("Unicode name file\n".encode("utf-8"))
    os.symlink("docs/a.txt", SRC / "link")
    os.symlink("deep/" + "/".join(f"level{i:02d}" for i in range(20)) + "/leaf.txt", SRC / "longlink")
    os.link(SRC / "docs" / "a.txt", SRC / "docs" / "hard")
    (SRC / "tiny").write_bytes(b"ten bytes!")
    (SRC / "inl80").write_bytes(bytes(range(80)))
    many = SRC / "many"
    many.mkdir()
    for i in range(400):
        (many / f"file-{i:04d}-with-a-longer-name-for-the-index").write_bytes(f"file {i}\n".encode())


def debugfs_walk(img):
    """{path: (inode, mode, size or None)} from debugfs ls -p, walked from /."""
    out = {}
    todo = [""]
    while todo:
        folder = todo.pop()
        text, _ = run(["debugfs", "-R", f'ls -p "{folder or "/"}"', str(img)])
        for line in text.splitlines():
            parts = line.split("/")
            if len(parts) < 7 or parts[0] != "":
                continue
            ino, mode, name, size = int(parts[1]), int(parts[2], 8), "/".join(parts[5:-2]), parts[-2]
            if name in (".", ".."):
                continue
            path = f"{folder}/{name}"
            out[path] = (ino, mode, int(size) if size else None)
            if mode & 0o170000 == 0o040000:
                todo.append(path)
    return out


def dumpe2fs(img):
    text, _ = run(["dumpe2fs", "-h", str(img)])
    fields = {}
    for line in text.splitlines():
        k, _, v = line.partition(":")
        fields[k.strip()] = v.strip()
    return fields


def compare(name, img):
    say(f"== {name}")
    with ImageReader(img, read_budget=1 << 31, seconds=600) as r:
        res = ext4.read_volume(r)
    sb = res["sb"]
    check("read ok", (res["ok"], res["error"]), (True, None))
    d = dumpe2fs(img)
    check("block size", sb["block_size"], int(d["Block size"]))
    check("inode count", sb["inodes_count"], int(d["Inode count"]))
    check("block count", sb["blocks_count"], int(d["Block count"]))
    check("inodes per group", sb["inodes_per_group"], int(d["Inodes per group"]))
    check("blocks per group", sb["blocks_per_group"], int(d["Blocks per group"]))
    check("inode size", sb["inode_size"], int(d["Inode size"]))
    check("descriptor size", sb["desc_size"], int(d.get("Group descriptor size", "32")))
    check("features", sorted(sb["features"]), sorted(d["Filesystem features"].split()))
    uuid = d["Filesystem UUID"].replace("-", "")
    check("UUID", sb["uuid"], uuid)
    check("label", sb["label"], "" if d["Filesystem volume name"] == "<none>" else d["Filesystem volume name"])
    if "Checksum" in d:
        check("superblock checksum value", f"0x{sb['checksum_stored']:08x}", d["Checksum"])
    _, fsck = run(["e2fsck", "-fn", str(img)])
    check("e2fsck -fn exit code", fsck, 0)
    if sb["metadata_csum"]:
        check("superblock checksum", sb["checksum"], "matches")
        check("inode checksums that do not match", res["inode_checksums"]["does not match"], 0)
    if sb["metadata_csum"] or sb["gdt_csum"]:
        check("group descriptor checksums that do not match", res["group_checksums"]["does not match"], 0)
    say(f"    groups {sb['groups']}, inode checksums matching {res['inode_checksums']['matches']}, group "
        f"descriptor checksums matching {res['group_checksums']['matches']}, storage kinds "
        f"{sorted({e['storage'] for e in res['entries']})}, sparse files {res['sparse_files']}")
    ours = {e["path"]: e for e in res["entries"] if e["path"] != "/"}
    theirs = debugfs_walk(img)
    check("paths only in our reading", sorted(set(ours) - set(theirs)), [])
    check("paths only in debugfs", sorted(set(theirs) - set(ours)), [])
    types = {0o040000: "folder", 0o100000: "file", 0o120000: "symbolic link"}
    files = links = 0
    inline_cut = [0]
    for path, (ino, mode, size) in sorted(theirs.items()):
        e = ours.get(path)
        if e is None:
            continue
        check(f"{path} inode", e["inode"], ino)
        check(f"{path} type", e["type"], types.get(mode & 0o170000, "other"))
        if size is not None and e["type"] != "folder":
            check(f"{path} size", e["size"], size)
        src = SRC / path.lstrip("/")
        if path.startswith("/lost+found"):
            continue
        if e["type"] == "file":
            files += 1
            data, _ = run(["debugfs", "-R", f'cat "{path}"', str(img)], binary=True)
            if VARIANT == "inline" and e["storage"] == "inline" and len(data) > e["size"]:
                # debugfs 1.47.2 `cat` prints the whole inline area (60 bytes and more) whatever the file size; the
                # bytes past the size are not file content, so only the first `size` bytes are compared (said in
                # the output below).
                inline_cut[0] += 1
                data = data[:e["size"]]
            check(f"{path} sha256 vs debugfs cat", e.get("sha256"), hashlib.sha256(data).hexdigest())
            check(f"{path} sha256 vs lab folder", e.get("sha256"), hashlib.sha256(src.read_bytes()).hexdigest())
        elif e["type"] == "symbolic link":
            links += 1
            check(f"{path} link target vs lab folder", e.get("target"), os.readlink(src))
            stat, _ = run(["debugfs", "-R", f'stat "{path}"', str(img)])
            m = re.search(r'Fast link dest: "(.*)"', stat)
            if m:
                check(f"{path} link target vs debugfs", e.get("target"), m.group(1))
    if "/many" in ours:
        stat, _ = run(["debugfs", "-R", 'stat "/many"', str(img)])
        m = re.search(r"Flags: (0x[0-9a-f]+)", stat)
        say(f"    /many inode flags (debugfs): {m.group(1) if m else 'not shown'} (0x1000 = htree index)")
    hard = [p for p in ours if p in ("/docs/a.txt", "/docs/hard")]
    check("hard link: one inode for both names", len({ours[p]["inode"] for p in hard}), 1)
    say(f"    paths {len(theirs)}, files hashed {files}, links {links}" + (
        f"; inline files whose debugfs cat output was cut to the file size: {inline_cut[0]}" if inline_cut[0] else ""))
    return res


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    make_src()
    say("ext4 oracle, session 2026-12-14b (lab/ext4_oracle.py). Oracle tools: " + " ".join(
        x for x in (subprocess.run(["mke2fs", "-V"], capture_output=True).stderr.decode().splitlines()[:1])))
    say(f"Python {sys.version.split()[0]}; lab folder {SRC.name}: {sum(1 for _ in SRC.rglob('*'))} items")
    for name, opts, reindex in LAYOUTS:
        img = WORK / f"{name}.img"
        if not img.exists():
            _, rc = run(["mke2fs", "-q", "-F", *opts, "-L", "lab-" + name[:10], "-d", str(SRC), str(img), "64M"])
            if rc:
                say(f"== {name}: mke2fs failed with exit code {rc}; layout skipped")
                continue
            if reindex:
                run(["e2fsck", "-fyD", str(img)])
        compare(name, img)
    total = checks["ok"] + checks["bad"]
    say("")
    say(f"RESULT: {checks['ok']}/{total} checks equal" + ("" if not checks["bad"] else f", {checks['bad']} differ"))
    (WORK / "ext4-oracle.txt").write_text("\n".join(out_lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
