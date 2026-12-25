"""Oracle for the E01 reader (lab only, Linux with ewf-tools): own images -> ewfacquire -> our reader, against the raw
image, ewfexport and ewfinfo. Usage: python3 lab/ewf_oracle.py WORKDIR (new or empty folder)."""
import hashlib
import random
import re
import subprocess
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent.parent / "tests")]
from forensicsre.engines.disk import ewf  # noqa: E402

MIB = 1 << 20
FORMATS = ["ewf", "encase2", "encase3", "encase4", "encase5", "encase6", "linen5", "linen6",
           "ftk", "ewfx", "smart"]
NAMES = {"Case number": "case_number", "Evidence number": "evidence_number", "Examiner name": "examiner",
         "Notes": "notes", "Description": "description"}


def run(*a):
    return subprocess.run([str(x) for x in a], capture_output=True, text=True, stdin=subprocess.DEVNULL)


def images(work):
    r = random.Random(7)
    raw = {}
    mixed = b"".join(r.randbytes(MIB) if i % 3 == 0 else bytes(MIB) if i % 3 == 1 else b"text line %07d\n" % i * 45590
                     for i in range(9))
    raw["mixed.dd"] = mixed[:len(mixed) // 512 * 512]
    raw["odd.dd"] = r.randbytes(512 * 131)                       # last chunk is short
    import disk_builders as D
    import fat_builders as F
    vol = F.sample("16").build()
    n = len(vol) // 512
    img = bytearray(D.mbr_image([(0x06, 2048, n)], size_sectors=2048 + n + 4096))
    img[2048 * 512:2048 * 512 + len(vol)] = vol
    raw["fatdisk.dd"] = bytes(img)
    for name, data in raw.items():
        (work / name).write_bytes(data)
    ext = work / "ext4.dd"
    ext.write_bytes(bytes(12 * MIB))
    run("mkfs.ext4", "-q", "-d", Path(__file__).resolve().parent.parent / "docs", ext)
    return [work / n for n in (*raw, "ext4.dd")]


def one(job):
    try:
        return _one(job)
    except (ValueError, OSError) as exc:
        return {"name": str(job[1:]), "checks": 1, "bad": [f"stopped: {exc}"]}


def _one(job):
    work, raw, fmt, comp, seg, spc = job
    out = work / f"{raw.stem}-{fmt}-{comp}-{seg}-{spc}"
    data = raw.read_bytes()
    p = run("ewfacquire", "-u", "-q", "-t", out, "-f", fmt, "-c", comp, "-S", seg, "-b", spc, "-C", "C-42", "-E", "E-7",
            "-e", "Lab Examiner", "-N", "our note", "-D", "our image", "-d", "sha1", "-m", "fixed", "-M", "physical",
            raw)
    first = next((out.with_name(out.name + e) for e in (".E01", ".s01", ".e01") if out.with_name(out.name + e).exists()), None)
    if "Unsupported" in p.stderr + p.stdout:
        return {"name": out.name, "checks": 1, "bad": ["ewfacquire does not write this format"]}
    res = {"name": out.name, "checks": 0, "bad": []}

    def check(what, ok):
        res["checks"] += 1
        if not ok:
            res["bad"].append(what)
    if first is None:
        return dict(res, bad=[f"ewfacquire made no file: {p.stderr[-200:]}"])
    exported = out.with_name(out.name + "-exp")
    run("ewfexport", "-u", "-q", "-f", "raw", "-t", exported, first)
    exp = exported.with_name(exported.name + ".raw")
    check("ewfexport equals raw", exp.is_file() and exp.read_bytes() == data)
    info = run("ewfinfo", first).stdout
    with ewf.EwfSource(first) as s:
        check("size", s.size == len(data))
        check("every byte", b"".join(s.read(i, min(MIB, s.size - i)) for i in range(0, s.size, MIB)) == data)
        r = random.Random(out.name)
        for _ in range(100):
            a = r.randrange(len(data))
            n = r.randrange(min(100_000, len(data) - a) + 1)
            check(f"read {a}+{n}", s.read(a, n) == data[a:a + n])
        v = s.verify()
        check("no problems: " + "; ".join(s.problems), not s.problems)
        check("own md5", v["md5"] == hashlib.md5(data).hexdigest())
        m = re.search(r"^\s*MD5:\s*([0-9a-f]{32})", info, re.M)
        check("stored md5 as ewfinfo", s.info["stored_hashes"].get("md5") == (m and m[1]))
        m = re.search(r"^\s*SHA1:\s*([0-9a-f]{40})", info, re.M)
        # SHA-1 can also be in an xhash section (ewfx), which the reader does not use
        ours = s.info["stored_hashes"].get("sha1")
        check(f"stored sha1 as ewfinfo ({ours})", ours == (m and m[1]) or fmt == "ewfx" and ours is None)
        check("stored matches", all(x == "match" for x in v["stored"].values()))
        for label, key in NAMES.items():
            m = re.search(rf"^\s*{label}:[ \t]*(.*?)[ \t]*$", info, re.M)
            check(f"{label}: {m and m[1]!r} / {s.info['details'].get(key)!r}",
                  (m[1] if m else "") == s.info["details"].get(key, ""))
        for label, value in (("Bytes per sector", s.info["bytes_per_sector"]), ("Number of sectors", s.info["sectors"]),
                             ("Sectors per chunk", s.info["chunk_size"] // 512)):
            m = re.search(rf"^\s*{label}:\s*(\d+)", info, re.M)
            check(label, m and int(m[1]) == value)
        res["segments"] = len(s.segments)
        res["hashes"] = len(s.info["stored_hashes"])
        res["details"] = len(s.info["details"])
    return res


def main():
    work = Path(sys.argv[1])
    work.mkdir(parents=True, exist_ok=True)
    imgs = images(work)
    jobs = [(work, imgs[0], f, c, "1MiB", 64) for f in FORMATS for c in ("none", "best")]
    jobs += [(work, i, "encase6", c, "1MiB", b) for i in imgs[1:] for c in ("none", "fast") for b in (64, 128, 1024)]
    jobs += [(work, imgs[0], "encase6", "empty-block", "1MiB", 64), (work, imgs[0], "encase6", "fast", "2GiB", 64)]
    with ProcessPoolExecutor(3) as pool:
        rows = list(pool.map(one, jobs))
    for r in rows:
        for b in r["bad"]:
            print("DIFFERENT", r["name"], b)
    print(f"sets {len(rows)}, most segments {max(r.get('segments', 0) for r in rows)}, "
          f"stored hashes compared {sum(r.get('hashes', 0) for r in rows)}, case details {sum(r.get('details', 0) for r in rows)}, "
          f"checks {sum(r['checks'] for r in rows)}, different {sum(len(r['bad']) for r in rows)}")
    out = work / "ex01"
    p = run("ewfacquire", "-u", "-q", "-t", out, "-f", "encase7-v2", imgs[1])
    ex = out.with_name("ex01.Ex01")
    if ex.exists():
        try:
            ewf.EwfSource(ex)
            print("DIFFERENT Ex01 was not refused")
        except ewf.NotReadable as exc:
            print("Ex01 refused:", exc)
    else:
        print("no Ex01 made:", p.stderr[-300:])


if __name__ == "__main__":
    main()
