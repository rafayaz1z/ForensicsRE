"""Oracle for the evidence copier (lab only, Linux): run.py copy against dd, sha256sum and md5sum on our own image files.
Unreadable sectors are simulated for both programs by the same small library (copy_oracle.c).
Usage: python3 lab/copy_oracle.py WORKDIR(new) IMAGE..."""
import json
import os
import random
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(*a, env=None):
    return subprocess.run([str(x) for x in a], capture_output=True, text=True, env=dict(os.environ, LC_ALL="C", **(env or {})))


DD, SHA, MD5 = (shutil.which("gnu" + n) or n for n in ("dd", "sha256sum", "md5sum"))   # Ubuntu 26.04: plain dd is a Rust rewrite


def main():
    work, images = Path(sys.argv[1]).resolve(), [Path(p).resolve() for p in sys.argv[2:]]
    work.mkdir(parents=True)
    lib = work / "bad.so"
    subprocess.run(["gcc", "-shared", "-fPIC", "-o", lib, ROOT / "lab/copy_oracle.c", "-ldl"], check=True)
    os.symlink(ROOT / "packs", work / "packs")
    run(sys.executable, ROOT / "run.py", "--root", work, "init", "--case-id", "COPY", "--examiner", "Lab", "--authorized")
    r, checks, bad = random.Random(11), 0, 0

    def check(what, ok):
        nonlocal checks, bad
        checks += 1
        if not ok:
            bad += 1
            print("DIFFERENT", what)
    for n, img in enumerate(images):
        size = img.stat().st_size
        total = -(-size // 512)
        for kind in ("whole", "holes"):
            env, sectors = {}, []
            if kind == "holes":
                sectors = sorted({0, total - 1, *r.sample(range(total), min(20, total)), *range(total // 2, min(total, total // 2 + 9))})
                env = {"LD_PRELOAD": lib, "BAD_FILE": img, "BAD_SECTORS": ",".join(map(str, sectors))}
            ours, theirs = work / f"{n}-{kind}-ours.dd", work / f"{n}-{kind}-dd.dd"
            p = run(sys.executable, ROOT / "run.py", "--root", work, "copy", "--case", "COPY", "--source", img, "--dest", ours,
                    env={k: str(v) for k, v in env.items()})
            check(f"{img.name} {kind}: our exit code {p.returncode} {p.stderr[-200:]}", p.returncode == 0)
            d = run(DD, f"if={img}", f"of={theirs}", "bs=512", "conv=noerror,sync", env={k: str(v) for k, v in env.items()})
            os.truncate(theirs, size)                             # conv=sync fills the last block up
            failed = len(re.findall("error reading", d.stderr))
            check(f"{img.name} {kind}: dd met {failed} errors, planted {len(sectors)}", failed == len(sectors))
            check(f"{img.name} {kind}: same bytes (cmp)", run("cmp", ours, theirs).returncode == 0)
            for tool, name in ((SHA, "SHA-256"), (MD5, "MD5")):
                value = run(tool, theirs).stdout.split()[0]
                check(f"{img.name} {kind}: {name}", re.search(rf"^{name}:\s+{value}$", p.stdout, re.M))
            rep = json.loads(max((work / "cases/COPY/work").glob("copy-*.json")).read_text())["result"]
            listed = [s for u in rep["unreadable"] for s in range(u["first"], u["last"] + 1)]
            check(f"{img.name} {kind}: list of unreadable sectors", listed == sectors)
    print(f"images {len(images)}, copies {2 * len(images)}, checks {checks}, different {bad}")
    print(run(sys.executable, ROOT / "run.py", "--root", work, "custody", "verify", "--case", "COPY").stdout.split("\n")[0])


if __name__ == "__main__":
    main()
