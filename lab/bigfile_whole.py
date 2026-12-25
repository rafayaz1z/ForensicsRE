"""LAB ONLY (re-33): the whole add-on on one big file in a case of its own, with time and own memory.   py -3.14 lab/bigfile_whole.py FILE|zip NEWFOLDER"""
import os
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "lab")]
import builders  # noqa: E402
import cases  # noqa: E402
from bigfile_steps import own  # noqa: E402
from forensicsre.core import addons  # noqa: E402

box = Path(sys.argv[2])
box.mkdir()
path = Path(sys.argv[1])
if sys.argv[1] == "zip":
    path = box / "big.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as z:
        with z.open("noise.bin", "w", force_zip64=True) as out:
            for _ in range(562):
                out.write(os.urandom(1 << 20))
        z.writestr("tool/inner.exe", builders.build_pe(), zipfile.ZIP_DEFLATED)
case = cases.new_case(box / "case", "BIG33")
t = time.monotonic()
item = case.evidence.add(path)
print(f"{path.name} {path.stat().st_size >> 20} MiB, registered in {time.monotonic() - t:.0f} s")
t = time.monotonic()
addons.load_entry(ROOT, "programs_malware")[0].run(case, item["id"], root=ROOT)
print(f"analyzed in {time.monotonic() - t:.0f} s, most own memory {own()} MiB")
for f in case.findings.all():
    print(" ", f.severity, "|", f.title[:160])
