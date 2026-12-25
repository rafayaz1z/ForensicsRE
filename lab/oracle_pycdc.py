"""LAB ONLY (rx-12), in the VM: what other decompilers give for the same compiled files; the result has the form oracle_pysource.py compare reads.
python3 oracle_pycdc.py TOOL IN.pkl OUT.pkl      TOOL: the program pycdc (GPL-3) or decompyle3 (GPL-3), only as a second opinion"""
import concurrent.futures
import pickle
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

MAGIC = {(3, 8): 3413, (3, 9): 3425, (3, 10): 3439, (3, 11): 3495, (3, 12): 3531, (3, 13): 3571, (3, 14): 3627}
tool, (version, rows) = sys.argv[1], pickle.load(open(sys.argv[2], "rb"))
with tempfile.TemporaryDirectory() as tmp:
    def one(i):
        p = Path(tmp) / f"m{i}.pyc"
        p.write_bytes(struct.pack("<H", MAGIC[version]) + b"\r\n" + bytes(12) + rows[i][1])
        try:
            r = subprocess.run([tool, str(p)], capture_output=True, timeout=60)
        except subprocess.TimeoutExpired:
            return rows[i][0], "", "time"
        return rows[i][0], r.stdout.decode("utf-8", "replace"), r.returncode
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        out = list(pool.map(one, range(len(rows))))
pickle.dump([(f, t) for f, t, _ in out], open(sys.argv[3], "wb"))
print(version, "files", len(out), "ended with an error", sum(c != 0 for *_, c in out), "with a remark that it is incomplete", sum("incomplete" in t or "Unsupported" in t for _, t, _ in out))
