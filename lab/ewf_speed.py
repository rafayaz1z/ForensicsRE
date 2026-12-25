"""Speed of the E01 reader (lab only): python lab/ewf_speed.py FILE.E01"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.disk import ewf  # noqa: E402

t = time.monotonic()
with ewf.EwfSource(sys.argv[1]) as s:
    v = s.verify()
    d = time.monotonic() - t
    print(f"{s.size / 1048576:.0f} MiB in {d:.1f} s = {s.size / 1048576 / d:.0f} MiB/s, {v['stored']}")
